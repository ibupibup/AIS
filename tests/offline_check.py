"""Автономная проверка HTML-интерфейса и PostgreSQL без сетевого сервера."""
from contextlib import contextmanager
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPResponse
from http.server import BaseHTTPRequestHandler
from io import BytesIO
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qsl
from tempfile import TemporaryDirectory
import base64
import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.http import handle, Reply
from app import service

BIN=Path(subprocess.check_output(['pg_config','--bindir'],text=True).strip())


class PGError(Exception):
    def __init__(self,state,message):
        """Сохраняет код SQLSTATE и текст ошибки PostgreSQL."""
        self.sqlstate=state
        super().__init__(message)


class Standalone:
    def __init__(self,path,prepare=None):
        """Создаёт временную базу и запускает PostgreSQL в однопользовательском режиме."""
        subprocess.run([BIN/'initdb','-D',path,'-A','trust','--no-locale','-E','UTF8'],check=True,stdout=subprocess.DEVNULL)
        command=[BIN/'postgres','--single','-D',path,'-c','timezone=UTC','-c','log_error_verbosity=verbose','postgres']
        self.proc=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        self.prompt()
        from app.bootstrap import provision
        with self.connect() as q:
            if prepare:
                prepare(q)
            provision(q)

    def prompt(self):
        """Читает вывод PostgreSQL до следующего приглашения."""
        buf=b''
        while not buf.endswith(b'backend> '):
            if not select.select([self.proc.stdout],[],[],10)[0]:raise TimeoutError(buf)
            more=os.read(self.proc.stdout.fileno(),65536)
            if not more:raise RuntimeError(buf)
            buf+=more
        return buf.decode()

    def raw(self,sql):
        """Передаёт SQL-команду процессу PostgreSQL и получает его ответ."""
        self.proc.stdin.write((' '.join(line for line in sql.splitlines() if not line.lstrip().startswith('--'))+';\n').encode())
        out=self.prompt()
        err=re.search(r'ERROR:\s+([A-Z0-9]{5}):\s+([^\n]+)',out)
        if err:raise PGError(*err.groups())
        return out

    def query(self,sql,args=()):
        """Выполняет параметризованный запрос и разбирает строки результата."""
        def quote(arg):
            """Преобразует параметр тестового запроса в SQL-литерал."""
            if arg is None:return 'NULL'
            if isinstance(arg,bool):return 'TRUE' if arg else 'FALSE'
            if isinstance(arg,int):return str(arg)
            return "'"+str(arg).replace("'","''")+"'"
        values=iter(args)
        if args:
            sql=re.sub(r'%s',lambda _:quote(next(values)),sql)
        template="SELECT coalesce(jsonb_agg(to_jsonb(src)),'[]'::jsonb) AS payload FROM "
        if sql.strip().upper().startswith('SELECT'):
            sql=template+'('+sql+') src'
        elif re.match(r'^\s*(INSERT|UPDATE|DELETE)\s',sql,re.I) and 'RETURNING' in sql.upper() and ';' not in sql:sql='WITH src AS ('+sql+') '+template+'src'
        else:
            self.raw(sql)
            return []
        out=self.raw(sql)
        found=re.search(r'payload = "(.*)"\s+\(typeid',out,re.S)
        assert found,out
        return json.loads(found[1])

    @contextmanager
    def connect(self):
        """Открывает транзакцию и завершает её фиксацией или откатом."""
        self.raw('BEGIN')
        try:
            yield self.query
            self.raw('COMMIT')
        except BaseException:
            self.raw('ROLLBACK')
            raise

    def close(self):
        """Закрывает входной поток и ожидает завершения PostgreSQL."""
        self.proc.stdin.close()
        self.proc.wait(timeout=10)


class Forms(HTMLParser):
    def __init__(self,html):
        """Разбирает HTML и собирает формы и ссылки страницы."""
        super().__init__()
        self.forms=[];self.links=[];self.current=None;self.select=None
        self.feed(html)

    def handle_starttag(self,tag,attrs):
        """Извлекает ссылки, параметры форм и поля из открывающих тегов."""
        a=dict(attrs)
        if tag=='a':self.links.append(a.get('href'))
        if tag=='form':
            self.current=(a['action'],a.get('method','get').upper(),{})
            self.forms.append(self.current)
        if tag=='input' and self.current and 'name' in a:self.current[2][a['name']]=a.get('value','')
        if tag=='select':self.select=a['name']
        if tag=='option' and self.current and self.select:
            if self.select not in self.current[2] or 'selected' in a:self.current[2][self.select]=a['value']

    def handle_endtag(self,tag):
        """Завершает сбор полей при закрытии формы."""
        if tag=='form':self.current=None
        if tag=='select':self.select=None


def exchange(database, method, url, headers, body):
    """Передаёт HTTP-запрос и разбирает ответ в памяти без сетевого соединения."""
    @contextmanager
    def runtime_database():
        """Выполняет запросы от имени роли веб-приложения."""
        with database() as query:
            query('SET LOCAL ROLE certdesk_web')
            yield query

    class Handler(BaseHTTPRequestHandler):
        def respond(self):
            """Передаёт запрос обработчику приложения и записывает HTTP-ответ."""
            target = urlsplit(self.path)
            incoming = self.rfile.read(int(self.headers.get('Content-Length', 0)))
            reply = handle(self.command, target.path, target.query,
                           {k.lower(): v for k, v in self.headers.items()}, incoming, runtime_database)
            payload = reply.body.encode()
            self.send_response(reply.status)
            for key, value in reply.headers.items():
                self.send_header(key, value)
            self.send_header('Content-Type', reply.content_type)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = respond

        def log_message(self, *args):
            """Подавляет стандартный вывод журнала HTTP-сервера во время теста."""
            pass

    class Stream:
        def __init__(self, incoming=b''):
            """Сохраняет входные данные и создаёт буфер ответа."""
            self.input = incoming
            self.output = BytesIO()

        def makefile(self, mode, *args):
            """Предоставляет входные данные в виде двоичного потока."""
            return BytesIO(self.input)

        def sendall(self, value):
            """Записывает отправленные байты в буфер ответа."""
            self.output.write(value)

    client = Stream()
    connection = HTTPConnection('localhost')
    connection.sock = client
    connection.request(method, url, body=body, headers=headers)
    server = Stream(client.output.getvalue())
    Handler(server, ('local', 0), None)
    response = HTTPResponse(Stream(server.output.getvalue()))
    response.begin()
    return Reply(response.status, response.read().decode(), response.getheader('Content-Type'),
                 dict(response.getheaders()))


class Client:
    def __init__(self,db):
        """Связывает тестовый клиент с базой данных."""
        self.db=db;self.cookie='';self.html='';self.url=''

    def go(self,url,method='GET',data=None,expected=200):
        """Отправляет запрос, проверяет статус и обновляет состояние клиента."""
        headers={'accept':'text/html','content-type':'application/x-www-form-urlencoded','cookie':self.cookie}
        reply=exchange(self.db.connect,method,url,headers,urlencode(data or {}).encode())
        if 'Set-Cookie' in reply.headers:self.cookie=reply.headers['Set-Cookie'].split(';')[0]
        if reply.status==303:return self.go(reply.headers['Location'],expected=expected)
        assert reply.status==expected,(reply.status,reply.body)
        self.html=reply.body;self.url=url
        return self.html

    def click(self,url):
        """Проверяет наличие ссылки на странице и переходит по ней."""
        assert url in Forms(self.html).links,(url,self.url)
        return self.go(url)

    def submit(self,action,values=None,index=0,expected=200):
        """Заполняет выбранную форму и отправляет её с заданными значениями."""
        target,method,inputs=[f for f in Forms(self.html).forms if f[0]=='/api/'+action][index]
        assert not set(values or {})-set(inputs)
        inputs.update(values or {})
        if method=='GET':return self.go(target+'?'+urlencode(inputs),expected=expected)
        return self.go(target,method,inputs,expected)

    def sign(self,login,password=None):
        """Выполняет вход через форму авторизации."""
        self.go('/login');self.submit('login',{'login':login,'password':password or 'Demo-'+login+'-2026'})

    def capture(self,name):
        """Сохраняет HTML текущей страницы, если включена запись результатов."""
        if os.getenv('CERTDESK_CAPTURE_HTML'):
            from app.http import CSS
            path=Path(os.environ['CERTDESK_CAPTURE_HTML'])
            path.mkdir(parents=True,exist_ok=True)
            page=self.html.replace('<link rel="stylesheet" href="/style.css">','<style>'+CSS+'</style>')
            page=re.sub(r'(name="_csrf" value=")[^"]+',r'\1',page)
            page=re.sub(r'data-challenge="[^"]+"','data-challenge=""',page)
            (path/(name+'.html')).write_text(page)


def run(db):
    """Проверяет операции с ключами, сертификатами, заявками и журналом аудита."""
    private=subprocess.check_output(['openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256'])
    public=subprocess.check_output(['openssl','pkey','-pubout','-outform','DER'],input=private)
    upload={'source_name':'Пара Алисы','public_key':base64.b64encode(public).decode(),'label':'Ключ владельца'}
    client=Client(db)
    client.sign('security')
    assert 'CD-0000000001' in client.html
    client.capture('01-registry')
    client.submit('registry',{'from':'2025-12-29','until':'2025-12-29'})
    assert 'CD-0000000001' in client.html and 'CD-0000000002' not in client.html
    client.go('/api/registry')
    client.submit('registry',{'q':'Северова','ca':'1','status':'revoked'})
    assert 'CD-0000000001' in client.html and 'CD-0000000002' not in client.html
    client.click('/api/card?id=1');assert 'Замена носителя' in client.html
    client.capture('02-card')
    client.click('/api/reports')
    client.submit('reports',{'ca':'1','start':'2025-01-01','end':'2025-01-31'})
    assert '<td>Внутренний УЦ</td><td>3</td><td>1</td>' in client.html
    with db.connect() as q:
        independent=q("""SELECT kind,count(*) AS n FROM certificate_events e JOIN certificates c
                         ON c.id=e.certificate_id WHERE c.ca_id=1 AND (e.at AT TIME ZONE 'UTC')::date
                         BETWEEN '2025-01-01' AND '2025-01-31' GROUP BY kind""")
        assert {r['kind']:r['n'] for r in independent}=={'issue':3,'revoke':1}
        assert q("SELECT count(*) AS n FROM registry WHERE ca_id=1 AND status='revoked'")[0]['n']==2
        assert '<td><span class="badge revoked">Отозван</span></td><td>2</td>' in client.html
    client.capture('03-report')
    client.submit('reports',{'start':'2025-02-01','end':'2025-01-01'},expected=422)
    assert 'Начало периода позже окончания' in client.html
    client.capture('04-invalid-period')
    print('PASS: HTML search/card; January events internal CA 3/1; invalid dates 422')
    client.go('/api/directory');client.submit('owner',{'name':'Новый владелец'})
    client.submit('algorithm',{'name':'Алгоритм из внешнего средства','active':'yes'})
    assert 'Новый владелец' in client.html and 'Алгоритм из внешнего средства' in client.html
    client.go('/api/authorities')
    with db.connect() as q:
        assert len(q('SELECT id FROM authorities'))==1
    client.click('/api/authorities?edit=1')
    client.submit('authority',{'name':'УЦ отдела'})
    assert 'УЦ отдела' in client.html
    client.capture('05-authorities')
    security=client
    client=Client(db);client.sign('alice')
    reviewer=Client(db);reviewer.sign('ra1')
    executor=Client(db);executor.sign('ra2')
    client.click('/api/requests')
    client.capture('06-requests')
    results=[]
    for idx,details in [(0,{'key_id':1,'ca_id':1}),(1,{'target_id':6,'key_id':1}),(2,{'target_id':7,'reason':'Замена устройства'})]:
        client.go('/api/requests')
        client.submit('create_request',details,idx)
        reviewer.go(client.url);reviewer.submit('approve')
        executor.go(client.url);executor.submit('execute');client.go(client.url)
        assert 'Выполнена' in client.html and 'История статусов' in client.html
        results.append(int(dict(parse_qsl(urlsplit(client.url).query))['id']))
    client.capture('07-history')
    with db.connect() as q:
        assert q("SELECT count(*) AS n FROM certificates WHERE ca_id=1 AND pem IS NOT NULL")[0]['n']==2
        assert q("SELECT count(*) AS n FROM certificate_events WHERE certificate_id=6 AND kind='revoke'")[0]['n']==1
        assert q("SELECT status FROM registry WHERE id=6")[0]['status']=='revoked'
        assert q("SELECT status FROM registry WHERE id=7")[0]['status']=='revoked'
        assert q("SELECT count(*) AS n FROM request_events WHERE request_id IN (9,10,11)")[0]['n']==9
        assert q('SELECT revoked_reason FROM certificates WHERE id=6')[0]['revoked_reason']=='superseded'
    from cryptography import x509
    root=x509.load_pem_x509_certificate(exchange(db.connect,'GET','/ca.pem',{},b'').body.encode())
    cert=x509.load_pem_x509_certificate(client.go('/api/certificates/7/pem').encode())
    cert.verify_directly_issued_by(root)
    from cryptography.x509.oid import ExtendedKeyUsageOID
    assert cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value[0]==ExtendedKeyUsageOID.CLIENT_AUTH
    assert cert.serial_number.bit_length()==64
    assert cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value=='Рабочая станция А-01'
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    leaf_usage=cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert leaf_usage.digital_signature and leaf_usage.key_encipherment and not leaf_usage.key_cert_sign
    root_usage=root.extensions.get_extension_for_class(x509.KeyUsage).value
    assert root_usage.digital_signature and root_usage.key_cert_sign and root_usage.crl_sign
    from datetime import timedelta
    assert cert.not_valid_after_utc-cert.not_valid_before_utc==timedelta(days=365)
    assert root.not_valid_after_utc.year-root.not_valid_before_utc.year==10
    assert cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier==root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    with db.connect() as q:
        c=q("SELECT c.serial,encode(k.public_der,'hex') AS der FROM certificates c JOIN keys k ON k.id=c.key_id WHERE c.id=7")[0]
        assert c['serial']==str(cert.serial_number)
        assert cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest==hashlib.sha256(bytes.fromhex(c['der'])).digest()
    crl_response=exchange(db.connect,'GET','/crl.pem',{},b'')
    assert crl_response.status==200
    crl=x509.load_pem_x509_crl(crl_response.body.encode())
    assert crl.is_signature_valid(root.public_key())
    assert crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None
    from datetime import timedelta
    assert crl.next_update_utc-crl.last_update_utc==timedelta(days=7)
    from unittest.mock import patch
    with patch('app.pki.revocation_list', side_effect=AssertionError('unexpected cache miss')):
        info=json.loads(exchange(db.connect,'GET','/api/crl/info',{},b'').body)
    assert info['count']==len(crl)==2 and info['next_update']>info['last_update']
    with db.connect() as q:
        q('UPDATE certificate_revocations SET revoked_at=revoked_at')
    from app import pki
    with patch('app.pki.revocation_list', wraps=pki.revocation_list) as signer:
        assert exchange(db.connect,'GET','/crl.pem',{},b'').status == 200
        signer.assert_called_once()
    assert '/crl.pem' in Forms(client.go('/api/registry')).links
    if os.getenv('CERTDESK_PKI_EVIDENCE'):
        dest=Path(os.environ['CERTDESK_PKI_EVIDENCE'])
        dest.mkdir(parents=True,exist_ok=True)
        (dest/'ca.pem').write_text(exchange(db.connect,'GET','/ca.pem',{},b'').body)
        (dest/'crl.pem').write_text(crl_response.body)
    print('PASS: anonymous CRL and JSON info, valid CA signature, serial after revoke and 7-day validity')
    print('PASS: internal X.509 signature, SPKI, serial, EKU and key identifiers; renew revokes predecessor')
    print('PASS: CA create/edit, issue, renew, revoke, three status histories, old/new card states')
    client.go('/api/requests');client.submit('create_request',{'ca_id':1,'key_id':1});reviewer.go(client.url);reviewer.submit('approve')
    security.go('/api/authorities?edit=1');security.submit('authority',{'active':'no'})
    executor.go('/api/request?id=12');executor.submit('execute',expected=409)
    with db.connect() as q:
        assert q('SELECT state FROM requests WHERE id=12')[0]['state']=='approved'
        assert not q('SELECT id FROM certificates WHERE request_id=12')
    security.go('/api/authorities?edit=1');security.submit('authority',{'active':'yes'})
    try:
        with db.connect() as q:q("INSERT INTO key_registrations(owner_id,label,fingerprint) SELECT 999,'bad',fingerprint FROM keys LIMIT 1")
    except PGError as err:assert err.sqlstate=='23503'
    else:raise AssertionError('missing FK')
    reviewer.go('/api/keys')
    reviewer.submit('key', {**upload,'owner_id':999,'label':'Ошибка ссылки'}, expected=409)
    with db.connect() as q:
        assert not q("SELECT id FROM keys WHERE label='Ошибка ссылки'")
    print('PASS: disabled issuer rolls back execution; foreign key SQLSTATE 23503 and HTTP 409')
    client.go('/api/requests');client.submit('create_request',{'ca_id':1,'key_id':1});reviewer.go(client.url);reviewer.submit('approve')
    with db.connect() as q:
        q("ALTER TABLE audit ADD CONSTRAINT test_fail_final_write CHECK(detail<>'13 · done')")
    executor.go(client.url);executor.submit('execute',expected=409)
    with db.connect() as q:
        assert q('SELECT state FROM requests WHERE id=13')[0]['state']=='approved'
        assert not q('SELECT id FROM certificates WHERE request_id=13')
        assert not q('SELECT id FROM certificate_events WHERE request_id=13')
        assert not q("SELECT id FROM request_events WHERE request_id=13 AND state='done'")
        q('ALTER TABLE audit DROP CONSTRAINT test_fail_final_write')
    executor.go('/api/request?id=13');executor.submit('execute')
    with db.connect() as q:
        assert len(q("SELECT id FROM certificates WHERE request_id=13"))==1
    print('PASS: late database failure rolls back certificate, both histories and state; retry succeeds once')
    client=security
    client.go('/api/notifications')
    assert 'Рабочая станция А-01' in client.html and 'CD-0000000007' in client.html and 'Сервис документооборота' not in client.html
    client.capture('08-notifications')
    assert '/api/read' not in client.html and 'Заявка № 13' in client.html
    client.go('/api/notifications')
    with db.connect() as q:
        n=q('SELECT count(*) AS n FROM notices')[0]['n']
        q('SELECT notify_due()')
        assert n==q('SELECT count(*) AS n FROM notices')[0]['n']
    client.click('/api/audit');assert 'Обработка заявки' in client.html and 'Успешно' in client.html
    client.capture('09-audit')
    user=Client(db);user.sign('alice')
    user.go('/api/card?id=2',expected=404);user.go('/api/reports',expected=403)
    user.go('/api/keys');user.submit('key',upload)
    assert 'Пара Алисы' in user.html
    with db.connect() as q:
        row=q("SELECT id,encode(public_der,'hex') AS hex,fingerprint,source_name FROM keys WHERE label='Ключ владельца'")[0]
        assert not q('SELECT pos_verified FROM keys WHERE id=%s',(row['id'],))[0]['pos_verified']
        assert row['hex']==public.hex() and row['fingerprint']==hashlib.sha256(public).hexdigest()
    download='/api/public_key?id='+str(row['id'])
    assert '-----BEGIN PUBLIC KEY-----' in user.click(download)
    with db.connect() as q:
        q('UPDATE key_registrations SET source_name=NULL,has_public_material=false WHERE id=%s',(row['id'],))
    user.go('/api/keys');user.submit('key',{**upload,'label':''})
    assert 'Ключ владельца' in user.go('/api/keys?id='+str(row['id']))
    assert download in Forms(user.html).links
    boris=Client(db);boris.sign('boris');boris.go(download,expected=404)
    user.go('/api/keys');user.submit('key',upload,expected=409)
    for invalid in [b'',private,public+b'trailing',b'not a key']:
        user.go('/api/keys');user.submit('key',{**upload,'public_key':base64.b64encode(invalid).decode()},expected=422)
    user.go('/api/keys')
    print('PASS: real SPKI upload, both names, fingerprint, public download, ownership, duplicate/private/invalid data rejection')
    assert 'Ключ владельца' in user.html
    user.capture('11-keys')
    sysuser=Client(db);sysuser.sign('sysadmin')
    sysuser.submit('create_user',{'login':'new-user','name':'Новый пользователь','password':'Long-test-pass'})
    sysuser.capture('10-users')
    other=Client(db);other.sign('new-user','Long-test-pass')
    assert 'Для выпуска нужны зарегистрированный ключ' in other.go('/api/requests')
    assert not [f for f in Forms(other.html).forms if f[0]=='/api/create_request']
    with db.connect() as q:
        new_id=q("SELECT id FROM users WHERE login='new-user'")[0]['id']
    client.go('/api/users?edit='+str(new_id));client.submit('update_user',{'role':'auditor'})
    assert 'Личная учётная запись' in other.go('/api/keys')
    sysuser.go('/api/notifications');assert 'Проверка сроков' in sysuser.html
    with db.connect() as q:
        assert q("SELECT count(*) AS n FROM audit WHERE actor_role='ra_officer' AND action='Обработка заявки'")[0]['n']>0
        assert q("SELECT count(*) AS n FROM recipients WHERE user_id=3 AND read_at IS NULL")[0]['n']==0
    user.go('/api/requests')
    user.submit('create_request',{'ca_id':1,'key_id':1})
    user_request=urlsplit(user.url).query
    reviewer.go('/api/request?'+user_request)
    reviewer.submit('reject')
    assert 'Отклонена' in user.go('/api/request?'+user_request)
    inbox=user.go('/api/notifications')
    assert 'Отклонена' in inbox and ('/api/request?'+user_request) in inbox and '/api/read' not in inbox
    assert ('/api/request?'+user_request) not in boris.go('/api/notifications')
    assert 'Заявка №' not in sysuser.go('/api/notifications')
    with db.connect() as q:
        reads=q('SELECT event_id,read_at FROM request_event_reads WHERE user_id=1 ORDER BY event_id')
        assert reads and not q('SELECT event_id FROM request_event_reads WHERE user_id=4')
    user.go('/api/notifications')
    with db.connect() as q:
        assert reads==q('SELECT event_id,read_at FROM request_event_reads WHERE user_id=1 ORDER BY event_id')
    print('PASS: request status inbox, role isolation, automatic first-read timestamp')
    headers={'accept':'application/json','content-type':'application/json'}
    signed=exchange(db.connect,'POST','/api/login',headers,json.dumps(dict(login='alice',password='Demo-alice-2026')).encode())
    assert signed.status==200
    headers['cookie']=signed.headers['Set-Cookie'].split(';')[0]
    page=exchange(db.connect,'GET','/api/registry',headers,b'')
    assert all(r['owner_id']==1 for r in json.loads(page.body)['rows'])
    assert exchange(db.connect,'POST','/api/logout',headers,b'{}').status==403
    headers['x-csrf-token']=json.loads(signed.body)['csrf']
    fresh_private=subprocess.check_output(['openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-384'])
    fresh=subprocess.check_output(['openssl','pkey','-pubout','-outform','DER'],input=fresh_private)
    from test_possession import proof
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    context=json.loads(exchange(db.connect,'GET','/api/keys',headers,b'').body)
    def signed_key(secret):
        """Формирует доказательство владения ключом для текущего пользователя и сеанса."""
        return proof(load_pem_private_key(secret,None),context['user_id'],context['challenge'])
    generated={'source_name':upload['source_name'],'label':upload['label'],'expires_on':'2099-01-01',**signed_key(fresh_private)}
    def generate(payload):
        """Отправляет запрос на регистрацию сгенерированного ключа."""
        return exchange(db.connect,'POST','/api/generated_key',headers,json.dumps(payload).encode())
    assert generate({**generated,'expires_on':'2000-01-01'}).status==422
    assert generate({k:v for k,v in generated.items() if k!='signature'}).status==400
    assert generate({**generated,'spki_pem':signed_key(private)['spki_pem']}).status==400
    saved=generate(generated)
    assert saved.status==200,saved.body
    key=json.loads(saved.body)['key']
    assert key['pos_verified'] is True
    assert (key['algorithm'],key['expires_on'],key['source_name'],key['label'])==('ECDSA P-384','2099-01-01',upload['source_name'],upload['label'])
    assert json.loads(generate(generated).body)['id']==key['id']
    with db.connect() as q:
        assert q('SELECT count(*) AS n FROM keys WHERE fingerprint=%s',(key['fingerprint'],))[0]['n']==1
    for profile in ('RSA 2048','RSA 3072','RSA 4096','ECDSA P-256','ECDSA P-521'):
        family,strength=profile.split()
        params=['RSA','-pkeyopt','rsa_keygen_bits:'+strength] if family=='RSA' else ['EC','-pkeyopt','ec_paramgen_curve:'+strength]
        secret=subprocess.run(['openssl','genpkey','-algorithm',*params],capture_output=True,check=True).stdout
        pub=subprocess.check_output(['openssl','pkey','-pubout','-outform','DER'],input=secret)
        stored=generate({**generated,**signed_key(secret)})
        assert stored.status==200 and json.loads(stored.body)['key']['algorithm']==profile
    print('PASS: automatic registration for all six profiles, expiry and idempotent retry')
    assert exchange(db.connect,'POST','/api/logout',headers,b'{}').status==200
    assert exchange(db.connect,'GET','/api/registry',headers,b'').status==401
    for actor, sections in [(client,['registry','keys','requests','authorities','directory','notifications','reports','audit']),
                            (reviewer,['registry','keys','requests','authorities']),
                            (boris,['registry','keys','requests','authorities','notifications']),
                            (sysuser,['users','incidents','notifications'])]:
        for section in sections:
            actor.click('/api/'+section)
    client.go('/api/requests');client.submit('requests',{'state':'new'})
    assert '№ 8' in client.html and '№ 1</a>' not in client.html
    auditor=Client(db);auditor.sign('auditor')
    auditor.click('/api/reports');auditor.click('/api/audit')
    for actor,status in [(auditor,200),(reviewer,200),(user,200),(boris,404),(sysuser,403),(security,403)]:
        response=exchange(db.connect,'GET','/api/certificates/7/pem',{'cookie':actor.cookie},b'')
        assert response.status==status
    auditor.go('/api/registry',expected=403)
    reviewer.go('/api/users',expected=403);sysuser.go('/api/audit',expected=403)
    assert '/api/approve' not in security.go('/api/request?id=8')
    for actor,op,payload in [(security,'approve',{'id':8}),(auditor,'authority',{}),(sysuser,'update_user',{'id':1,'role':'security'}),(security,'update_user',{'id':4,'role':'user'}),(reviewer,'authority',{})]:
        from app.http import csrf_value
        token=actor.cookie.split('=',1)[1]
        denied=exchange(db.connect,'POST','/api/'+op,{'cookie':actor.cookie,'content-type':'application/json','x-csrf-token':csrf_value(token)},json.dumps(payload).encode())
        assert denied.status==403,(op,denied.status,denied.body)
    def post(actor,action,rid):
        """Выполняет действие над заявкой от имени выбранного участника."""
        token=actor.cookie.split('=',1)[1]
        return exchange(db.connect,'POST','/api/'+action,{'cookie':actor.cookie,'content-type':'application/json','x-csrf-token':csrf_value(token)},json.dumps({'id':rid}).encode())
    user.go('/api/requests');user.submit('create_request',{'ca_id':1,'key_id':1})
    rid=int(dict(parse_qsl(urlsplit(user.url).query))['id'])
    assert post(user,'approve',rid).status==403
    assert post(reviewer,'approve',rid).status==200
    assert '/api/execute' not in reviewer.go(user.url)
    assert post(reviewer,'execute',rid).status==403
    assert post(executor,'execute',rid).status==200
    with db.connect() as q:
        assert q('SELECT created_by,approved_by,executed_by FROM requests WHERE id=%s',(rid,))[0]==dict(created_by=1,approved_by=5,executed_by=6)
    reviewer.go('/api/requests');reviewer.submit('create_request',{'ca_id':1,'key_id':1})
    own_id=int(dict(parse_qsl(urlsplit(reviewer.url).query))['id'])
    for action in ('approve','reject','execute'):
        assert post(reviewer,action,own_id).status==403
    with db.connect() as q:
        q("UPDATE key_registrations SET expires_on=current_date-1 WHERE id=1")
    user.go('/api/requests');user.submit('create_request',{'ca_id':1,'key_id':1})
    expired_rid=int(dict(parse_qsl(urlsplit(user.url).query))['id'])
    assert post(reviewer,'approve',expired_rid).status==200
    denied=post(executor,'execute',expired_rid)
    assert denied.status==400 and 'ключ истёк' in denied.body
    with db.connect() as q:
        assert not q('SELECT id FROM certificates WHERE request_id=%s',(expired_rid,))
        q("UPDATE key_registrations SET expires_on=current_date+12 WHERE id=1")
        for code in ('403','409','422'):
            assert q("SELECT id FROM audit WHERE outcome='denied' AND detail LIKE %s LIMIT 1",(code+' %',))
    print('PASS: expired key refused during execution; denied 403, 409 and 422 in audit')
    print('PASS: creator, approver and executor are distinct; RA cannot approve or reject own request')
    import csv
    from io import StringIO
    result=exchange(db.connect,'GET','/api/audit/export?format=csv&from=2020-01-01&to=2100-01-01',{'cookie':auditor.cookie},b'')
    assert result.status==200 and result.content_type.startswith('text/csv')
    actions={r['action'] for r in csv.DictReader(StringIO(result.body))}
    assert {'Просмотр аудита','Скачивание сертификата PEM','Скачивание CRL','Просмотр карточки сертификата'}<=actions
    assert exchange(db.connect,'GET','/api/audit/export?from=2026-12-01&to=2025-01-01',{'cookie':auditor.cookie},b'').status==422
    assert exchange(db.connect,'GET','/api/audit/export',{'cookie':reviewer.cookie},b'').status==403
    for op in ('key','generated_key','authority','owner','algorithm','create_user','update_user','approve','execute','reject','read','create_request'):
        assert post(auditor,op,8).status==403,op
    with db.connect() as q:
        q('CREATE ROLE test_audit_writer NOSUPERUSER')
        q('GRANT SELECT,UPDATE,DELETE,TRUNCATE ON audit TO test_audit_writer')
    for sql in ("UPDATE audit SET detail='changed' WHERE id=(SELECT min(id) FROM audit)","DELETE FROM audit WHERE id=(SELECT min(id) FROM audit)",'TRUNCATE audit'):
        try:
            with db.connect() as q:
                q('SET LOCAL ROLE test_audit_writer')
                q(sql)
        except PGError as e:
            assert e.sqlstate=='42501' and 'audit is append-only' in str(e)
        else: raise AssertionError(sql)
    print('PASS: append-only UPDATE/DELETE/TRUNCATE as non-superuser, auditor POST denied, CSV export and read events')
    def emergency(actor):
        """Запрашивает экстренный отзыв от имени указанного пользователя."""
        token=actor.cookie.split('=',1)[1]
        return exchange(db.connect,'POST','/api/keys/1/compromise',{'cookie':actor.cookie,'content-type':'application/json','x-csrf-token':csrf_value(token)},b'{}')
    assert emergency(user).status==403 and emergency(auditor).status==403
    with db.connect() as q:
        active_ids={r['id'] for r in q("SELECT id FROM registry WHERE key_id=1 AND status='active'")}
    assert len(active_ids)>=2
    assert emergency(reviewer).status==200 and emergency(reviewer).status==200
    with db.connect() as q:
        assert {r['id'] for r in q("SELECT id FROM certificates WHERE revoked_reason='key_compromise'")}==active_ids
        assert len(q('SELECT id FROM certificate_events WHERE emergency_actor_id=5'))==len(active_ids)
    user.go('/api/requests');user.submit('create_request',{'ca_id':1,'key_id':1})
    compromised=int(dict(parse_qsl(urlsplit(user.url).query))['id'])
    assert post(reviewer,'approve',compromised).status==200 and post(executor,'execute',compromised).status==409
    print('PASS: RA emergency revokes all active certificates, retains actor and reason, retry creates no event, future issue refused')
    print('PASS: five roles, separate provisioning and assignment, direct API denials, role navigation and request queue filter')
    print('PASS: JSON login/registry/logout, CSRF enforcement, revoked session')
    print('PASS: deadline alerts, no duplicate, read flag, role isolation, key metadata, account creation and session revocation')


if __name__=='__main__':
    with TemporaryDirectory(prefix='certdesk-check-') as temp:
        from app import pki
        os.environ['SEED_DEMO']='1'
        os.environ['CERTDESK_DATA']=str(Path(temp)/'pki')
        fingerprint=pki.initialize_ca()
        assert pki.initialize_ca(fingerprint)==fingerprint
        def prepare_legacy(q):
            """Готовит данные прежней версии схемы для проверки миграций."""
            from app.bootstrap import SQL,script
            for migration in sorted(SQL.glob('*.sql')):
                if migration.name >= '014':
                    break
                script(q,migration)
                q('CREATE TABLE IF NOT EXISTS schema_migrations(name text PRIMARY KEY)')
                q('INSERT INTO schema_migrations VALUES(%s) ON CONFLICT DO NOTHING',(migration.name,))
            script(q,SQL/'demo'/'002_demo.sql')
            q('DROP INDEX one_internal_authority')
            q('ALTER TABLE authorities DROP COLUMN configured')
            alias=q("INSERT INTO authorities(code,name) VALUES('URAL','УЦ Урал') RETURNING id")[0]['id']
            q('UPDATE requests SET ca_id=%s WHERE id=5',(alias,))
            q('UPDATE certificates SET ca_id=%s WHERE request_id=5',(alias,))
            q("DELETE FROM schema_migrations WHERE name='013_single_internal.sql'")
        db=Standalone(Path(temp)/'pg',prepare_legacy)
        try:
            run(db)
            from app.bootstrap import initialize
            with db.connect() as q:
                before=q('SELECT count(*) AS n FROM users')
                initialize(q)
                assert q('SELECT count(*) AS n FROM users')==before
            with db.connect() as q:
                assert q('SELECT id FROM authorities WHERE remote_fingerprint IS NULL')==[{'id':1}]
                assert q('SELECT ca_id FROM requests WHERE id=5')==[{'ca_id':1}]
                assert q('SELECT ca_id FROM certificates WHERE request_id=5')==[{'ca_id':1}]
            try:
                with db.connect() as q:q("INSERT INTO authorities(code,name) VALUES('DUP','Дубликат')")
            except PGError as err:assert err.sqlstate=='23505'
            else:raise AssertionError('second internal issuer accepted')
            def health(database):
                """Запрашивает состояние приложения с заданным подключением к базе."""
                return exchange(database,'GET','/health',{},b'')
            reply=health(db.connect)
            assert json.loads(reply.body)=={'status':'ok','checks':{'db':'ok','ca':'ok'}}
            def unavailable():
                """Имитирует отказ подключения к базе данных."""
                raise ConnectionError()
            assert health(unavailable).status==503
            saved=os.environ['CERTDESK_DATA']
            os.environ['CERTDESK_DATA']=str(Path(temp)/'missing')
            assert health(db.connect).status==503
            pki.initialize_ca()
            for path in ('/ca.pem','/crl.pem','/health'):
                assert exchange(db.connect,'GET',path,{},b'').status==503,path
            os.environ['CERTDESK_DATA']=saved
        finally:db.close()
        seeded=Standalone(Path(temp)/'seeded')
        try:
            with seeded.connect() as q:
                q("""INSERT INTO key_registrations(owner_id,label,fingerprint)
                     SELECT 3,'Legacy registration',fingerprint FROM keys WHERE id=1""")
                assert q("""SELECT count(*) AS registrations,count(public_der) AS uploads
                            FROM keys WHERE fingerprint=(SELECT fingerprint FROM keys WHERE id=1)"""
                         )==[{'registrations':2,'uploads':1}]
                assert q('SELECT count(*) AS materials FROM key_material')==[{'materials':3}]
                header=q("INSERT INTO request_headers(kind) VALUES('renew') RETURNING id")[0]['id']
                q("INSERT INTO request_events(request_id,state,actor_id) VALUES(%s,'new',8)",(header,))
                new_key=q("SELECT id FROM keys WHERE label='Legacy registration'")[0]['id']
                q('INSERT INTO renewal_requests VALUES(%s,4,%s)',(header,new_key))
                assert q('SELECT target_id,ca_id,key_id FROM requests WHERE id=%s',(header,))==[{'target_id':4,'ca_id':1,'key_id':new_key}]
            for statement in (
                "INSERT INTO request_headers(kind) VALUES('issue')",
                "INSERT INTO revocation_requests VALUES(1,1)",
                "DELETE FROM renewal_requests WHERE request_id=3",
            ):
                try:
                    with seeded.connect() as q:
                        q(statement)
                        q('SET CONSTRAINTS ALL IMMEDIATE')
                except PGError as err:assert err.sqlstate=='23503'
                else:raise AssertionError(statement)
            print('PASS: shared material, separate registrations, renewal key and mandatory matching request details')
            from app.bootstrap import provision
            with seeded.connect() as q:
                provision(q)
            with seeded.connect() as q:
                q('SET LOCAL ROLE certdesk_web')
                actors=q('SELECT * FROM users WHERE id IN (1,5,6) ORDER BY id')
                _,rid=service.mutate(q,actors[0],'create_request',dict(kind='issue',ca_id=1,key_id=1))
                service.mutate(q,actors[1],'approve',dict(id=rid))
                service.mutate(q,actors[2],'execute',dict(id=rid))
                assert q('SELECT state,executed_by FROM requests WHERE id=%s',(rid,))==[{'state':'done','executed_by':6}]
                assert q('SELECT cp.certificate_id FROM certificate_pems cp JOIN certificate_records c ON c.id=cp.certificate_id WHERE c.request_id=%s',(rid,))
            print('PASS: web database role issues a signed certificate using normalized tables')
        finally:seeded.close()
        os.environ.pop('SEED_DEMO')
        os.environ.update(INITIAL_SYSTEM_PASSWORD='test-system-word',INITIAL_SECURITY_PASSWORD='test-security-word')
        clean=Standalone(Path(temp)/'fresh')
        try:
            with clean.connect() as q:
                assert {r['login'] for r in q('SELECT login FROM users')}=={'system','security'}
                assert not q('SELECT id FROM keys') and not q('SELECT id FROM requests')
            from app.http import cookie
            for secure in ('0','1'):
                os.environ['COOKIE_SECURE']=secure
                assert ('; Secure' in cookie('test',10))==(secure=='1')
            print('PASS: fresh install without demo, opt-in seed, repeat migration, configurable cookie, health dependencies and 503')
        finally:clean.close()
