"""Обработка запросов к HTML-интерфейсу и JSON API."""
from dataclasses import dataclass,field
from http.cookies import SimpleCookie
from urllib.parse import parse_qsl
import hashlib
import hmac
import json
import logging
import os
import re
import csv
import io
from . import crl_cache, pki, remote
from cryptography.hazmat.primitives import serialization
from pathlib import Path
from . import service,ui
from .security import token_hash
from .store import connect

LOG=logging.getLogger('certdesk')
CSS=Path(__file__).with_name('style.css').read_text()
THEME_JS=Path(__file__).with_name('theme.js').read_text()
PKCS8_JS=Path(__file__).with_name('pkcs8.js').read_text()
KEYS_JS=Path(__file__).with_name('keys.js').read_text()


@dataclass
class Reply:
    status:int
    body:str
    content_type:str='text/html; charset=utf-8'
    headers:dict=field(default_factory=dict)


def cookies(raw):
    """Извлекает токен сеанса из заголовка Cookie или возвращает пустую строку."""
    jar=SimpleCookie()
    jar.load(raw)
    return jar['cd_session'].value if 'cd_session' in jar else ''


def csrf_value(token):
    """Вычисляет токен защиты формы от CSRF по секрету сеанса."""
    return hmac.new(token.encode(),b'certdesk/form/v1',hashlib.sha256).hexdigest()


def home(user):
    """Выбирает начальный раздел по роли пользователя."""
    return {'system':'users','auditor':'audit'}.get(user['role'],'registry') if user else 'registry'


def json_reply(data,status=200):
    """Сериализует данные в JSON и формирует HTTP-ответ."""
    return Reply(status,json.dumps(data,ensure_ascii=False,default=str),'application/json')


def cookie(token,age):
    """Формирует заголовок Set-Cookie с параметрами сеанса."""
    flags='; Secure' if os.getenv('COOKIE_SECURE','1')=='1' else ''
    return f'cd_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+flags


def error_kind(exc):
    """Определяет категорию ошибки по коду PostgreSQL."""
    state=getattr(exc,'sqlstate','') or ''
    if state.startswith('23'):return service.Problem('Операция нарушает целостность или уникальность данных',409)
    if state=='P0400':return service.Problem('ключ истёк',400)
    if state=='42501':return service.Problem('Доступ запрещён',403)
    if state=='P0001':return service.Problem(str(exc).splitlines()[0],409)
    if state.startswith('22'):return service.Problem('Недопустимое значение поля',422)
    return service.Problem('Сервис временно недоступен.',503)


def handle(method,path,query,headers,body=b'',database=connect):
    """Проверяет запрос, вызывает обработчик ресурса и формирует ответ клиенту."""
    name=path.removeprefix('/api/').strip('/') or 'registry'
    user=None;token='';csrf='';uid=None
    html='text/html' in headers.get('accept','')
    try:
        token=cookies(headers.get('cookie',''))
        csrf=csrf_value(token) if token else ''
        if path=='/style.css':return Reply(200,CSS,'text/css; charset=utf-8')
        if path=='/theme.js':return Reply(200,THEME_JS,'text/javascript; charset=utf-8')
        if path=='/pkcs8.js':return Reply(200,PKCS8_JS,'text/javascript; charset=utf-8')
        if path=='/keys.js':return Reply(200,KEYS_JS,'text/javascript; charset=utf-8')
        if method=='GET' and path=='/ca.pem':
            with database() as q:
                params=dict(parse_qsl(query))
                pin=service.first(q('SELECT remote_fingerprint FROM authorities WHERE id=%s',(service.number(params,'ca'),)))['remote_fingerprint'] if 'ca' in params else None
                ca=remote.root(pin) if pin else pki.registered_authority(q)[1]
            return Reply(200,ca.public_bytes(serialization.Encoding.PEM).decode(),'application/x-pem-file',{'Content-Disposition':'attachment; filename="ca.pem"'})
        if method=='GET' and path in ('/crl.pem','/api/crl/info'):
            with database() as q:
                params=dict(parse_qsl(query))
                pin=service.first(q('SELECT remote_fingerprint FROM authorities WHERE id=%s',(service.number(params,'ca'),)))['remote_fingerprint'] if 'ca' in params else None
                crl=crl_cache.current(q,pin)
                if path=='/api/crl/info':
                    return json_reply(dict(last_update=crl.last_update_utc.isoformat(),next_update=crl.next_update_utc.isoformat(),count=len(crl)))
                actor=None
                if token:
                    actor_rows=q('SELECT user_id FROM sessions WHERE token_hash=%s AND expires_at>now()',(token_hash(token),))
                    actor=actor_rows[0]['user_id'] if actor_rows else None
                service.log(q,actor,'Скачивание CRL')
                return Reply(200,crl.public_bytes(serialization.Encoding.PEM).decode(),'application/x-pem-file',{'Content-Disposition':'attachment; filename="crl.pem"'})
        if method=='GET' and path=='/health':
            checks={}
            registered=None
            try:
                with database() as q:
                    q('SELECT 1 AS ok')
                    rows=q('SELECT fingerprint FROM installation_ca')
                    registered=rows[0]['fingerprint'] if rows else None
                checks['db']='ok'
            except Exception:
                checks['db']='error'
            try:
                _,cert=pki.load_ca()
                from cryptography.hazmat.primitives import hashes
                matches=cert.fingerprint(hashes.SHA256()).hex()==registered
                checks['ca']='ok' if matches or checks['db']=='error' else 'identity mismatch'
            except Exception:
                checks['ca']='unavailable or invalid'
            ok=all(v=='ok' for v in checks.values())
            return json_reply({'status':'ok' if ok else 'error','checks':checks},200 if ok else 503)
        if path not in ('/','/login') and not path.startswith('/api/'):raise service.Problem('Адрес не найден',404)
        if path=='/login' and method=='GET':return Reply(200,ui.render('login',{}))
        data=dict(parse_qsl(query,keep_blank_values=True))
        if method=='POST':
            if len(body)>16384:raise service.Problem('Слишком большой запрос',413)
            try:
                if headers.get('content-type','').split(';')[0]=='application/json':
                    data=json.loads(body)
                elif headers.get('content-type','').split(';')[0]=='application/x-www-form-urlencoded':
                    data=dict(parse_qsl(body.decode(),keep_blank_values=True))
                else:raise service.Problem('Ожидается JSON или HTML-форма',415)
            except (ValueError,UnicodeError):raise service.Problem('Ошибка формата запроса')
            if not isinstance(data,dict) or any(isinstance(x,(dict,list)) for x in data.values()):raise service.Problem('Ожидаются поля формы')
            if name=='login' and set(data)-{'login','password'}:raise service.Problem('Неизвестные поля')
        with database() as q:
            if name=='login' and method=='POST':
                new=service.login(q,data)
                if not new:raise service.Problem('Неверный логин или пароль',401)
                reply=Reply(303,'',headers={'Location':'/'}) if html else json_reply({'csrf':csrf_value(new)})
                reply.headers['Set-Cookie']=cookie(new,28800)
                return reply
            user=service.identity(q,token);uid=user['id']
            if path=='/':return Reply(303,'',headers={'Location':'/api/'+home(user)})
            if method=='GET':
                pem_route=re.fullmatch(r'/api/certificates/([0-9]+)/pem',path)
                if pem_route:
                    cid=pem_route[1]
                    cert=service.page(q,user,'certificate_pem',{'id':cid})
                    return Reply(200,cert['pem'],'application/x-pem-file',{'Content-Disposition':f'attachment; filename="certificate-{cid}.pem"'})
                if name=='certificate_pem':
                    raise service.Problem('Адрес не найден',404)
                value=service.page(q,user,name,data)
                if name=='audit/export':
                    out=io.StringIO(newline='')
                    writer=csv.writer(out)
                    fields=('id','at','actor','actor_role','action','outcome','detail')
                    writer.writerow(fields)
                    for event in value['rows']:
                        row=[str(event[field]) if event[field] is not None else '' for field in fields]
                        writer.writerow(["'"+v if v.lstrip().startswith(('=','+','-','@')) else v for v in row])
                    return Reply(200,out.getvalue(),'text/csv; charset=utf-8',{'Content-Disposition':'attachment; filename="audit.csv"'})
                if name=='public_key':
                    import textwrap
                    encoded=''.join(value['encoded'].split())
                    pem='CertDesk-Name: '+value['source_name']+'\n-----BEGIN PUBLIC KEY-----\n'+'\n'.join(textwrap.wrap(encoded,64))+'\n-----END PUBLIC KEY-----\n'
                    return Reply(200,pem,'application/x-pem-file',{'Content-Disposition':f'attachment; filename="key-{value["id"]}.public.pem"'})
                return Reply(200,ui.render(name,value,user,data,csrf)) if html else json_reply(value)
            if method!='POST':raise service.Problem('Метод не поддерживается',405)
            if not hmac.compare_digest(csrf.encode(),str(data.pop('_csrf',headers.get('x-csrf-token',''))).encode()):
                raise service.Problem('Неверный токен формы. Обновите страницу.',403)
            if name=='logout':
                q('DELETE FROM sessions WHERE token_hash=%s',(token_hash(token),))
                service.log(q,uid,'Выход из системы')
                return Reply(303,'',headers={'Location':'/login','Set-Cookie':cookie('',0)}) if html else Reply(200,'{}','application/json',{'Set-Cookie':cookie('',0)})
            if user['role']=='auditor':
                raise service.Problem('Роль аудитора разрешает только чтение',403)
            allowed={'owner':{'id','name'},'algorithm':{'name','active'},'key':{'owner_id','label','source_name','public_key','expires_on'},'authority':{'id','name','code','active','remote_fingerprint'},
                     'create_request':{'kind','ca_id','key_id','target_id','reason'},
                     'create_user':{'login','password','name','role'},'update_user':{'id','role','active'}}
            allowed['generated_key']={'label','source_name','spki_pem','signature','challenge','expires_on'}
            emergency=re.fullmatch(r'/api/keys/([0-9]+)/compromise',path)
            if emergency:
                if data:
                    raise service.Problem('Лишние параметры запроса')
                name='compromise'
                data={'id':emergency[1]}
            elif name=='compromise':
                raise service.Problem('Адрес не найден',404)
            if set(data)-allowed.get(name,{'id'}):raise service.Problem('Неизвестные поля запроса')
            dest,rid=service.mutate(q,user,name,data)
            url='/api/'+dest+(('?id='+str(rid)) if dest=='request' else '')
            if name=='generated_key' and not html:
                row=service.page(q,user,'keys',{'id':rid})['keys'][0]
                return json_reply({'id':rid,'key':row})
            return Reply(303,'',headers={'Location':url}) if html else json_reply({'id':rid,'location':url})
    except Exception as exc:
        issue=exc if isinstance(exc,service.Problem) else error_kind(exc)
        if issue.status>=500:LOG.error('Ошибка обработки %s (%s)',name[:80],type(exc).__name__)
        if issue.status in (401,403,409,422,503):
            try:
                with database() as q:
                    if issue.status>=500:
                        q('INSERT INTO incidents(component,detail) VALUES(%s,%s)',('API','Ошибка при обработке операции'))
                    elif issue.status in (403,409,422) or method=='POST':
                        action='Отказ в доступе' if issue.status in (401,403) else 'Операция отклонена'
                        q("INSERT INTO audit(actor_id,action,detail,outcome) VALUES(%s,%s,%s,'denied')",
                          (uid,action,f'{issue.status} {method} {name[:80]}'))
            except Exception:LOG.error('База данных недоступна для записи события')
        if html and issue.status==401 and name!='login':return Reply(303,'',headers={'Location':'/login'})
        if not html:return json_reply({'detail':str(issue)},issue.status)
        sections={'key':'keys','authority':'authorities','algorithm':'directory','owner':'directory',
                  'approve':'requests','reject':'requests','execute':'requests','create_request':'requests',
                  'create_user':'users','update_user':'users','read':'notifications','reports':'reports'}
        back=sections.get(name,home(user)) if user else 'login'
        if issue.status==403:back=home(user)
        return Reply(issue.status,ui.render('error',dict(message=str(issue),back=back),user,csrf=csrf))
