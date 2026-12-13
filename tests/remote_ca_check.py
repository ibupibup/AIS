"""Интеграционная проверка удалённого УЦ с временной базой PostgreSQL."""
import base64
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from offline_check import Standalone
from app import pki, remote, service
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def run_test(temp):
    """Запускает отдельный HTTPS-агент и проверяет операции с удалённым УЦ."""
    ca_env=dict(os.environ,CERTDESK_DATA=str(temp/'issuer'),CA_COMMON_NAME='Remote test CA')
    pin=subprocess.check_output([sys.executable,'-c','from app.pki import initialize_ca; print(initialize_ca())'],env=ca_env,text=True).strip()
    os.environ.update(CERTDESK_DATA=str(temp/'central'),SEED_DEMO='1',REMOTE_CA_DIR=str(temp))
    files=remote.directory(pin)
    files.mkdir()
    shutil.copy(temp/'issuer/ca/ca.pem',files/'issuer.pem')
    for name in ('server','client'):
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+name,
                        '-addext','subjectAltName=IP:127.0.0.1','-keyout',str(files/(name+'.key')),
                        '-out',str(files/(name+'.pem'))],stderr=subprocess.DEVNULL,check=True)
    shutil.copy(files/'server.pem',files/'server-trust.pem')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=sock.getsockname()[1]
        sock.listen()
        agent=subprocess.Popen([sys.executable,'-m','uvicorn','app.remote_agent:api','--fd',str(sock.fileno()),
                    '--ssl-keyfile',str(files/'server.key'),'--ssl-certfile',str(files/'server.pem'),
                    '--ssl-ca-certs',str(files/'client.pem'),'--ssl-cert-reqs','2'],pass_fds=(sock.fileno(),),env=ca_env)
    (files/'endpoint').write_text(f'https://127.0.0.1:{port}')
    try:
        db=Standalone(temp/'db')
        try:
            cert_key=ec.generate_private_key(ec.SECP256R1()).public_key()
            encoded=base64.b64encode(cert_key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
            op=uuid4()
            cert=remote.issue(pin,op,encoded,'Example')
            assert cert==remote.issue(pin,op,encoded,'Example')
            try:remote.issue(pin,op,encoded,'Changed')
            except OSError:pass
            else:raise AssertionError('conflicting retry accepted')
            conn=http.client.HTTPSConnection('127.0.0.1',port,timeout=3,context=ssl.create_default_context(cafile=str(files/'server.pem')))
            try:
                conn.request('POST','/v1/issue',b'{}')
                conn.getresponse()
            except OSError:pass
            else:raise AssertionError('client certificate not required')
            finally:conn.close()
            with db.connect() as q:
                officer=q("SELECT * FROM users WHERE role='security' ORDER BY id LIMIT 1")[0]
                rows=service.page(q,officer,'authorities',{})['rows']
                assert [row['remote_fingerprint'] for row in rows]==[None,pin]
                ca=rows[1]['id']
                user=q("SELECT * FROM users WHERE login='alice'")[0]
                ras=q("SELECT * FROM users WHERE role='ra_officer' ORDER BY id")
                _,kid=service.mutate(q,user,'key',dict(public_key=encoded,source_name='Test key'))
            def request(kind,target=None):
                """Создаёт заявку, проводит её через согласование и возвращает связанные сертификаты."""
                with db.connect() as q:
                    _,rid=service.mutate(q,user,'create_request',dict(kind=kind,ca_id=ca,key_id=kid,target_id=target,reason='test'))
                    service.mutate(q,ras[0],'approve',dict(id=rid))
                with db.connect() as q:
                    service.mutate(q,ras[1],'execute',dict(id=rid))
                    return q('SELECT * FROM certificates WHERE request_id=%s',(rid,))
            old=request('issue')[0]
            x509.load_pem_x509_certificate(old['pem'].encode()).verify_directly_issued_by(remote.root(pin))
            new=request('renew',old['id'])[0]
            request('revoke',new['id'])
            from app.http import handle
            scoped=handle('GET','/crl.pem','ca='+str(ca),{},database=db.connect)
            assert scoped.status==200, scoped.body
            crl=x509.load_pem_x509_crl(scoped.body.encode())
            assert crl.is_signature_valid(remote.root(pin).public_key())
            assert {r.serial_number for r in crl}=={int(old['serial']),int(new['serial'])}
            local=handle('GET','/crl.pem','',{},database=db.connect)
            assert not ({r.serial_number for r in x509.load_pem_x509_crl(local.body.encode())} & {r.serial_number for r in crl})
            agent.terminate()
            agent.wait(timeout=10)
            try:request('issue')
            except OSError:pass
            else:raise AssertionError('offline agent accepted')
            with db.connect() as q:
                assert q('SELECT state FROM requests WHERE ca_id=%s ORDER BY id DESC LIMIT 1',(ca,))[0]['state']=='approved'
            from app.bootstrap import initialize
            extra_env=dict(ca_env,CERTDESK_DATA=str(temp/'second'))
            second=subprocess.check_output([sys.executable,'-c','from app.pki import initialize_ca; print(initialize_ca())'],env=extra_env,text=True).strip()
            second_profile=remote.directory(second)
            second_profile.mkdir()
            shutil.copy(temp/'second/ca/ca.pem',second_profile/'issuer.pem')
            with db.connect() as q:
                initialize(q)
                initialize(q)
                rows=service.page(q,officer,'authorities',{})['rows']
                assert {r['remote_fingerprint'] for r in rows}=={None,pin,second} and len(rows)==3
            files.rename(temp/'removed-profile')
            with db.connect() as q:
                initialize(q)
                rows=service.page(q,officer,'authorities',{})['rows']
                assert {r['remote_fingerprint'] for r in rows}=={None,second}
                assert q('SELECT ca_id FROM certificates WHERE id=%s',(old['id'],))[0]['ca_id']==ca
            print('PASS: mTLS, retry/conflict, issuer signature, issue/renew/revoke, CRL isolation, offline rollback')
        finally:db.close()
    finally:
        if agent.poll() is None:agent.terminate()
        agent.wait(timeout=10)


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as work:run_test(Path(work))
