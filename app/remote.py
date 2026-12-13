"""Обмен данными с настроенными удалёнными удостоверяющими центрами."""
import base64
import http.client
import json
import os
import ssl
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID


def directory(pin):
    """Проверяет формат отпечатка и возвращает путь к профилю УЦ."""
    if len(pin) != 64 or any(c not in '0123456789abcdef' for c in pin):
        raise ValueError('Некорректный отпечаток УЦ')
    return Path(os.getenv('REMOTE_CA_DIR', '/run/remote-cas')) / pin


def profiles():
    """Сопоставляет отпечатки доступных удалённых УЦ с их названиями."""
    base = Path(os.getenv('REMOTE_CA_DIR', '/run/remote-cas'))
    if not base.exists():
        return {}
    result = {}
    for entry in sorted(base.iterdir()):
        if entry.is_dir() and len(entry.name)==64 and all(c in '0123456789abcdef' for c in entry.name):
            cert = root(entry.name)
            result[entry.name] = cert.subject.rfc4514_string() + ' · ' + entry.name[:12]
    return result


def root(pin):
    """Загружает корневой сертификат и сверяет его отпечаток с заданным."""
    cert = x509.load_pem_x509_certificate((directory(pin)/'issuer.pem').read_bytes())
    if cert.fingerprint(hashes.SHA256()).hex() != pin:
        raise ValueError('Отпечаток удалённого УЦ не совпадает')
    return cert


def call(pin, operation, payload):
    """Отправляет запрос агенту по HTTPS с взаимной аутентификацией и возвращает тело ответа."""
    files = directory(pin)
    url = urlsplit((files/'endpoint').read_text().strip())
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.path not in ('','/') or url.query or url.fragment:
        raise ValueError('Требуется HTTPS-адрес УЦ')
    tls = ssl.create_default_context(cafile=str(files/'server-trust.pem'))
    tls.load_cert_chain(files/'client.pem', files/'client.key')
    connection = http.client.HTTPSConnection(url.hostname, url.port or 443, context=tls, timeout=5)
    try:
        connection.request('POST','/v1/'+operation,json.dumps(payload,default=str).encode(),{'Content-Type':'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            raise OSError('Удалённый УЦ отклонил запрос')
        data = response.read(2*1024*1024+1)
        if len(data)>2*1024*1024:
            raise ValueError('Слишком большой ответ УЦ')
        return data
    finally:
        connection.close()


def issue(pin, operation, encoded, label):
    """Запрашивает сертификат у удалённого УЦ и проверяет полученный документ."""
    issuer = root(pin)
    cert = x509.load_pem_x509_certificate(call(pin,'issue',dict(operation=str(operation),spki=''.join(encoded.split()),label=label)))
    cert.verify_directly_issued_by(issuer)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if spki != base64.b64decode(encoded) or cert.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)]) or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Ответ УЦ не соответствует заявке')
    return cert


def crl(pin, rows):
    """Запрашивает подписанный список отзыва и проверяет его подпись."""
    issuer = root(pin)
    result = x509.load_pem_x509_crl(call(pin,'crl',{'revocations':rows}))
    if result.issuer != issuer.subject or not result.is_signature_valid(issuer.public_key()) or {r.serial_number for r in result} != {int(r['serial']) for r in rows}:
        raise ValueError('Неверный список отзыва УЦ')
    return result
