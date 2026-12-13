"""Выпуск сертификатов и списков отзыва внутренним удостоверяющим центром."""
import fcntl
import hashlib
import os
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def ca_directory():
    """Возвращает путь к каталогу внутреннего УЦ."""
    return Path(os.getenv('CERTDESK_DATA','certdesk_data'))/'ca'


def key_id(public):
    """Формирует идентификатор открытого ключа из хеша его DER-представления."""
    der=public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    return x509.SubjectKeyIdentifier(hashlib.sha256(der).digest())


def usage(ca):
    """Задаёт допустимые операции с ключом для УЦ или конечного владельца."""
    return x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=not ca,
                         data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,
                         encipher_only=False,decipher_only=False)


def load_ca():
    """Загружает и проверяет закрытый ключ и сертификат внутреннего УЦ."""
    path=ca_directory()
    private=serialization.load_pem_private_key((path/'ca.key').read_bytes(),password=None)
    cert=x509.load_pem_x509_certificate((path/'ca.pem').read_bytes())
    if key_id(private.public_key()) != key_id(cert.public_key()):
        raise ValueError('Ключ УЦ не соответствует сертификату')
    cert.verify_directly_issued_by(cert)
    now=datetime.now(timezone.utc)
    if not cert.not_valid_before_utc<=now<cert.not_valid_after_utc:
        raise ValueError('Срок действия УЦ не подходит')
    return private,cert


def initialize_ca(expected_fingerprint=None):
    """Создаёт или проверяет корневой сертификат и возвращает его отпечаток."""
    path=ca_directory()
    path.parent.mkdir(parents=True,exist_ok=True)
    with (path.parent/'.ca.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not path.exists() and not expected_fingerprint:
            key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
            name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,os.getenv('CA_COMMON_NAME','CertDesk Root CA'))])
            start=datetime.now(timezone.utc)
            try:
                end=start.replace(year=start.year+10)
            except ValueError:
                end=start.replace(year=start.year+10,day=28)
            cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                  .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
                  .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
                  .add_extension(usage(True),critical=True).add_extension(key_id(key.public_key()),critical=False)
                  .sign(key,hashes.SHA256()))
            with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
                stage=Path(tmp)/'ca'
                stage.mkdir(mode=0o700)
                with (stage/'ca.key').open('xb') as out:
                    os.fchmod(out.fileno(),0o600)
                    out.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                (stage/'ca.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
                stage.rename(path)
        _,cert=load_ca()
        fingerprint=cert.fingerprint(hashes.SHA256()).hex()
        if expected_fingerprint and expected_fingerprint!=fingerprint:
            raise ValueError('Сертификат УЦ отличается от зарегистрированного для этой базы')
        return fingerprint


def registered_authority(q):
    """Сверяет отпечаток внутреннего УЦ с записью в базе данных и возвращает ключ и сертификат."""
    private,cert=load_ca()
    rows=q('SELECT fingerprint FROM installation_ca')
    if not rows or rows[0]['fingerprint']!=cert.fingerprint(hashes.SHA256()).hex():
        raise RuntimeError('Отпечаток УЦ не соответствует установке')
    return private,cert


def issue(authority,public_der,label,at):
    """Выпускает подписанный сертификат X.509 для переданного открытого ключа."""
    key,ca=authority
    end=at+timedelta(days=365)
    if end>ca.not_valid_after_utc:
        raise ValueError('Срок нового сертификата выходит за срок УЦ')
    public=serialization.load_der_public_key(public_der)
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject).public_key(public)
          .serial_number(secrets.randbits(63) | (1<<63)).not_valid_before(at).not_valid_after(end)
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(usage(False),critical=True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
          .add_extension(key_id(public),critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(key_id(ca.public_key())),critical=False)
          .sign(key,hashes.SHA256()))
    return cert


def revocation_list(authority,rows):
    """Формирует и подписывает список отозванных сертификатов по записям реестра."""
    private,ca=authority
    now=datetime.now(timezone.utc).replace(microsecond=0)
    builder=(x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now)
             .next_update(now+timedelta(days=7))
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(key_id(ca.public_key())),critical=False))
    for row in rows:
        when=row['revoked_at']
        if isinstance(when,str):
            when=datetime.fromisoformat(when)
        reason={'superseded':x509.ReasonFlags.superseded,
                'key_compromise':x509.ReasonFlags.key_compromise}.get(row['revoked_reason'],x509.ReasonFlags.unspecified)
        revoked=(x509.RevokedCertificateBuilder().serial_number(int(row['serial'])).revocation_date(when)
                 .add_extension(x509.CRLReason(reason),critical=False).build())
        builder=builder.add_revoked_certificate(revoked)
    return builder.sign(private,hashes.SHA256())
