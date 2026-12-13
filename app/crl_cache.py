from datetime import datetime, timedelta, timezone
from threading import Lock
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from . import pki, remote

_issuer_locks = {}
_locks_guard = Lock()
_entries = {}


def current(q, pin):
    """Возвращает актуальный список отозванных сертификатов и при необходимости обновляет кэш выбранного УЦ."""
    with _locks_guard:
        issuer_lock = _issuer_locks.setdefault(pin, Lock())
    with issuer_lock:
        if pin:
            issuer = remote.root(pin)
        else:
            issuer = x509.load_pem_x509_certificate((pki.ca_directory()/'ca.pem').read_bytes())
            expected = q('SELECT fingerprint FROM installation_ca')[0]['fingerprint']
            if issuer.fingerprint(hashes.SHA256()).hex() != expected:
                raise RuntimeError('Отпечаток УЦ не соответствует установке')
        now = datetime.now(timezone.utc)
        if not issuer.not_valid_before_utc <= now < issuer.not_valid_after_utc:
            raise ValueError('Истёк срок действия УЦ')
        key = issuer.fingerprint(hashes.SHA256())
        version = q('SELECT version FROM crl_generation')[0]['version']
        cached = _entries.get(key)
        if cached and cached[0] == version and cached[1].next_update_utc > datetime.now(timezone.utc) + timedelta(minutes=5):
            return cached[1]
        rows = q('SELECT c.serial,c.revoked_at,c.revoked_reason FROM certificates c JOIN authorities a ON a.id=c.ca_id WHERE c.revoked_at IS NOT NULL AND c.pem IS NOT NULL AND a.remote_fingerprint IS NOT DISTINCT FROM %s::text ORDER BY c.id',(pin,))
        result = remote.crl(pin, rows) if pin else pki.revocation_list(pki.registered_authority(q), rows)
        _entries[key] = (version, result)
        return result
