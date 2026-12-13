from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import os
import sys
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import pki
from app.http import handle
from contextlib import contextmanager


class AuthorityHealthTests(unittest.TestCase):
    def test_expired_authority_fails_health(self):
        """Проверяет, что истёкший сертификат УЦ приводит к ошибке проверки готовности."""
        with TemporaryDirectory() as tmp, patch.dict(os.environ,CERTDESK_DATA=tmp):
            fingerprint=pki.initialize_ca()
            key,root=pki.load_ca()
            now=datetime.now(timezone.utc)
            expired=(x509.CertificateBuilder().subject_name(root.subject).issuer_name(root.subject)
                     .serial_number(1).public_key(key.public_key()).not_valid_before(now-timedelta(days=2))
                     .not_valid_after(now-timedelta(days=1)).sign(key,hashes.SHA256()))
            (pki.ca_directory()/'ca.pem').write_bytes(expired.public_bytes(serialization.Encoding.PEM))
            @contextmanager
            def database():
                """Подменяет запрос к базе данных выдачей заданного отпечатка УЦ."""
                yield lambda sql: [{'fingerprint':fingerprint}]
            reply=handle('GET','/health','',{},database=database)
            self.assertEqual(reply.status,503)
            self.assertIn('unavailable or invalid',reply.body)
