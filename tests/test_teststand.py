import os
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from scripts.teststand import setup


class StandSetupTests(unittest.TestCase):
    def test_repeat_keeps_issuer_and_tls_identities(self):
        """Проверяет сохранение УЦ и сертификатов TLS при повторной подготовке стенда."""
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, CERTDESK_DATA=work+'/issuer'):
            path = Path(work)
            server, profiles = path/'server', path/'profiles'
            server.mkdir()
            profiles.mkdir()
            mask = os.umask(0o077)
            try:
                pin = setup(server, profiles)
                client = profiles/pin
                identities = [server/'server.key', client/'client.key', client/'issuer.pem']
                before = [p.read_bytes() for p in identities]
                self.assertEqual(setup(server, profiles), pin)
                self.assertEqual(before, [p.read_bytes() for p in identities])
                self.assertEqual((server/'server.pem').read_bytes(), (client/'server-trust.pem').read_bytes())
                self.assertEqual((client/'client.pem').read_bytes(), (server/'client-trust.pem').read_bytes())
                for folder, name in [(server,'server'), (client,'client')]:
                    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(folder/(name+'.pem'),folder/(name+'.key'))
            finally:
                os.umask(mask)
