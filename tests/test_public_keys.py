import base64
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.public_keys import inspect_public_key


class PublicKeyTests(unittest.TestCase):
    def pair(self, *options):
        """Создаёт тестовую пару ключей OpenSSL и экспортирует её компоненты."""
        secret = subprocess.run(['openssl','genpkey',*options], capture_output=True, check=True).stdout
        def export(*args):
            """Экспортирует ключ с указанными параметрами в формате DER."""
            return subprocess.check_output(['openssl','pkey','-outform','DER',*args],input=secret)
        return export('-pubout'), export()

    def test_supported_profiles(self):
        """Проверяет распознавание поддерживаемых профилей RSA и ECDSA."""
        for options, expected in [
            * [(['-algorithm','RSA','-pkeyopt',f'rsa_keygen_bits:{size}'],f'RSA {size}') for size in (2048,3072,4096)],
            * [(['-algorithm','EC','-pkeyopt','ec_paramgen_curve:'+curve],'ECDSA '+curve) for curve in ('P-256','P-384','P-521')]
        ]:
            with self.subTest(profile=expected):
                public, private = self.pair(*options)
                self.assertEqual(inspect_public_key(base64.b64encode(public).decode()),
                                 (expected,hashlib.sha256(public).hexdigest()))
                for bad in [private,public+private]:
                    with self.assertRaises(ValueError):
                        inspect_public_key(base64.b64encode(bad).decode())

    def test_other_curve(self):
        """Проверяет отклонение ключа на неподдерживаемой эллиптической кривой."""
        public,_ = self.pair('-algorithm','EC','-pkeyopt','ec_paramgen_curve:secp256k1')
        with self.assertRaises(ValueError):
            inspect_public_key(base64.b64encode(public).decode())

    def test_metadata_only_or_invalid_base64(self):
        """Проверяет отклонение отсутствующего, слишком длинного или некорректного значения Base64."""
        for value in [None,'','not%base64','A'*10000]:
            with self.assertRaises(ValueError):
                inspect_public_key(value)


if __name__=='__main__':
    unittest.main()
