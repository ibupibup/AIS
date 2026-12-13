"""Проверка клиентских обработчиков и кодирования PKCS#8 в JavaScriptCore."""
import ctypes
from ctypes.util import find_library
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT=Path(__file__).resolve().parents[1]


class KeyClientTests(unittest.TestCase):
    def setUp(self):
        """Загружает JavaScriptCore и создаёт контекст выполнения теста."""
        library=find_library('javascriptcoregtk-4.1')
        if not library:
            self.skipTest('JavaScriptCoreGTK 4.1 is required')
        self.js=ctypes.CDLL(library)
        ptr=ctypes.c_void_p
        self.js.jsc_context_new.restype=ptr
        self.js.jsc_context_evaluate.argtypes=[ptr,ctypes.c_char_p,ctypes.c_ssize_t]
        self.js.jsc_context_evaluate.restype=ptr
        self.js.jsc_value_to_string.argtypes=[ptr]
        self.js.jsc_value_to_string.restype=ctypes.c_char_p
        self.ctx=self.js.jsc_context_new()
        self.evaluate((ROOT/'app'/'pkcs8.js').read_text())

    def evaluate(self,source):
        """Выполняет JavaScript в тестовом контексте и проверяет наличие исключений."""
        value=self.js.jsc_context_evaluate(self.ctx,source.encode(),-1)
        return self.js.jsc_value_to_string(value).decode()

    def test_generation_and_registration(self):
        """Проверяет создание, экспорт и регистрацию ключа в имитации браузера."""
        self.evaluate((ROOT/'tests'/'key_client_fixture.js').read_text())
        self.evaluate((ROOT/'app'/'keys.js').read_text())
        self.evaluate('exercise().then(x=>result=x,e=>result=String(e))')
        self.assertEqual(self.evaluate('result'),'passed')

    def test_encrypted_pkcs8_openssl_roundtrip(self):
        """Проверяет расшифровку экспортированного ключа PKCS#8 средствами OpenSSL."""
        password=b'local test'
        salt=bytes(range(16))
        iv=bytes(reversed(range(16)))
        key=ec.generate_private_key(ec.SECP256R1())
        clear=key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        aes=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=600000).derive(password)
        pad=padding.PKCS7(128).padder()
        enc=Cipher(algorithms.AES(aes),modes.CBC(iv)).encryptor()
        encrypted=enc.update(pad.update(clear)+pad.finalize())+enc.finalize()
        args=','.join('Uint8Array.from('+json.dumps(list(v))+')' for v in (salt,iv,encrypted))
        package=bytes(json.loads(self.evaluate('JSON.stringify(Array.from(encryptedPkcs8('+args+')))')))
        with tempfile.NamedTemporaryFile() as f:
            f.write(package)
            f.flush()
            cmd=['openssl','pkey','-in',f.name,'-inform','DER','-pubout','-outform','DER','-passin','stdin']
            good=subprocess.run(cmd,input=password+b'\n',capture_output=True,check=True)
            self.assertEqual(good.stdout,key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
            self.assertNotEqual(subprocess.run(cmd,input=b'wrong\n',capture_output=True).returncode,0)
