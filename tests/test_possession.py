import base64
import hashlib
import unittest
from pathlib import Path
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.possession import verified_spki


def proof(key, user_id, session_id):
    """Подписывает тестовые данные пользователя и сеанса указанным ключом."""
    public=key.public_key()
    der=public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    msg=(str(user_id)+session_id+hashlib.sha256(der).hexdigest()).encode()
    if isinstance(key,ec.EllipticCurvePrivateKey):
        size=(key.key_size+7)//8
        r,s=utils.decode_dss_signature(key.sign(msg,ec.ECDSA(hashes.SHA256())))
        signature=r.to_bytes(size,'big')+s.to_bytes(size,'big')
    else:
        signature=key.sign(msg,padding.PKCS1v15(),hashes.SHA256())
    return dict(spki_pem=public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode(),challenge=session_id,signature=base64.b64encode(signature).decode())


class PossessionTests(unittest.TestCase):
    def test_signature_bound_to_key_user_and_session(self):
        """Проверяет привязку подписи к ключу, пользователю и сеансу."""
        for key in (rsa.generate_private_key(public_exponent=65537,key_size=2048),ec.generate_private_key(ec.SECP521R1())):
            with self.subTest(key=key.key_size):
                p=proof(key,7,'session')
                def verify(uid=7,sid='session',**overrides):
                    """Проверяет доказательство владения с заменой выбранных параметров."""
                    v=p|overrides
                    return verified_spki(uid,sid,v['challenge'],v['spki_pem'],v['signature'])
                self.assertTrue(verify())
                for invalid in (dict(uid=8),dict(sid='other'),dict(signature=''),dict(challenge='other')):
                    with self.assertRaises(ValueError):
                        verify(**invalid)
