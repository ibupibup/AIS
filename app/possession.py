"""Проверка владения закрытым ключом в текущем сеансе."""
import base64
import hashlib
import hmac
import re

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


def verified_spki(user_id, session_id, challenge, pem, signature):
    """Проверяет подпись данных сеанса и возвращает открытый ключ в формате SPKI с кодировкой Base64."""
    if not isinstance(challenge, str) or not hmac.compare_digest(challenge.encode(), session_id.encode()):
        raise ValueError('Подтверждение относится к другому сеансу.')
    if not isinstance(pem, str) or not isinstance(signature, str) or not signature:
        raise ValueError('Укажите открытый ключ и подпись для подтверждения владения.')
    match = re.fullmatch(r'-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----\s*', pem)
    if not match:
        raise ValueError('Ожидается открытый ключ SPKI в формате PEM.')
    try:
        der = base64.b64decode(''.join(match[1].splitlines()), validate=True)
        public = serialization.load_der_public_key(der)
        if public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != der:
            raise ValueError
        sig = base64.b64decode(signature, validate=True)
        message = (str(user_id) + session_id + hashlib.sha256(der).hexdigest()).encode('ascii')
        if isinstance(public, rsa.RSAPublicKey):
            public.verify(sig, message, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(public, ec.EllipticCurvePublicKey):
            size = (public.key_size + 7) // 8
            if len(sig) != size * 2:
                raise ValueError
            r = int.from_bytes(sig[:size], 'big')
            s = int.from_bytes(sig[size:], 'big')
            public.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        else:
            raise ValueError
    except (ValueError, InvalidSignature, UnsupportedAlgorithm):
        raise ValueError('Подтверждение владения открытым ключом не прошло проверку.') from None
    return base64.b64encode(der).decode('ascii')
