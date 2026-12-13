"""Проверка формата и параметров открытых ключей средствами OpenSSL."""
import base64
import binascii
import hashlib
import subprocess


RSA_BITS = (2048, 3072, 4096)
EC_CURVES = {'prime256v1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}
SUPPORTED = {f'RSA {bits}' for bits in RSA_BITS} | {f'ECDSA {curve}' for curve in EC_CURVES.values()}


def inspect_public_key(encoded):
    """Проверяет кодировку и профиль открытого ключа, возвращает алгоритм и отпечаток SHA-256."""
    if not isinstance(encoded, str) or not 0 < len(encoded) <= 8192:
        raise ValueError('Выберите файл открытого ключа.')
    try:
        der = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError('Некорректная кодировка открытого ключа.') from None

    def inspect(*options):
        """Передаёт ключ в OpenSSL и возвращает результат его обработки."""
        result = subprocess.run(
            ['openssl', 'pkey', '-pubin', '-inform', 'DER', *options],
            input=der, capture_output=True, timeout=5, check=False,
        )
        if result.returncode:
            raise ValueError('Ожидается действительный открытый ключ SPKI.')
        return result.stdout

    if inspect('-pubout', '-outform', 'DER') != der:
        raise ValueError('Файл должен содержать ровно один открытый ключ SPKI.')
    info = inspect('-pubcheck', '-text_pub', '-noout')
    lines = info.decode('ascii').splitlines()
    if b'Modulus:' in info and b'PSS parameter' not in info:
        for bits in RSA_BITS:
            if f'Public-Key: ({bits} bit)' in lines:
                return f'RSA {bits}', hashlib.sha256(der).hexdigest()
    for oid, curve in EC_CURVES.items():
        if f'ASN1 OID: {oid}' in lines:
            return f'ECDSA {curve}', hashlib.sha256(der).hexdigest()
    raise ValueError('Используйте RSA 2048/3072/4096 или ECDSA P-256/P-384/P-521.')
