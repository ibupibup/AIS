import hashlib
import hmac
import secrets


def password_hash(password, salt=None):
    """Вычисляет хеш пароля с переданной или случайно созданной солью."""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1)
    return salt + ':' + digest.hex()


def matches(password, stored):
    """Проверяет пароль по сохранённому хешу с помощью сравнения за постоянное время."""
    return hmac.compare_digest(password_hash(password, stored.split(':')[0]), stored)


def token_hash(token):
    """Вычисляет хеш SHA-256 токена сеанса для хранения в базе данных."""
    return hashlib.sha256(token.encode()).hexdigest()
