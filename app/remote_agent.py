"""Обработка запросов на подпись через закрытый API удалённого УЦ."""
import base64
import hashlib
import json
import os
import sqlite3
import ssl
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import FastAPI, HTTPException, Request, Response
import uvicorn

from . import pki
from .public_keys import inspect_public_key

api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def sign(operation, payload):
    """Подписывает список отзыва или выдаёт сертификат с учётом повторных запросов."""
    authority = pki.load_ca()
    if operation == 'crl':
        rows = payload['revocations']
        if not isinstance(rows, list):
            raise ValueError('invalid CRL')
        return pki.revocation_list(authority, rows).public_bytes(Encoding.PEM)
    if operation != 'issue':
        raise HTTPException(404)
    operation_id = str(UUID(payload['operation']))
    label = payload['label']
    if not isinstance(label, str) or not 1 <= len(label) <= 64:
        raise ValueError('invalid CN')
    encoded = payload['spki']
    inspect_public_key(encoded)
    der = base64.b64decode(encoded, validate=True)
    digest = hashlib.sha256(label.encode() + b'\0' + der).hexdigest()
    with closing(sqlite3.connect(pki.ca_directory() / 'issued.sqlite')) as db, db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS issued (operation TEXT PRIMARY KEY, digest TEXT NOT NULL, pem BLOB NOT NULL)')
        existing = db.execute('SELECT digest,pem FROM issued WHERE operation=?', (operation_id,)).fetchone()
        if existing:
            if digest != existing[0]:
                raise HTTPException(409)
            return existing[1]
        cert = pki.issue(authority, der, label, datetime.now(timezone.utc).replace(microsecond=0))
        pem = cert.public_bytes(Encoding.PEM)
        db.execute('INSERT INTO issued VALUES (?,?,?)', (operation_id, digest, pem))
        return pem


@api.post('/v1/{operation}')
async def post(operation: str, request: Request):
    """Принимает запрос к агенту и возвращает подписанный документ в формате PEM."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 1024 * 1024:
            raise HTTPException(413)
        body.extend(chunk)
    try:
        pem = sign(operation, json.loads(body))
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise HTTPException(400, 'Invalid signing request') from error
    return Response(pem, media_type='application/x-pem-file')


if __name__ == '__main__':
    os.umask(0o077)
    directory = Path('/run/ca-tls')
    pki.load_ca()
    uvicorn.run(api, host='0.0.0.0', port=8443, ssl_certfile=str(directory/'server.pem'),
                ssl_keyfile=str(directory/'server.key'), ssl_ca_certs=str(directory/'client-trust.pem'),
                ssl_cert_reqs=ssl.CERT_REQUIRED, limit_concurrency=16)
