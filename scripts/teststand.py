"""Подготовка тестового стенда в контейнере."""
import os
from pathlib import Path
import tempfile
import subprocess
from app import pki


def identity(path, name, usage):
    """Создаёт комплект файлов TLS и повторно использует его при последующих запусках."""
    bundle = path / 'identity'
    if not bundle.exists():
        with tempfile.TemporaryDirectory(dir=path) as staging:
            pair = Path(staging) / 'identity'
            pair.mkdir()
            args = ['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:3072',
                    '-nodes', '-days', '365', '-subj', '/CN=' + name,
                    '-addext', 'extendedKeyUsage=' + usage,
                    '-addext', 'basicConstraints=critical,CA:FALSE',
                    '-keyout', str(pair/'key'), '-out', str(pair/'cert')]
            if usage == 'serverAuth':
                args += ['-addext', 'subjectAltName=DNS:agent']
            subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            pair.rename(bundle)
    return bundle


def setup(server, profiles):
    """Подготавливает удостоверяющий центр и транспортные сертификаты тестового стенда."""
    os.umask(0o077)
    existing = [p.name for p in profiles.iterdir() if len(p.name) == 64]
    if len(existing) > 1:
        raise ValueError('Ожидался один профиль тестового УЦ')
    pin = pki.initialize_ca(existing[0] if existing else None)
    client = profiles / pin
    client.mkdir(exist_ok=True)
    s = identity(server, 'agent', 'serverAuth')
    c = identity(client, 'test-web', 'clientAuth')
    for source, target in [(s/'key',server/'server.key'), (s/'cert',server/'server.pem'),
                           (c/'key',client/'client.key'), (c/'cert',client/'client.pem'),
                           (c/'cert',server/'client-trust.pem'), (s/'cert',client/'server-trust.pem'),
                           (pki.ca_directory()/'ca.pem',client/'issuer.pem')]:
        data = source.read_bytes()
        if not target.exists() or target.read_bytes() != data:
            tmp = target.with_suffix('.tmp')
            tmp.write_bytes(data)
            tmp.replace(target)
    (client/'endpoint').write_text('https://agent:8443')
    return pin


if __name__ == '__main__':
    print(setup(Path('/run/ca-tls'), Path('/run/remote-cas')))
