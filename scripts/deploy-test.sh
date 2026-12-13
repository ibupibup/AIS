#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
state=.test-stand
mkdir -p "$state"
exec 9>"$state/lock"
flock -n 9 || { echo 'Другой запуск скрипта ещё работает.' >&2; exit 1; }
docker info >/dev/null
if [[ ! -s "$state/env" ]]; then
    password=$(openssl rand -hex 32)
    printf 'PG_PASSWORD=%s\n' "$password" > "$state/env.new"
    mv "$state/env.new" "$state/env"
fi
unset PG_PASSWORD
compose=(docker compose --env-file "$state/env" -p ais-test -f compose.yaml -f compose.test.yaml)
"${compose[@]}" config --quiet
"${compose[@]}" build web
"${compose[@]}" run --rm --no-deps setup
"${compose[@]}" up -d --wait --wait-timeout 120 db agent web
"${compose[@]}" exec -T web python - <<'PY'
from time import sleep
from urllib.request import urlopen
from app import remote
from app.store import connect

pin, = remote.profiles()
with connect() as q:
    ca = q('SELECT id,active FROM authorities WHERE configured AND remote_fingerprint=%s', (pin,))[0]
    if not ca['active']:
        raise RuntimeError('Тестовый удалённый УЦ отключён')
for attempt in range(10):
    try:
        with urlopen(f"http://localhost:8000/crl.pem?ca={ca['id']}", timeout=10) as response:
            assert response.read().startswith(b'-----BEGIN X509 CRL-----')
        break
    except OSError:
        if attempt == 9:
            raise
        sleep(1)
PY
printf 'Стенд готов: http://127.0.0.1:%s/\nУЦ в справочнике: один внутренний и один удалённый\n' "${TEST_PORT:-18080}"
