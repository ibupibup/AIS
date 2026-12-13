#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
umask 077

compose=(docker compose --env-file .env -f compose.yaml)
case "${1:-}" in
    --remote-ca) compose+=(-f compose.remote.yaml) ;;
    --help|-h) echo 'Запуск: bash scripts/deploy.sh [--remote-ca]'; exit 0 ;;
    '') ;;
    *) echo 'Неизвестный параметр. См. --help.' >&2; exit 2 ;;
esac
(( $# <= 1 )) || exit 2
exec 9<.
flock -n 9 || { echo 'Развёртывание уже выполняется.' >&2; exit 1; }
docker compose version >/dev/null
docker info >/dev/null
stage=$(mktemp -d .deploy-XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT

if [[ ! -e .env ]]; then
    for variable in PG_PASSWORD INITIAL_SYSTEM_PASSWORD INITIAL_SECURITY_PASSWORD; do
        password=$(openssl rand -hex 32)
        printf '%s=%s\n' "$variable" "$password"
    done > "$stage/env"
    printf 'SEED_DEMO=0\n' >> "$stage/env"
    mv -- "$stage/env" .env
fi
chmod 600 .env
unset PG_PASSWORD INITIAL_SYSTEM_PASSWORD INITIAL_SECURITY_PASSWORD SEED_DEMO
"${compose[@]}" config --quiet

if [[ ! -e web-tls ]]; then
    mkdir "$stage/tls"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
        -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
        -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
        -keyout "$stage/tls/server.key" -out "$stage/tls/server.pem"
    cp "$stage/tls/server.pem" "$stage/tls/trust.pem"
    chmod 755 "$stage/tls"
    chmod 644 "$stage/tls/"*.pem
    "${compose[@]}" run --rm --no-deps -T --user 0:0 \
        -v "$PWD/$stage/tls/server.key:/new-server.key" --entrypoint chown db 65534:65534 /new-server.key
    mv -T -- "$stage/tls" web-tls
fi
for file in server.pem server.key trust.pem; do
    [[ -s web-tls/$file ]] || { echo "Отсутствует web-tls/$file." >&2; exit 1; }
done
openssl verify -purpose sslserver -verify_hostname localhost -CAfile web-tls/trust.pem \
    -untrusted web-tls/server.pem web-tls/server.pem
"${compose[@]}" build migrate web
"${compose[@]}" run --rm --no-deps -T web python -c \
    "import ssl; ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain('/run/web-tls/server.pem','/run/web-tls/server.key')"
"${compose[@]}" up -d --wait --wait-timeout 180
curl --noproxy '*' --cacert web-tls/trust.pem --fail --silent --show-error \
    --max-time 10 https://localhost:8000/health
printf '\nCertDesk готов: https://localhost:8000/\n'
