"""Установка и обновление схемы базы данных."""
import os
from pathlib import Path

from . import remote
from .pki import initialize_ca
from .security import password_hash

SQL=Path(__file__).resolve().parents[1]/'sql'


def script(q,path):
    """Выполняет SQL-скрипт в транзакции вызывающего кода."""
    sql=path.read_text().strip().removeprefix('BEGIN;').removesuffix('COMMIT;')
    q(sql)


def initialize(q):
    """Применяет новые миграции, создаёт начальные учётные записи и синхронизирует сведения об УЦ."""
    q('SELECT pg_advisory_xact_lock(447013)')
    if not q("SELECT to_regclass('users') AS table_name")[0]['table_name']:
        script(q,SQL/'001_schema.sql')
    q('CREATE TABLE IF NOT EXISTS schema_migrations(name text PRIMARY KEY)')
    applied={r['name'] for r in q('SELECT name FROM schema_migrations')}
    for migration in sorted(SQL.glob('*.sql')):
        if migration.name.startswith('001') or migration.name in applied:
            continue
        if migration.name == '014_normalize.sql' and os.getenv('SEED_DEMO','0') == '1' and not q('SELECT id FROM users LIMIT 1'):
            script(q,SQL/'demo'/'002_demo.sql')
        script(q,migration)
        q('INSERT INTO schema_migrations VALUES(%s) ON CONFLICT DO NOTHING',(migration.name,))
    if not q('SELECT id FROM users LIMIT 1'):
        for role in ('system','security'):
            password=os.getenv('INITIAL_'+role.upper()+'_PASSWORD','')
            if len(password)<12:
                raise ValueError('Для первого запуска необходим INITIAL_'+role.upper()+'_PASSWORD (от 12 символов)')
            q('INSERT INTO users(login,password_hash,role) VALUES(%s,%s,%s)',(role,password_hash(password),role))
    state=q('SELECT fingerprint FROM installation_ca')
    fingerprint=initialize_ca(state[0]['fingerprint'] if state else None)
    q('INSERT INTO installation_ca VALUES(true,%s) ON CONFLICT DO NOTHING',(fingerprint,))
    profiles=remote.profiles()
    q('UPDATE authorities SET configured=false WHERE remote_fingerprint IS NOT NULL AND configured')
    for pin,name in profiles.items():
        q("""INSERT INTO authorities(code,name,remote_fingerprint) VALUES(%s,%s,%s)
             ON CONFLICT(remote_fingerprint) DO UPDATE SET configured=true""",
          ('CA-'+pin[:32],name,pin))


def provision(query):
    """Настраивает роли PostgreSQL, обновляет схему и назначает права приложению."""
    query('SELECT pg_advisory_xact_lock(447013)')
    script(query, SQL/'provision-roles.txt')
    query('GRANT USAGE ON SCHEMA public TO certdesk_web')
    query('SET LOCAL ROLE certdesk_migrate')
    initialize(query)
    script(query, SQL/'runtime-grants.txt')


if __name__ == '__main__':
    from .store import connect
    with connect() as query:
        provision(query)
