import os
from contextlib import contextmanager


@contextmanager
def connect():
    """Открывает соединение с PostgreSQL и предоставляет функцию запросов в рамках транзакции."""
    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(os.getenv('DATABASE_URL',''), sslmode='verify-full', row_factory=dict_row, options='-c timezone=UTC') as db:
        def run(sql, args=()):
            """Выполняет SQL-запрос и возвращает строки результата или пустой список."""
            cursor = db.execute(sql, args) if args else db.execute(sql)
            return cursor.fetchall() if cursor.description else []
        yield run
