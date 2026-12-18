import datetime, decimal
from contextlib import contextmanager
import pymysql, pymysql.cursors
from . import config

def _conn():
    return pymysql.connect(host=config.DB_HOST, port=config.DB_PORT, user=config.DB_USER,
                           password=config.DB_PASSWORD, database=config.DB_NAME,
                           cursorclass=pymysql.cursors.DictCursor, autocommit=True, connect_timeout=5,
                           charset="utf8mb4")

@contextmanager
def connection(read_only: bool = False):
    c = _conn()
    try:
        with c.cursor() as cur:
            if read_only:
                cur.execute("SET SESSION TRANSACTION READ ONLY")   # defence in depth for AI read paths
            for stmt in ("SET SESSION max_statement_time=3",       # MariaDB
                         "SET SESSION max_execution_time=3000"):   # MySQL
                try:
                    cur.execute(stmt)
                except pymysql.MySQLError:
                    pass
        yield c
    finally:
        c.close()

def _clean(v):
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (datetime.date, datetime.datetime)):
        return v.isoformat()
    return v

def fetch(sql: str, params: tuple = (), read_only: bool = True) -> list[dict]:
    """ONLY parameterised statements go through here. `sql` is always a server-side template, never user text."""
    with connection(read_only=read_only) as c, c.cursor() as cur:
        cur.execute(sql, params)
        return [{k: _clean(v) for k, v in row.items()} for row in cur.fetchall()]

def execute(sql: str, params: tuple = ()) -> None:
    with connection() as c, c.cursor() as cur:
        cur.execute(sql, params)
