# common/db.py
import collections
import contextlib
import sqlite3
import time
from collections.abc import Iterable
from typing import Any

from common import config

try:
    import psycopg2  # type: ignore
    import psycopg2.extensions  # type: ignore
except ImportError:  # pragma: no cover
    psycopg2 = None  # type: ignore

MAX_IDLE = 10  # Postgres connections each process keeps open for reuse
IDLE_SECONDS = 60  # an older one may have been dropped by the network without notice


class Database:
    """
    Lightweight DB helper that supports SQLite and Postgres based on DB_URL.
    - SQLite: enables foreign keys pragma.
    - Postgres: connect_timeout, autocommit off by default.
    """

    def __init__(self):
        # is_sqlite resolved per-connection (see get_connection) to avoid
        # import-time freezing; kept as snapshot for backwards compat.
        self.is_sqlite = config.db_is_sqlite()
        # psycopg2's own pool fails when every connection is in use; this one opens another.
        self._idle: collections.deque = collections.deque()  # (url, connection, idle since)

    def _is_sqlite_now(self) -> bool:
        try:
            return config.db_is_sqlite()
        except Exception:
            return self.is_sqlite

    def _connect_sqlite(self, path: str | None = None):
        resolved = path or config.get_sqlite_path()
        if resolved == ":memory:":
            raise ValueError(
                "sqlite :memory: is not supported for file-backed engine; set a file path."
            )
        conn = sqlite3.connect(resolved, timeout=15)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 15000;")
        return conn

    def _connect_postgres(self):
        if psycopg2 is None:
            raise RuntimeError("psycopg2 is required for Postgres connections")
        return psycopg2.connect(config.get_db_url(), connect_timeout=10)

    def _take_postgres(self, url: str):
        """An idle connection that still answers, or a new one."""
        while self._idle:
            try:
                idle_url, conn, since = self._idle.pop()
            except IndexError:  # another thread took the last one
                break
            if idle_url == url and time.monotonic() - since < IDLE_SECONDS:
                try:
                    conn.cursor().execute("SELECT 1")
                    conn.rollback()
                    return conn
                except psycopg2.Error:
                    pass
            conn.close()
        return self._connect_postgres()

    def _give_back(self, url: str, conn):
        if (conn.closed or conn.get_transaction_status() != psycopg2.extensions.TRANSACTION_STATUS_IDLE
                or len(self._idle) >= MAX_IDLE):
            conn.close()
            return
        conn.set_session(isolation_level="DEFAULT", readonly="DEFAULT")  # undo what the last user set
        self._idle.append((url, conn, time.monotonic()))

    @contextlib.contextmanager
    def get_connection(self):
        is_sqlite = self._is_sqlite_now()
        url = config.get_db_url()
        conn = self._connect_sqlite() if is_sqlite else self._take_postgres(url)
        try:
            yield conn
            # caller should commit; for safety commit on exit
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            if is_sqlite:
                conn.close()
            else:
                self._give_back(url, conn)

    @contextlib.contextmanager
    def read_snapshot(self):
        """A read-only connection on which every query sees the same committed state."""
        with self.get_connection() as conn:
            if self._is_sqlite_now():
                conn.execute("BEGIN")
            else:
                conn.set_session(isolation_level="REPEATABLE READ", readonly=True)
            yield conn

    def prepare_sql(self, sql: str) -> str:
        """
        Convert SQLite-style ? placeholders to %s for Postgres.
        Skips ? inside quoted literals and Postgres JSON operators
        (? ?| ?& ??, and ? followed by a string literal like ? 'key').
        """
        if self._is_sqlite_now():
            return sql
        out = []
        in_single = False
        in_double = False
        i = 0
        n = len(sql)
        while i < n:
            ch = sql[i]
            if ch == "'" and not in_double:
                # handle '' escape
                if in_single and i + 1 < n and sql[i + 1] == "'":
                    out.append("''")
                    i += 2
                    continue
                in_single = not in_single
                out.append(ch)
            elif ch == '"' and not in_single:
                in_double = not in_double
                out.append(ch)
            elif ch == "?" and not in_single and not in_double:
                prev_c = sql[i - 1] if i > 0 else ""
                nxt = sql[i + 1] if i + 1 < n else ""
                # ??, ?|, ?& are operators, not placeholders
                if nxt in ("?", "|", "&"):
                    out.append("?")
                else:
                    # ? 'key' / ? "key" is the JSON existence operator
                    j = i + 1
                    while j < n and sql[j] in (" ", "\t", "\n", "\r"):
                        j += 1
                    if j < n and sql[j] in ("'", '"') or prev_c == "?":
                        out.append("?")
                    else:
                        out.append("%s")
            else:
                out.append(ch)
            i += 1
        return "".join(out)

    def json_text(self, column: str, key: str) -> str:
        """Build a JSON text projection from internal SQL identifiers and keys."""
        if self._is_sqlite_now():
            return f"json_extract({column}, '$.{key}')"
        return f"({column}::jsonb ->> '{key}')"

    def execute(self, cursor, sql: str, params: Iterable[Any] = ()):
        prepared = self.prepare_sql(sql)
        # Avoid passing empty params to drivers that expect placeholders
        if params is None or (hasattr(params, "__len__") and len(params) == 0):
            cursor.execute(prepared)
        else:
            cursor.execute(prepared, params)

    def executemany(self, cursor, sql: str, seq_of_params: Iterable[tuple[Any, ...]]):
        cursor.executemany(self.prepare_sql(sql), seq_of_params)


db = Database()
