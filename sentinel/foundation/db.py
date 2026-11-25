"""SQLite access: per-thread connections, WAL, explicit transactions, and the migration runner."""
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

DB_NAME = "sentinel.db"
BUSY_TIMEOUT_MS = 10000


class MigrationError(RuntimeError):
    def __init__(self, version, name, cause):
        super().__init__(f"migration {version} ({name}) failed: {type(cause).__name__}: {cause}")
        self.version, self.name, self.cause = version, name, cause


class Database:
    """One SQLite file, one connection per thread.

    Connections are created lazily, run in autocommit mode (``isolation_level=None``) and are only ever used
    by the thread that opened them. HTTP requests and job workers call ``close_thread()`` when they finish.
    """

    def __init__(self, path, *, busy_timeout_ms=BUSY_TIMEOUT_MS):
        self.path = path
        self.busy_timeout_ms = busy_timeout_ms
        self._local = threading.local()
        self._lock = threading.Lock()
        self._open = {}  # thread ident -> connection (for close_all at shutdown)
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        conn = self.connect()
        conn.execute("PRAGMA journal_mode=WAL")
        self.close_thread()

    @classmethod
    def in_dir(cls, data_dir, **kw):
        return cls(os.path.join(data_dir, DB_NAME), **kw)

    # -- connections

    def connect(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False,
                                   timeout=self.busy_timeout_ms / 1000)
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
            self._local.depth = 0
            with self._lock:
                self._open[threading.get_ident()] = conn
        return conn

    def close_thread(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            self._local.conn = None
            with self._lock:
                self._open.pop(threading.get_ident(), None)
            if conn.in_transaction:
                conn.rollback()
            conn.close()

    def close_all(self):
        """Shutdown only: close every thread's connection (no thread may use the DB afterwards)."""
        with self._lock:
            conns, self._open = list(self._open.values()), {}
        for c in conns:
            try:
                c.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()

    # -- statements

    @contextmanager
    def transaction(self):
        """``BEGIN IMMEDIATE`` write transaction; nested calls join the outer one. Yields the connection."""
        conn = self.connect()
        if self._local.depth:
            self._local.depth += 1
            try:
                yield conn
            finally:
                self._local.depth -= 1
            return
        conn.execute("BEGIN IMMEDIATE")
        self._local.depth = 1
        try:
            yield conn
        except BaseException:
            self._local.depth = 0
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        self._local.depth = 0
        conn.execute("COMMIT")

    def execute(self, sql, params=()):
        return self.connect().execute(sql, params)

    def query(self, sql, params=()):
        return [dict(r) for r in self.connect().execute(sql, params).fetchall()]

    def query_one(self, sql, params=()):
        r = self.connect().execute(sql, params).fetchone()
        return dict(r) if r is not None else None

    def scalar(self, sql, params=()):
        r = self.connect().execute(sql, params).fetchone()
        return r[0] if r is not None else None

    # -- migrations

    def schema_version(self):
        self._ensure_migrations_table()
        return self.scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")

    def applied_versions(self):
        self._ensure_migrations_table()
        return {r["version"]: r["name"] for r in self.query("SELECT version, name FROM schema_migrations")}

    def _ensure_migrations_table(self):
        self.execute("CREATE TABLE IF NOT EXISTS schema_migrations ("
                     "version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)")

    def pending(self, migrations):
        applied = self.applied_versions()
        for v, name, _ in migrations:
            if v in applied and applied[v] != name:
                raise MigrationError(v, name, ValueError(f"version already applied as {applied[v]!r}"))
        return sorted((m for m in migrations if m[0] not in applied), key=lambda m: m[0])

    def backup(self, dest):
        """Online copy via the SQLite backup API (consistent even with WAL)."""
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        target = sqlite3.connect(dest)
        try:
            self.connect().backup(target)
        finally:
            target.close()
        return dest

    def migrate(self, migrations, *, on_error=None, backup_dir=None):
        """Apply pending ``(version, name, sql)`` migrations in ascending version order, each in its own transaction.

        Before applying anything to a database that already has applied migrations, a backup is written to
        ``backup_dir`` (default ``<db dir>/backups``). ``on_error(version, name, exc)`` returning True skips the
        failed migration (its transaction is rolled back) instead of raising. Returns the applied versions.
        """
        versions = [m[0] for m in migrations]
        if len(versions) != len(set(versions)):
            dup = sorted({v for v in versions if versions.count(v) > 1})
            raise MigrationError(dup[0], "?", ValueError(f"duplicate migration versions {dup}"))
        todo = self.pending(migrations)
        if not todo:
            return []
        current = self.schema_version()
        if current:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            bdir = backup_dir or os.path.join(os.path.dirname(os.path.abspath(self.path)), "backups")
            self.backup(os.path.join(bdir, f"sentinel-{stamp}-v{current}.db"))
        conn = self.connect()
        done = []
        for version, name, sql in todo:
            try:
                conn.executescript("BEGIN IMMEDIATE;\n" + sql)
                conn.execute("INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                             (version, name, datetime.now(timezone.utc).isoformat()))
                conn.execute("COMMIT")
                done.append(version)
            except Exception as e:  # noqa: BLE001 - rolled back and reported
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                if on_error and on_error(version, name, e):
                    continue
                raise MigrationError(version, name, e) from e
        return done
