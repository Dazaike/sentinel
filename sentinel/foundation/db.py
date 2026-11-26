"""SQLite access: per-thread connections, WAL, explicit transactions, lock retries and the migration runner."""
import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

log = logging.getLogger("sentinel.db")

DB_NAME = "sentinel.db"
BUSY_TIMEOUT_MS = 10000
LOCK_RETRY_S = 30.0  # default budget for retry_locked (on top of each attempt's busy_timeout)
BACKUPS_KEPT = 3
BACKUP_RE = re.compile(r"^sentinel-\d{8}T\d{6}Z-v\d+\.db$")


class MigrationError(RuntimeError):
    def __init__(self, version, name, cause):
        super().__init__(f"migration {version} ({name}) failed: {type(cause).__name__}: {cause}")
        self.version, self.name, self.cause = version, name, cause


def is_lock_error(exc):
    """True for SQLite ``database is locked`` / ``busy`` failures (another writer held the lock past busy_timeout)."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


class _Slot:
    """One thread's connection plus its in-use count (``close_all`` never closes a slot that is in use)."""
    __slots__ = ("conn", "busy", "closing", "closed")

    def __init__(self, conn):
        self.conn, self.busy, self.closing, self.closed = conn, 0, False, False


def _close_conn(conn):
    try:
        if conn.in_transaction:
            conn.rollback()
    except sqlite3.Error:
        pass
    try:
        conn.close()
    except sqlite3.Error:
        pass


class Database:
    """One SQLite file, one connection per thread.

    Connections are created lazily, run in autocommit mode (``isolation_level=None``) and are only ever used
    by the thread that opened them. HTTP requests and job workers call ``close_thread()`` when they finish.
    Every statement and transaction marks the thread's connection in use, so ``close_all()`` (shutdown) never closes
    a connection under a thread that is executing on it: such connections are closed by their owner when it is done.
    """

    def __init__(self, path, *, busy_timeout_ms=BUSY_TIMEOUT_MS):
        self.path = path
        self.busy_timeout_ms = busy_timeout_ms
        self._local = threading.local()
        self._cond = threading.Condition(threading.Lock())
        self._open = {}  # thread ident -> _Slot (for close_all at shutdown)
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        self.execute("PRAGMA journal_mode=WAL")
        self.close_thread()

    @classmethod
    def in_dir(cls, data_dir, **kw):
        return cls(os.path.join(data_dir, DB_NAME), **kw)

    # -- connections

    def _slot(self):
        slot = getattr(self._local, "slot", None)
        if slot is None or slot.closed:
            conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False,
                                   timeout=self.busy_timeout_ms / 1000)
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA synchronous=NORMAL")
            slot = _Slot(conn)
            self._local.slot = slot
            self._local.depth = 0
            with self._cond:
                self._open[threading.get_ident()] = slot
        return slot

    def connect(self):
        """This thread's connection (opened on first use)."""
        return self._slot().conn

    @contextmanager
    def _use(self):
        """Mark this thread's connection in use for the duration of the block."""
        while True:
            slot = self._slot()
            with self._cond:
                if not slot.closed:
                    slot.busy += 1
                    break
        try:
            yield slot.conn
        finally:
            with self._cond:
                slot.busy -= 1
                close = slot.busy == 0 and slot.closing and not slot.closed
                if close:
                    slot.closed = True
            if close:  # close_all() ran while we were busy: the owner closes its own connection
                _close_conn(slot.conn)
                if getattr(self._local, "slot", None) is slot:
                    self._local.slot = None
                with self._cond:
                    self._cond.notify_all()

    def close_thread(self):
        slot = getattr(self._local, "slot", None)
        self._local.slot = None
        if slot is None:
            return
        with self._cond:
            if self._open.get(threading.get_ident()) is slot:
                del self._open[threading.get_ident()]
            if slot.closed:
                return
            slot.closed = True
        _close_conn(slot.conn)

    def close_all(self, timeout=2.0):
        """Shutdown: close every idle connection now; connections in use are closed by their owning thread as soon as
        its current statement/transaction ends (waits up to ``timeout`` seconds for that). A thread that uses the
        database afterwards transparently opens a new connection."""
        with self._cond:
            slots, self._open = list(self._open.values()), {}
            idle = []
            for s in slots:
                if s.closed:
                    continue
                if s.busy:
                    s.closing = True
                else:
                    s.closed = True
                    idle.append(s)
        for s in idle:
            _close_conn(s.conn)
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while any(s.closing and not s.closed for s in slots):
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self._cond.wait(left)

    # -- statements

    @contextmanager
    def transaction(self):
        """``BEGIN IMMEDIATE`` write transaction; nested calls join the outer one. Yields the connection."""
        if getattr(self._local, "depth", 0):
            self._local.depth += 1
            try:
                yield self._local.slot.conn
            finally:
                self._local.depth -= 1
            return
        with self._use() as conn:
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
            try:
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:  # e.g. COMMIT busy: never leave a half-open transaction on the connection
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise

    def in_transaction(self):
        return bool(getattr(self._local, "depth", 0))

    def execute(self, sql, params=()):
        with self._use() as conn:
            return conn.execute(sql, params)

    def query(self, sql, params=()):
        with self._use() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def query_one(self, sql, params=()):
        with self._use() as conn:
            r = conn.execute(sql, params).fetchone()
        return dict(r) if r is not None else None

    def scalar(self, sql, params=()):
        with self._use() as conn:
            r = conn.execute(sql, params).fetchone()
        return r[0] if r is not None else None

    def retry_locked(self, fn, *args, budget_s=LOCK_RETRY_S, stop=None, **kw):
        """Call ``fn(*args, **kw)``; while it fails with a lock error (see ``is_lock_error``) retry with exponential
        backoff (50 ms .. 1 s) until ``budget_s`` elapses or ``stop`` (a threading.Event) is set, then re-raise.

        ``fn`` must be a whole unit of work (e.g. one ``transaction()``). Inside an open transaction nothing is retried:
        the caller's transaction already failed and must roll back first.
        """
        deadline = time.monotonic() + budget_s
        delay = 0.05
        while True:
            try:
                return fn(*args, **kw)
            except sqlite3.OperationalError as e:
                left = deadline - time.monotonic()
                if not is_lock_error(e) or self.in_transaction() or left <= 0 or (stop is not None and stop.is_set()):
                    raise
                log.warning("database busy; retrying %s", getattr(fn, "__name__", "operation"))
                time.sleep(min(delay, left))
                delay = min(delay * 2, 1.0)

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
            with self._use() as conn:
                conn.backup(target)
        finally:
            target.close()
        return dest

    def backup_before_upgrade(self, migration_sets, *, backup_dir=None, keep=BACKUPS_KEPT):
        """Write ONE pre-upgrade backup if the database already has applied migrations and any of ``migration_sets``
        (lists of ``(version, name, sql)``) has pending versions; prune to the newest ``keep`` backups.
        Returns the backup path, or None (fresh database or nothing pending). Sets that fail ``pending()`` are ignored
        here; ``migrate`` reports them."""
        current = self.schema_version()
        if not current:
            return None
        for migs in migration_sets:
            try:
                if self.pending(migs):
                    return self._upgrade_backup(current, backup_dir, keep)
            except MigrationError:
                continue
        return None

    def _upgrade_backup(self, current, backup_dir, keep):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        bdir = backup_dir or os.path.join(os.path.dirname(os.path.abspath(self.path)), "backups")
        dest = self.backup(os.path.join(bdir, f"sentinel-{stamp}-v{current}.db"))
        # Keep the copy just written plus the newest keep-1 others (by the UTC stamp in the name): a later stamp on an
        # older file (clock moved back, copied data folder) must never prune the backup for this upgrade.
        new = os.path.basename(dest)
        old = sorted(n for n in os.listdir(bdir) if BACKUP_RE.match(n) and n != new)
        for name in old[:max(len(old) - keep + 1, 0)] if keep > 0 else []:
            try:
                os.remove(os.path.join(bdir, name))
            except OSError:
                log.warning("could not prune old backup %s", name)
        return dest

    def migrate(self, migrations, *, on_error=None, backup_dir=None, backup=True, keep_backups=BACKUPS_KEPT):
        """Apply pending ``(version, name, sql)`` migrations in ascending version order, each in its own transaction.

        With ``backup=True``, before applying anything to a database that already has applied migrations, a backup is
        written to ``backup_dir`` (default ``<db dir>/backups``) and old backups are pruned to ``keep_backups``. The
        composition root passes ``backup=False`` and calls ``backup_before_upgrade`` once for all packages.
        ``on_error(version, name, exc)`` returning True skips the failed migration (its transaction is rolled back)
        instead of raising. Returns the applied versions.
        """
        versions = [m[0] for m in migrations]
        if len(versions) != len(set(versions)):
            dup = sorted({v for v in versions if versions.count(v) > 1})
            raise MigrationError(dup[0], "?", ValueError(f"duplicate migration versions {dup}"))
        todo = self.pending(migrations)
        if not todo:
            return []
        current = self.schema_version()
        if backup and current:
            self._upgrade_backup(current, backup_dir, keep_backups)
        done = []
        with self._use() as conn:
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
