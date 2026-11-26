"""Bounded SHA-256 cache for exception matching. Read-only: files are opened for reading and streamed; nothing is
ever executed, copied or sent anywhere.

Only absolute local drive-letter paths are hashed (``check_path`` lexical rules: no UNC, device, ``\\\\?\\``,
alternate data streams, ``..``), so a sample-controlled path can never make Sentinel touch the network. Links and
reparse points are refused. Entries are keyed by (normalized path, size, mtime_ns): a changed file is re-hashed.

The monitoring thread never pays for large hashes (QA-09): ``live_loop`` hashes through a ``HashBudget``, which reads
a cache miss inline only while the per-call byte/file budget lasts. Any other miss is queued (bounded, de-duplicated)
for one background worker thread and reported as ``pending``; the item does not match this iteration and is graded
normally until a later iteration finds the hash in the cache.
"""
import hashlib
import logging
import os
import stat
import threading
from collections import OrderedDict, deque

from sentinel.foundation.artifacts import check_path
from sentinel.foundation.errors import ApiError

CHUNK = 1 << 20
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
LIVE_INLINE_BYTES = 4 * 1024 * 1024  # bytes a live_loop hook call may hash inline
LIVE_INLINE_FILES = 32  # files a live_loop hook call may hash inline
MAX_PENDING = 256  # background hash queue bound; a dropped path is re-queued on a later iteration

log = logging.getLogger("sentinel.rules.hashing")


class HashBudget:
    """Per-call hasher view for the monitoring thread: cache hits are free, small misses are hashed inline while the
    budget lasts, everything else goes to the background worker (``(None, "pending")``)."""

    def __init__(self, cache, max_bytes=LIVE_INLINE_BYTES, max_files=LIVE_INLINE_FILES):
        self.cache, self.bytes, self.files = cache, max_bytes, max_files

    def sha256(self, path):
        return self.cache.sha256(path, budget=self)


class HashCache:
    def __init__(self, *, max_entries=4096, max_file_bytes=512 * 1024 * 1024, max_pending=MAX_PENDING):
        self.max_entries, self.max_file_bytes, self.max_pending = max_entries, max_file_bytes, max_pending
        self._lru = OrderedDict()
        self._lock = threading.Lock()
        self._queue = deque()
        self._pending = set()
        self._worker = None
        self.hashed = 0  # number of files actually read (cache misses)

    def sha256(self, path, budget=None):
        """``(sha256_hex, None)`` or ``(None, reason)``; reason in no_path, invalid_path, missing, unreadable, link,
        not_regular_file, too_large, changed_while_hashing, pending (only with a ``budget``: queued for the worker)."""
        if not isinstance(path, str) or not path.strip():
            return None, "no_path"
        try:
            p = check_path(path)
        except ApiError:
            return None, "invalid_path"
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return None, "missing"
        except OSError:
            return None, "unreadable"
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT):
            return None, "link"
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular_file"
        if st.st_size > self.max_file_bytes:
            return None, "too_large"
        key = (os.path.normcase(p), st.st_size, st.st_mtime_ns)
        with self._lock:
            hit = self._lru.get(key)
            if hit is not None:
                self._lru.move_to_end(key)
                return hit, None
        if budget is not None:
            if st.st_size > budget.bytes or budget.files < 1:
                self.submit(p)
                return None, "pending"
            budget.bytes -= st.st_size
            budget.files -= 1
        h = hashlib.sha256()
        try:
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(CHUNK), b""):
                    h.update(chunk)
            after = os.lstat(p)
        except OSError:
            return None, "unreadable"
        if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
            return None, "changed_while_hashing"
        sha = h.hexdigest()
        with self._lock:
            self.hashed += 1
            self._lru[key] = sha
            self._lru.move_to_end(key)
            while len(self._lru) > self.max_entries:
                self._lru.popitem(last=False)
        return sha, None

    def submit(self, path):
        """Queue ``path`` for the background worker. False when the queue is full (the caller retries later)."""
        k = os.path.normcase(path)
        with self._lock:
            if k in self._pending:
                return True
            if len(self._pending) >= self.max_pending:
                return False
            self._pending.add(k)
            self._queue.append(path)
            if self._worker is None:
                self._worker = threading.Thread(target=self._drain, name="sentinel-rules-hash", daemon=True)
                self._worker.start()
        return True

    def _drain(self):
        while True:
            with self._lock:
                if not self._queue:
                    self._worker = None
                    return
                path = self._queue.popleft()
            try:
                self.sha256(path)
            except Exception:  # noqa: BLE001 - a failed background hash only leaves the item unmatched
                log.exception("background hash failed")
            finally:
                with self._lock:
                    self._pending.discard(os.path.normcase(path))

    def clear(self):
        with self._lock:
            self._lru.clear()
