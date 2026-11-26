"""Bounded SHA-256 cache for exception matching. Read-only: files are opened for reading and streamed; nothing is
ever executed, copied or sent anywhere.

Only absolute local drive-letter paths are hashed (``check_path`` lexical rules: no UNC, device, ``\\\\?\\``,
alternate data streams, ``..``), so a sample-controlled path can never make Sentinel touch the network. Links and
reparse points are refused.

Cache identity (QA-52). A cached hash is reused only while the file's identity is unchanged: size, mtime_ns, file id
(``st_ino`` + ``st_dev``: NTFS file index + volume serial) and the NTFS *change time* (``ChangeTime`` from
``GetFileInformationByHandleEx(FileBasicInfo)`` on a read-attributes-only handle; ``st_ctime_ns`` off Windows).
Restoring the mtime after an in-place rewrite (``SetFileTime``/``os.utime``) does not restore the change time, so such
a swap is a cache miss. When the change time cannot be read (e.g. FAT/exFAT) the hash is computed but never cached.
Entries also age out after ``MAX_AGE`` seconds and are re-hashed: a writer that additionally restores the change time
(``SetFileInformationByHandle``, which needs write-attributes access to the file) stays excepted for at most
``MAX_AGE`` plus one background hash.

The monitoring thread never pays for large hashes (QA-09): ``live_loop`` hashes through a ``HashBudget``, which reads
a cache miss inline only while the per-call byte/file budget lasts. Any other miss is queued (bounded, de-duplicated)
for one background worker thread and reported as ``pending``; the item does not match this iteration and is graded
normally until a later iteration finds the hash in the cache. An aged-out entry whose identity is unchanged is served
to a budgeted caller that cannot re-hash it inline while its background re-hash is queued (no flag flicker on
long-running processes); unbudgeted callers re-hash synchronously.
"""
import hashlib
import logging
import os
import stat
import threading
import time
from collections import OrderedDict, deque

from sentinel.foundation.artifacts import check_path
from sentinel.foundation.errors import ApiError

CHUNK = 1 << 20
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
LIVE_INLINE_BYTES = 4 * 1024 * 1024  # bytes a live_loop hook call may hash inline
LIVE_INLINE_FILES = 32  # files a live_loop hook call may hash inline
MAX_PENDING = 256  # background hash queue bound; a dropped path is re-queued on a later iteration
MAX_AGE = 300.0  # seconds a cached hash is trusted before the file is re-hashed (bounds a change-time-restoring swap)

log = logging.getLogger("sentinel.rules.hashing")

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class _FileBasicInfo(ctypes.Structure):
        _fields_ = [("creation", ctypes.c_longlong), ("access", ctypes.c_longlong), ("write", ctypes.c_longlong),
                    ("change", ctypes.c_longlong), ("attributes", wintypes.DWORD)]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                 wintypes.DWORD, wintypes.HANDLE]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _k32.GetFileInformationByHandleEx.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _FILE_READ_ATTRIBUTES, _SHARE_ALL, _OPEN_EXISTING = 0x80, 0x7, 3
    _OPEN_FLAGS = 0x02000000 | 0x00200000  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT (never follow)
    _FILE_BASIC_INFO_CLASS = 0

    def _change_time(path, st):
        """NTFS ChangeTime (100 ns units) through a read-attributes-only handle (file data is not opened), or None."""
        h = _k32.CreateFileW(path, _FILE_READ_ATTRIBUTES, _SHARE_ALL, None, _OPEN_EXISTING, _OPEN_FLAGS, None)
        if not h or h == _INVALID_HANDLE:
            return None
        try:
            info = _FileBasicInfo()
            if not _k32.GetFileInformationByHandleEx(h, _FILE_BASIC_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)):
                return None
            return info.change or None  # 0: the file system keeps no change time
        finally:
            _k32.CloseHandle(h)
else:
    def _change_time(path, st):
        return st.st_ctime_ns


def _identity(path, st):
    """Cache identity of an lstat'ed file, or None when the change time is unavailable (then nothing is cached)."""
    change = _change_time(path, st)
    if change is None:
        return None
    return st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev, change


class HashBudget:
    """Per-call hasher view for the monitoring thread: cache hits are free, small misses are hashed inline while the
    budget lasts, everything else goes to the background worker (``(None, "pending")``)."""

    def __init__(self, cache, max_bytes=LIVE_INLINE_BYTES, max_files=LIVE_INLINE_FILES):
        self.cache, self.bytes, self.files = cache, max_bytes, max_files

    def sha256(self, path):
        return self.cache.sha256(path, budget=self)


class HashCache:
    def __init__(self, *, max_entries=4096, max_file_bytes=512 * 1024 * 1024, max_pending=MAX_PENDING,
                 max_age=MAX_AGE, clock=time.monotonic):
        self.max_entries, self.max_file_bytes, self.max_pending = max_entries, max_file_bytes, max_pending
        self.max_age, self._clock = max_age, clock
        self._lru = OrderedDict()  # normcase(path) -> (identity, sha256, hashed_at)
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
        key, ident = os.path.normcase(p), _identity(p, st)
        stale = None
        with self._lock:
            hit = self._lru.get(key)
            if hit is not None and ident is not None and hit[0] == ident:
                self._lru.move_to_end(key)
                if self._clock() - hit[2] < self.max_age:
                    return hit[1], None
                stale = hit[1]
        if budget is not None:
            if st.st_size > budget.bytes or budget.files < 1:
                self.submit(p)
                return (stale, None) if stale else (None, "pending")
            budget.bytes -= st.st_size
            budget.files -= 1
        hashed_at = self._clock()
        h = hashlib.sha256()
        try:
            with open(p, "rb") as fh:
                for chunk in iter(lambda: fh.read(CHUNK), b""):
                    h.update(chunk)
            after = os.lstat(p)
        except OSError:
            return None, "unreadable"
        if (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns) or _identity(p, after) != ident:
            return None, "changed_while_hashing"
        sha = h.hexdigest()
        with self._lock:
            self.hashed += 1
            if ident is None:
                self._lru.pop(key, None)
            else:
                self._lru[key] = (ident, sha, hashed_at)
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
