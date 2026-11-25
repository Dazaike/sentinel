"""Bounded SHA-256 cache for exception matching. Read-only: files are opened for reading and streamed; nothing is
ever executed, copied or sent anywhere.

Only absolute local drive-letter paths are hashed (``check_path`` lexical rules: no UNC, device, ``\\\\?\\``,
alternate data streams, ``..``), so a sample-controlled path can never make Sentinel touch the network. Links and
reparse points are refused. Entries are keyed by (normalized path, size, mtime_ns): a changed file is re-hashed.
"""
import hashlib
import os
import stat
import threading
from collections import OrderedDict

from sentinel.foundation.artifacts import check_path
from sentinel.foundation.errors import ApiError

CHUNK = 1 << 20
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class HashCache:
    def __init__(self, *, max_entries=4096, max_file_bytes=512 * 1024 * 1024):
        self.max_entries, self.max_file_bytes = max_entries, max_file_bytes
        self._lru = OrderedDict()
        self._lock = threading.Lock()
        self.hashed = 0  # number of files actually read (cache misses)

    def sha256(self, path):
        """``(sha256_hex, None)`` or ``(None, reason)``; reason in no_path, invalid_path, missing, unreadable, link,
        not_regular_file, too_large, changed_while_hashing."""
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

    def clear(self):
        with self._lock:
            self._lru.clear()
