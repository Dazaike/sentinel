"""HashCache identity (QA-52): same-size in-place rewrites with a restored mtime are re-hashed; entries age out."""
import hashlib
import os
import time
import unittest

from sentinel.rules import hashing
from sentinel.rules.hashing import HashBudget, HashCache
from tests.rules.test_hooks import Files


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rewrite_keep_times(path, data):
    """Same-size in-place rewrite that keeps the file id and restores atime/mtime."""
    st = os.stat(path)
    time.sleep(0.01)  # the change time has sub-millisecond resolution; make the rewrite land on a later value
    with open(path, "r+b") as fh:
        fh.write(data)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class HashCacheIdentityTests(unittest.TestCase):
    def setUp(self):
        self.files = Files()
        self.addCleanup(self.files.close)

    def test_same_size_rewrite_with_restored_mtime_is_rehashed(self):
        p = self.files.make("a.exe", b"MZ fixture A")
        cache = HashCache()
        self.assertEqual(cache.sha256(p), (sha(b"MZ fixture A"), None))
        before = os.stat(p)
        rewrite_keep_times(p, b"MZ fixture B")
        after = os.stat(p)
        self.assertEqual((after.st_size, after.st_mtime_ns, after.st_ino), (before.st_size, before.st_mtime_ns, before.st_ino))
        self.assertEqual(cache.sha256(p), (sha(b"MZ fixture B"), None))
        self.assertEqual(cache.hashed, 2)
        self.assertEqual(cache.sha256(p), (sha(b"MZ fixture B"), None))  # unchanged file: cache hit
        self.assertEqual(cache.hashed, 2)

    def test_replaced_file_with_same_size_and_mtime_is_rehashed(self):
        p = self.files.make("a.exe", b"MZ fixture A")
        cache = HashCache()
        cache.sha256(p)
        st = os.stat(p)
        q = self.files.make("swap.tmp", b"MZ fixture B")
        os.utime(q, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(q, p)  # new file id
        self.assertEqual(cache.sha256(p), (sha(b"MZ fixture B"), None))

    def test_entries_age_out_and_are_rehashed(self):
        p = self.files.make("a.exe", b"MZ fixture A")
        clock = Clock()
        cache = HashCache(max_age=60, clock=clock)
        cache.sha256(p)
        clock.t += 59
        cache.sha256(p)
        self.assertEqual(cache.hashed, 1)
        clock.t += 2
        self.assertEqual(cache.sha256(p), (sha(b"MZ fixture A"), None))
        self.assertEqual(cache.hashed, 2)

    def test_aged_out_entry_served_to_budgeted_caller_while_rehash_is_queued(self):
        p = self.files.make("a.exe", b"MZ fixture A")
        clock = Clock()
        cache = HashCache(max_age=60, clock=clock)
        cache.sha256(p)
        clock.t += 61
        self.assertEqual(HashBudget(cache, 0, 0).sha256(p), (sha(b"MZ fixture A"), None))
        deadline = time.monotonic() + 10
        while cache.hashed < 2:
            self.assertLess(time.monotonic(), deadline, "background re-hash never ran")
            time.sleep(0.01)

    def test_no_change_time_means_no_caching(self):
        p = self.files.make("a.exe", b"MZ fixture A")
        cache = HashCache()
        orig = hashing._change_time
        hashing._change_time = lambda path, st: None
        try:
            self.assertEqual(cache.sha256(p), (sha(b"MZ fixture A"), None))
            self.assertEqual(cache.sha256(p), (sha(b"MZ fixture A"), None))
            self.assertEqual(cache.hashed, 2)
            self.assertEqual(HashBudget(cache, 0, 0).sha256(p), (None, "pending"))
        finally:
            hashing._change_time = orig


if __name__ == "__main__":
    unittest.main()
