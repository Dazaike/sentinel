import os
import shutil
import tempfile
import unittest

from sentinel.foundation.jobs import JobCancelled
from sentinel.triage.walk import WalkStats, walk
from tests.triage.helpers import make_link


class WalkTests(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-walk-"))
        self.addCleanup(shutil.rmtree, self.root, True)

    def touch(self, rel, data=b"x"):
        p = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data)

    def names(self, **kw):
        stats = WalkStats()
        got = [os.path.relpath(e.path, self.root) for e in walk(self.root, stats, **kw)]
        return got, stats

    def test_breadth_first_and_sorted(self):
        self.touch("b.txt")
        self.touch("a.txt")
        self.touch("z/deep.txt")
        got, stats = self.names()
        self.assertEqual(got, ["a.txt", "b.txt", os.path.join("z", "deep.txt")])
        self.assertEqual((stats.files, stats.dirs, stats.stopped_by), (3, 1, None))

    def test_not_recursive(self):
        self.touch("a.txt")
        self.touch("z/deep.txt")
        self.assertEqual(self.names(recursive=False)[0], ["a.txt"])

    def test_file_cap_reports_why(self):
        for i in range(5):
            self.touch(f"f{i}.txt")
        got, stats = self.names(max_files=3)
        self.assertEqual(len(got), 3)
        self.assertEqual(stats.stopped_by, "max_files")

    def test_exactly_at_the_file_cap_is_not_truncated(self):
        for i in range(3):
            self.touch(f"f{i}.txt")
        self.assertIsNone(self.names(max_files=3)[1].stopped_by)

    def test_entry_cap(self):
        for i in range(10):
            self.touch(f"d{i}/f.txt")
        _, stats = self.names(max_entries=5)
        self.assertEqual(stats.stopped_by, "max_entries")

    def test_depth_cap(self):
        self.touch("a/b/c/d.txt")
        self.assertEqual(self.names(max_depth=2)[0], [])

    def test_time_limit_and_cancellation_are_checked(self):
        for i in range(300):
            self.touch(f"f{i:03d}.txt")
        _, stats = self.names(expired=lambda: True)
        self.assertEqual(stats.stopped_by, "time")

        def cancel():
            raise JobCancelled()
        with self.assertRaises(JobCancelled):
            list(walk(self.root, WalkStats(), check=cancel))

    def test_links_and_junctions_are_skipped_not_followed(self):
        self.touch("real/inside.txt")
        os.makedirs(os.path.join(self.root, "outside"))
        with open(os.path.join(self.root, "outside", "secret.txt"), "w") as fh:
            fh.write("x")
        scan = os.path.join(self.root, "scan")
        os.makedirs(scan)
        if not make_link(os.path.join(scan, "link"), os.path.join(self.root, "outside")):
            self.skipTest("cannot create a symlink or junction here")
        stats = WalkStats()
        got = [os.path.relpath(e.path, scan) for e in walk(scan, stats, include_dirs=True)]
        self.assertEqual(got, [])
        self.assertEqual(stats.skipped_links, 1)

    def test_skip_dirs(self):
        self.touch("a/x.txt")
        self.touch("b/y.txt")
        got, _ = self.names(skip_dirs=frozenset({os.path.normcase(os.path.join(self.root, "a"))}))
        self.assertEqual(got, [os.path.join("b", "y.txt")])


if __name__ == "__main__":
    unittest.main()
