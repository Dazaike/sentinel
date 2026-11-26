"""Bounded, non-following directory walk shared by search and folder scans.

Breadth-first (shallow items first), never follows symbolic links, junctions or any other reparse point, never opens a
file, and stops at hard limits (entries, files, depth, time). Names and sizes come from the directory listing only.
"""
import os
import stat
from collections import deque
from dataclasses import dataclass, field
from typing import NamedTuple

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CHECK_EVERY = 128


class Entry(NamedTuple):
    path: str
    name: str
    is_dir: bool
    size: int
    mtime: float
    hidden: bool
    depth: int


@dataclass
class WalkStats:
    files: int = 0
    dirs: int = 0
    skipped_links: int = 0
    unreadable: int = 0
    stopped_by: str = None  # None | "max_entries" | "max_files" | "time"
    roots: list = field(default_factory=list)

    def as_dict(self):
        return {"files": self.files, "dirs": self.dirs, "skipped_links": self.skipped_links, "unreadable": self.unreadable,
                "stopped_by": self.stopped_by}


def is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def walk(root, stats, *, recursive=True, include_dirs=False, max_entries=None, max_files=None, max_depth=16, check=None,
         expired=None, skip_dirs=frozenset()):
    """Yield ``Entry`` items under ``root`` (not ``root`` itself).

    ``stats`` accumulates counters across several walks. ``check()`` is the job's cancellation point; ``expired()`` returns
    True once the time budget is spent. ``skip_dirs``: normcased paths not to descend into (already covered elsewhere).
    ``max_entries`` counts files and directories visited in this walk; ``max_files`` counts files yielded.
    """
    queue = deque([(root, 0)])
    visited = 0
    since_check = 0
    while queue:
        directory, depth = queue.popleft()
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name.lower())
        except OSError:
            stats.unreadable += 1
            continue
        for e in entries:
            since_check += 1
            if since_check >= CHECK_EVERY:
                since_check = 0
                if check:
                    check()
                if expired and expired():
                    stats.stopped_by = "time"
                    return
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                stats.unreadable += 1
                continue
            if is_link(st):
                stats.skipped_links += 1
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            if not is_dir and not stat.S_ISREG(st.st_mode):
                continue
            visited += 1
            if max_entries is not None and visited > max_entries:
                stats.stopped_by = "max_entries"
                return
            hidden = bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_HIDDEN)
            path = os.path.join(directory, e.name)
            if is_dir:
                if os.path.normcase(path) in skip_dirs:
                    continue
                stats.dirs += 1
                if include_dirs:
                    yield Entry(path, e.name, True, 0, st.st_mtime, hidden, depth + 1)
                if recursive and depth + 1 < max_depth:
                    queue.append((path, depth + 1))
            else:
                if max_files is not None and stats.files >= max_files:
                    stats.stopped_by = "max_files"
                    return
                stats.files += 1
                yield Entry(path, e.name, False, st.st_size, st.st_mtime, hidden, depth + 1)
