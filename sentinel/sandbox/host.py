"""Host seams of the sandbox package: the ONLY place that creates processes and touches the box/staging file trees.

``CommandRunner`` runs a fixed allow-list of Windows tools (``sc.exe`` and the Sandboxie-Plus ``Start.exe`` /
``SbieIni.exe``) without a shell, with a curated environment and no window. ``HostFiles`` reads the sandbox container
directory, writes the staged sample and removes Sentinel's own staging folders. Tests substitute fakes with the same
methods, so nothing in the test suite starts a process or touches the real Sandboxie.
"""
import os
import shutil
import subprocess

CREATE_NO_WINDOW = 0x08000000
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
MAX_OUTPUT = 1 << 20
MAX_SNAPSHOT_ENTRIES = 20000
ALLOWED_TOOLS = ("start.exe", "sbieini.exe", "sc.exe")
# Environment handed to launched programs: no tokens, API keys or Sentinel settings can leak into a sample.
LAUNCH_ENV_KEYS = ("SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "PATH", "USERNAME", "USERDOMAIN",
                   "COMPUTERNAME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "HOMEDRIVE", "HOMEPATH",
                   "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
                   "PUBLIC", "ALLUSERSPROFILE", "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS")


class RunResult:
    __slots__ = ("returncode", "stdout", "stderr", "timed_out")

    def __init__(self, returncode, stdout="", stderr="", timed_out=False):
        self.returncode, self.stdout, self.stderr, self.timed_out = returncode, stdout, stderr, timed_out

    @property
    def ok(self):
        return self.returncode == 0 and not self.timed_out


def decode_output(data):
    """Console tools mix UTF-8, UTF-16 and the ANSI code page; pick the one that fits."""
    if not data:
        return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(data) > 3 and data[1:2] == b"\x00" and data[3:4] == b"\x00"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("mbcs" if os.name == "nt" else "latin-1", errors="replace")


class CommandRunner:
    """Real runner. ``argv[0]`` must be one of ``ALLOWED_TOOLS`` (by file name); never ``shell=True``."""

    def run(self, argv, timeout=30, cwd=None, env=None):
        if not argv or os.path.basename(str(argv[0])).lower() not in ALLOWED_TOOLS:
            raise ValueError("this tool may not be run by the sandbox package")
        try:
            cp = subprocess.run(list(argv), capture_output=True, timeout=timeout, cwd=cwd, env=env, shell=False,
                                stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
        except subprocess.TimeoutExpired as e:
            return RunResult(-1, decode_output((e.stdout or b"")[:MAX_OUTPUT]), decode_output((e.stderr or b"")[:MAX_OUTPUT]), True)
        except OSError as e:
            return RunResult(-1, "", f"{type(e).__name__}: {e.strerror or e}")
        return RunResult(cp.returncode, decode_output(cp.stdout[:MAX_OUTPUT]), decode_output(cp.stderr[:MAX_OUTPUT]))


class HostFiles:
    """Real file operations for the box container and Sentinel's staging folders."""

    def exists(self, path):
        return os.path.exists(path)

    def is_empty(self, path):
        try:
            return not any(True for _ in os.scandir(path))
        except OSError:
            return True

    def snapshot(self, root, cap=MAX_SNAPSHOT_ENTRIES):
        """``({relative path: (size, mtime_ns, birth_ns)}, truncated)`` of every regular file below ``root``.

        Reparse points (junctions, symlinks) are listed as nothing and never followed: a sample can create them in the
        container."""
        out, truncated, stack = {}, False, [(root, "")]
        while stack and not truncated:
            base, rel = stack.pop()
            try:
                it = list(os.scandir(base))
            except OSError:
                continue
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                    if getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT or e.is_symlink():
                        continue
                    r = f"{rel}\\{e.name}" if rel else e.name
                    if e.is_dir(follow_symlinks=False):
                        stack.append((e.path, r))
                    elif e.is_file(follow_symlinks=False):
                        if len(out) >= cap:
                            truncated = True
                            break
                        birth = getattr(st, "st_birthtime_ns", None) or st.st_ctime_ns  # 3.10 on Windows: ctime is creation
                        out[r] = (st.st_size, st.st_mtime_ns, birth)
                except OSError:
                    continue
        return out, truncated

    def write_file(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)

    def remove_tree(self, path):
        shutil.rmtree(path, ignore_errors=True)
        return not os.path.exists(path)
