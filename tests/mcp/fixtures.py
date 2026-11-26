"""Shared fixtures for the MCP server tests.

``AppEnv`` serves the real v1 API (and therefore the real ``/api/v1/mcp/*`` gate) on a loopback port. It cannot serve the
legacy ``/api/*`` endpoints that only ``server.py`` implements, so ``FixtureClient`` overrides the single
``SentinelClient.legacy`` seam with canned live-process, module, hash and exclusion data and records every ``/api/kill``.
"""
import copy
import importlib.util
import os
import sys
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

from sentinel.app import DEFAULT_PACKAGES
from tests.support import AppEnv

HAVE_MCP = importlib.util.find_spec("mcp") is not None
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if HAVE_MCP:  # sentinel_mcp.server exits the interpreter when the SDK is missing, so never import it then
    from sentinel_mcp.client import SentinelClient, SentinelError
else:
    SentinelClient = SentinelError = None

SHA = "ab" * 32
EVIL_PATH = r"C:\Users\fixture\AppData\Local\Temp\evil.exe"


def iso_ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).isoformat(timespec="microseconds")


def proc(pid, ppid, name, path, *, sig="Valid", signer="Fixture Corp", level=-1, flags=(), title="Window", cmd=None, start=None, ext=0):
    return {"pid": pid, "ppid": ppid, "name": name, "path": path, "cmd": cmd if cmd is not None else f'"{path}"' if path else "",
            "start": start or iso_ago(days=3), "cpu": 0.0, "mem": 4096, "title": title, "cpuPct": 0.0, "ext": ext, "level": level,
            "flags": [list(f) for f in flags], "sig": {"status": sig, "signer": signer} if path else None}


def conn(pid, name, ra, rp, *, st="Established", public=True, level=-1, flags=()):
    return {"pid": pid, "proto": "tcp", "la": "10.0.0.2", "lp": 50000 + pid, "ra": ra, "rp": rp, "st": st, "name": name, "host": "",
            "public": public, "level": level, "flags": [list(f) for f in flags]}


def live_fixture():
    return {
        "ts": 1767225600.0, "error": None, "elevated": False, "sigPending": 0,
        "defender": {"present": True, "rtp": False},
        "consent": [{"cap": "microphone", "app": "evil.exe", "start": iso_ago(hours=1), "stop": None, "inUse": True}],
        "procs": [
            proc(4, 0, "System", None, title=""),
            proc(650, 4, "lsass.exe", r"C:\Windows\System32\lsass.exe", signer="Microsoft Windows", title=""),
            proc(500, 4, "explorer.exe", r"C:\Windows\explorer.exe", signer="Microsoft Windows", title="Desktop"),
            proc(600, 500, "WINWORD.EXE", r"C:\Program Files\Microsoft Office\WINWORD.EXE", signer="Microsoft Corporation", title="Doc1"),
            proc(700, 600, "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", signer="Microsoft Windows", title="",
                 cmd="powershell -enc QQBBAEEA", level=3, flags=[("high", "Obfuscated or download-and-run command line")]),
            proc(800, 700, "evil.exe", EVIL_PATH, sig="NotSigned", signer="", title="", level=2, start=iso_ago(minutes=5), ext=1,
                 flags=[("low", "Unsigned binary"), ("med", "Runs from a staging folder (Temp)")]),
            proc(900, 500, "forged.exe", r"C:\Program Files\Forged\forged.exe", sig="HashMismatch", signer="Forged Ltd", level=3,
                 flags=[("high", "Signature HashMismatch")]),
            proc(950, 500, "bigcmd.exe", r"C:\Program Files\Big\bigcmd.exe", cmd="A" * 5000),
            proc(1234, 500, "victim.exe", r"C:\Users\fixture\Downloads\victim.exe", sig="NotSigned", signer="", title="", level=1,
                 start="2026-01-01T00:00:00.0000000+00:00", flags=[("low", "Unsigned binary")]),
        ],
        "conns": [
            conn(800, "evil.exe", "203.0.113.9", 4444, level=2, flags=[("med", "Uncommon remote port 4444")]),
            conn(500, "explorer.exe", "10.0.0.9", 445, public=False),
        ],
    }


def modules_fixture():
    persistence_text = ("===== RUN KEYS =====\n"
                        f"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater = {EVIL_PATH}\n"
                        "===== STARTUP FOLDERS =====\n(none)\n")
    return {
        "persistence": {"id": "persistence", "name": "Persistence", "desc": "Autostart points", "admin": False, "status": "done",
                        "started": iso_ago(hours=2), "finished": iso_ago(hours=2), "elevated": False, "ranElevated": False, "error": None,
                        "text": persistence_text, "table": None,
                        "flags": [{"line": 2, "sev": "high", "why": "Run key points into Temp", "section": "RUN KEYS", "text": EVIL_PATH}]},
        "tasks": {"id": "tasks", "name": "Tasks", "desc": "Scheduled tasks", "admin": False, "status": "idle", "started": None, "finished": None,
                  "elevated": False, "ranElevated": None, "error": None, "text": "", "flags": [], "table": None},
        "autoruns": {"id": "autoruns", "name": "Autoruns", "desc": "Autoruns", "admin": True, "status": "idle", "started": None, "finished": None,
                     "elevated": False, "ranElevated": None, "error": None, "text": "", "flags": [], "table": None},
    }


if HAVE_MCP:
    class FixtureClient(SentinelClient):
        """SentinelClient whose legacy endpoints are served from memory."""
        KILL_POLL = (2, 0.05)
        RETRY_SLEEPS = (0.0, 0.0, 0.0)

        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            self.live_data, self.module_data = live_fixture(), modules_fixture()
            self.exclusions, self.kills = [], []

        def legacy(self, method, path, body=None):
            u = urlparse(path)
            if (method, u.path) == ("GET", "/api/live"):
                return copy.deepcopy(self.live_data)
            if (method, u.path) == ("GET", "/api/modules"):
                return [{k: m.get(k) for k in ("id", "name", "desc", "admin", "status", "started", "finished", "error", "ranElevated")}
                        for m in copy.deepcopy(self.module_data).values()]
            if method == "GET" and u.path.startswith("/api/module/"):
                mid = u.path.rsplit("/", 1)[1]
                if mid not in self.module_data:
                    raise SentinelError("not_found", f"no module {mid}", 404)
                return copy.deepcopy(self.module_data[mid])
            if (method, u.path) == ("GET", "/api/hash"):
                return {"sha256": SHA, "path": parse_qs(u.query).get("path", [""])[0]}
            if (method, u.path) == ("POST", "/api/kill"):
                self.kills.append(body["pid"])
                self.live_data["procs"] = [p for p in self.live_data["procs"] if p["pid"] != body["pid"]]
                return {"ok": True, "msg": "SUCCESS"}
            if (method, u.path) == ("GET", "/api/exclusions"):
                return copy.deepcopy(self.exclusions)
            if (method, u.path) == ("POST", "/api/exclusions"):
                ex = {"id": f"ex{len(self.exclusions) + 1}", **body}
                self.exclusions.append(ex)
                return {"ok": True, "exclusion": ex}
            if (method, u.path) == ("POST", "/api/exclusions/delete"):
                self.exclusions[:] = [e for e in self.exclusions if e["id"] != body["id"]]  # in place: for_call() copies share the list
                return {"ok": True}
            raise AssertionError(f"unexpected legacy call {method} {path}")


def new_env(**kw):
    """A running v1 app with every production package, served on loopback."""
    return AppEnv(packages=DEFAULT_PACKAGES, **kw).__enter__()


def clean_env():
    """os.environ without the variables that override MCP client identity."""
    env = dict(os.environ)
    for k in ("SENTINEL_MCP_CLIENT", "SENTINEL_MCP_RUN", "SENTINEL_MCP_HTTP_TOKEN", "SENTINEL_TOKEN", "SENTINEL_PORT"):
        env.pop(k, None)
    return env


def python_exe():
    head, tail = os.path.split(sys.executable)
    return os.path.join(head, "python.exe") if tail.lower() == "pythonw.exe" else sys.executable
