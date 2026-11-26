"""Sentinel: local live malware-investigation dashboard (Windows). Binds 127.0.0.1 only."""
import csv
import ctypes
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
import hashlib

try:  # sentinel.rules exceptions (ledger D8); legacy grading stays exactly as before if unavailable
    from sentinel.rules.hooks import active_flags, apply_live, apply_module, engine_for
except Exception:  # noqa: BLE001
    def engine_for(app): return None
    def apply_live(procs, conns, engine): return procs, conns
    def apply_module(mid, result, engine): return result
    def active_flags(mid, flags, table, engine): return flags

try:  # sentinel.history observation recording; legacy behaviour is unchanged if unavailable
    from sentinel.history.hooks import record_live, record_live_error, record_module
except Exception:  # noqa: BLE001
    def record_live(app, procs, conns, ts): return False
    def record_live_error(app, message): return False
    def record_module(app, mid, result): return False

ROOT = os.path.dirname(os.path.abspath(__file__))
MODDIR = os.path.join(ROOT, "modules")
TOOLS = os.path.join(ROOT, "tools")
RESULTS = os.path.join(ROOT, "results")
PORT = int(os.environ.get("SENTINEL_PORT", "8765"))
TOKEN = secrets.token_hex(16)
NO_WINDOW = 0x08000000
NCPU = os.cpu_count() or 1
ELEVATED = bool(ctypes.windll.shell32.IsUserAnAdmin())
SEV = {"high": 3, "med": 2, "low": 1, "info": 0}

os.makedirs(RESULTS, exist_ok=True)


def ps_args(file, *args):
    return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(MODDIR, file), *args]


def run_ps(file, *args, timeout=120):
    r = subprocess.run(ps_args(file, *args), capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    return r.stdout.decode("utf-8", "replace")


# ---------------------------------------------------------------- live state

LOCK = threading.Lock()
STOPPING = threading.Event()  # set by /api/shutdown so the background loops stop spawning PowerShell
LIVE = {"procs": [], "conns": [], "consent": [], "ts": 0, "error": None, "defender": {}}
SIG = {}          # path -> {"status", "signer"}
SIG_PENDING = set()
DNS = {}          # ip -> hostname | ""
DNS_POOL = ThreadPoolExecutor(8)
PREV_CPU = {}     # (pid, start) -> (cpu_seconds, t)


def filetime(ft):
    if not ft:
        return None
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft / 10)).astimezone().isoformat(timespec="seconds")


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        return a.is_global
    except ValueError:
        return False


def resolve(ip):
    try:
        DNS[ip] = socket.gethostbyaddr(ip)[0]
    except OSError:
        DNS[ip] = ""


SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "dwm.exe", "sihost.exe",
    "ctfmon.exe", "runtimebroker.exe", "lsaiso.exe", "fontdrvhost.exe", "searchindexer.exe", "wmiprvse.exe",
}
STAGING = re.compile(r"\\(temp|tmp|downloads)\\|\\users\\public\\|\\\$recycle\.bin\\|\\appdata\\roaming\\[^\\]+\.exe$|^c:\\programdata\\[^\\]+\.exe$|\\windows\\temp\\", re.I)
# Native libraries that Java (LWJGL/JNA/sqlite-jdbc), PyInstaller (_MEI) and Node/bun (<guid>.tmp.node) unpack on every launch.
RUNTIME_EXTRACT = re.compile(r"\\temp\\(lwjgl_[^\\]+|jna[-\d]*|_mei\d+|[^\\]*jna\d+\.dll$|[0-9a-f-]{36}\.tmp\.(node|exe)$|\d+windows-x86_64-|sqlite-[^\\]*sqlitejdbc|controlify-native|proxy_vole|flatlaf\.temp|bunx-\d+-[^\\]+\\node_modules\\)|\\jdownloader 2\\tmp\\|\\tmp\\jna\d+\.dll$", re.I)


def staging_grade(path):
    p = path.lower()
    if RUNTIME_EXTRACT.search(p):
        return "low", "Runtime-extracted native library (Java/PyInstaller/Node)"
    if STAGING.search(p):
        return "med", "Unsigned executable in a staging folder"
    return "low", "Unsigned executable"


EVIL_CMD = re.compile(r"\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|-w(indowstyle)?\s+hidden|mshta\s+(http|javascript|vbscript)|regsvr32.+/i:http|certutil.+-urlcache|bitsadmin.+/transfer", re.I)
COMMON_PORTS = {80, 443, 853, 993, 995, 465, 587, 143, 110, 25, 22, 5222, 5223, 5228, 3478, 3479, 19302, 8443, 7680}
BAD_SIG = {"NotSigned", "HashMismatch", "NotTrusted", "Incompatible"}


def assess_proc(p, sig, ext):
    flags = []
    path = (p.get("path") or "").lower()
    name = (p.get("name") or "").lower()
    cmd = p.get("cmd") or ""
    if name in SYSTEM_NAMES and path and not re.match(r"c:\\windows\\(system32|syswow64|winsxs)\\", path):
        flags.append(("high", f"System process name running from {p['path']}"))
    if name == "explorer.exe" and path and path != r"c:\windows\explorer.exe":
        flags.append(("high", f"explorer.exe running from {p['path']}"))
    if sig:
        st = sig["status"]
        if st in ("HashMismatch", "NotTrusted", "Incompatible"):
            flags.append(("high", f"Signature {st}"))
        elif st == "NotSigned":
            flags.append(("low", "Unsigned binary"))
        elif st not in ("Valid", "UnknownError"):
            flags.append(("low", f"Signature {st}"))
    if path and STAGING.search(path):
        flags.append(("med", "Runs from a user-writable staging folder"))
    if EVIL_CMD.search(cmd):
        flags.append(("high", "Obfuscated or download-and-run command line"))
    if name in ("mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe"):
        flags.append(("med", f"{name} running (common malware launcher)"))
    if ext and sig and sig["status"] in BAD_SIG:
        flags.append(("med", f"Unsigned process with {ext} internet connection(s)"))
    elif ext:
        flags.append(("info", f"{ext} internet connection(s)"))
    return flags


def assess_conn(c, proc, sig):
    flags = []
    pub = is_public(c["ra"]) if c["ra"] else False
    if c["st"] == "Listen":
        if c["la"] in ("0.0.0.0", "::") and sig and sig["status"] in BAD_SIG and proc and proc.get("path"):
            flags.append(("med", "Unsigned process listening on all interfaces"))
        return flags
    if pub and sig and sig["status"] in BAD_SIG and proc and proc.get("path"):
        flags.append(("med", "Unsigned process talking to the internet"))
    if pub and c["rp"] not in COMMON_PORTS:
        flags.append(("low", f"Uncommon remote port {c['rp']}"))
    if pub and c["rp"] == 80:
        flags.append(("info", "Plain HTTP"))
    return flags


def level(flags):
    return max((SEV[f[0]] for f in flags), default=-1)


# ---------------------------------------------------------------- exclusions (user allowlist)

EXCL_FILE = os.path.join(RESULTS, "exclusions.json")
EXCL_KINDS = {"process", "ip", "host", "port", "finding"}
EXCL_LOCK = threading.Lock()
EXCL = []


def load_exclusions():
    global EXCL
    try:
        with open(EXCL_FILE, encoding="utf-8") as fh:
            EXCL = [e for e in json.load(fh) if e.get("kind") in EXCL_KINDS]
    except (OSError, ValueError):
        EXCL = []


def save_exclusions():
    tmp = EXCL_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(EXCL, fh, indent=1)
    os.replace(tmp, EXCL_FILE)


def _host_match(pattern, host):
    pattern, host = pattern.lower(), (host or "").lower()
    if pattern.startswith("*."):
        return host == pattern[2:] or host.endswith(pattern[1:])
    return host == pattern


def excl_for_proc(p):
    path, name = (p.get("path") or "").lower(), (p.get("name") or "").lower()
    for e in EXCL:
        if e["kind"] == "process" and e["value"].lower() in (path, name):
            return e
    return None


def excl_for_conn(c, proc):
    port = c["lp"] if c["st"] == "Listen" else c["rp"]
    for e in EXCL:
        k, v = e["kind"], e["value"]
        if (k == "ip" and c["ra"] and v == c["ra"]) or (k == "host" and c.get("host") and _host_match(v, c["host"])) \
                or (k == "port" and str(port) == str(v)):
            return e
    return excl_for_proc(proc) if proc else None


def excl_for_finding(mid, text):
    for e in EXCL:
        if e["kind"] == "finding" and e.get("module") == mid and e["value"] == text:
            return e
    return None


def apply_excl(item, e):
    """Keep an excluded item visible but ungraded; its original flags move to excludedFlags."""
    if e:
        item["excluded"] = {"id": e["id"], "kind": e["kind"], "value": e["value"]}
        item["excludedFlags"], item["flags"], item["level"] = item["flags"], [], -1


def live_loop():
    while not STOPPING.is_set():
        t0 = time.time()
        try:
            d = json.loads(run_ps("live.ps1", timeout=60))
            now = time.time()
            procs = {p["pid"]: p for p in d.get("procs") or []}
            conns = d.get("conns") or []
            ext_count = {}
            for c in conns:
                if c["st"] == "Established" and is_public(c["ra"]):
                    ext_count[c["pid"]] = ext_count.get(c["pid"], 0) + 1
                    if c["ra"] not in DNS:
                        DNS[c["ra"]] = None
                        DNS_POOL.submit(resolve, c["ra"])
            new_prev = {}
            for p in procs.values():
                key = (p["pid"], p.get("start"))
                prev = PREV_CPU.get(key)
                p["cpuPct"] = round(max(0.0, (p["cpu"] - prev[0]) / max(now - prev[1], 0.5) / NCPU * 100), 1) if prev else 0.0
                new_prev[key] = (p["cpu"], now)
                path = p.get("path")
                sig = SIG.get(path) if path else None
                if path and path not in SIG:
                    SIG_PENDING.add(path)
                p["sig"] = sig
                p["ext"] = ext_count.get(p["pid"], 0)
                p["flags"] = assess_proc(p, sig, p["ext"])
                p["level"] = level(p["flags"])
                apply_excl(p, excl_for_proc(p))
            PREV_CPU.clear()
            PREV_CPU.update(new_prev)
            for c in conns:
                proc = procs.get(c["pid"])
                c["name"] = proc["name"] if proc else ("System" if c["pid"] == 4 else "?")
                c["host"] = DNS.get(c["ra"]) or ""
                c["public"] = is_public(c["ra"]) if c["ra"] else False
                c["flags"] = assess_conn(c, proc, SIG.get(proc.get("path")) if proc and proc.get("path") else None)
                c["level"] = level(c["flags"])
                apply_excl(c, excl_for_conn(c, proc))
            consent = []
            # In-use first, then newest first. Sort on the raw FILETIME: the formatted strings carry DST-varying offsets.
            raw = sorted(d.get("consent") or [], key=lambda e: (not (e["start"] and not e["stop"]), -(e["start"] or 0)))
            for e in raw:
                consent.append({
                    "cap": e["cap"], "app": e["app"].replace("#", "\\"),
                    "start": filetime(e["start"]), "stop": filetime(e["stop"]),
                    "inUse": bool(e["start"]) and not e["stop"],
                })
            plist, conns = apply_live(list(procs.values()), conns, engine_for(V1))
            with LOCK:
                LIVE.update(procs=plist, conns=conns, consent=consent, ts=now, error=None)
            record_live(V1, plist, conns, now)
        except Exception as e:  # keep the loop alive; surface the error in the UI
            with LOCK:
                LIVE["error"] = f"{type(e).__name__}: {e}"
            record_live_error(V1, f"{type(e).__name__}: {e}")
        time.sleep(max(0.5, 3 - (time.time() - t0)))


def sig_loop():
    listfile = os.path.join(RESULTS, ".siglist.txt")
    while not STOPPING.is_set():
        batch = list(SIG_PENDING)[:60]
        if not batch:
            time.sleep(1)
            continue
        with open(listfile, "w", encoding="utf-8") as f:
            f.write("\n".join(batch))
        try:
            for s in json.loads(run_ps("sig.ps1", "-ListFile", listfile, timeout=180) or "[]"):
                SIG[s["path"]] = {"status": s["status"], "signer": s["signer"]}
        except Exception:
            pass
        for p in batch:
            SIG.setdefault(p, {"status": "UnknownError", "signer": ""})
            SIG_PENDING.discard(p)


def status_loop():
    while not STOPPING.is_set():
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { $m=Get-MpComputerStatus; ConvertTo-Json -Compress -InputObject @{present=$true;rtp=$m.RealTimeProtectionEnabled;av=$m.AntivirusEnabled;tamper=$m.IsTamperProtected;sigAge=$m.AntivirusSignatureAge} } else { ConvertTo-Json -Compress -InputObject @{present=$false;serviceKey=(Test-Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDefend)} }"],
                capture_output=True, timeout=60, creationflags=NO_WINDOW).stdout.decode("utf-8", "replace")
            with LOCK:
                LIVE["defender"] = json.loads(out)
        except Exception:
            pass
        time.sleep(30)


# ---------------------------------------------------------------- scan modules

MODULES = [
    {"id": "persistence", "name": "Persistence", "kind": "ps", "file": "ir1.ps1",
     "desc": "Run keys, Winlogon, LSA, AppInit, IFEO hijacks, startup folders, WMI subscriptions, services and drivers with signer."},
    {"id": "tasks", "name": "Tasks, processes, Defender", "kind": "ps", "file": "ir2.ps1",
     "desc": "Scheduled tasks, tasks hiding under \\Microsoft\\, unsigned processes, script-host command lines, Defender state, exclusions and detection history."},
    {"id": "network", "name": "Network and accounts", "kind": "ps", "file": "ir3.ps1",
     "desc": "Listeners, connections, hosts file, proxy, DNS, RDP/WinRM/SSH, firewall allow rules, local admins, non-standard root certificates."},
    {"id": "artifacts", "name": "Capture history and artifacts", "kind": "ps", "file": "ir4.ps1",
     "desc": "Screen/camera/mic consent history, plug_daemon.py, recent executables in staging folders, browser extensions, native messaging hosts, PowerShell history, recent installs."},
    {"id": "autoruns", "name": "Autoruns + VirusTotal", "kind": "autoruns", "admin": True,
     "desc": "Sysinternals autorunsc: every autostart location, signature-verified, hash-checked against VirusTotal (hashes only, nothing uploaded). Microsoft-signed entries hidden."},
    {"id": "sigcheck", "name": "Unsigned executables", "kind": "sigcheck",
     "desc": "Sysinternals sigcheck over AppData, ProgramData, Temp, Downloads, Public: every unsigned executable, with SHA-256 for manual VirusTotal lookup. Staging-folder files graded higher."},
    {"id": "memory", "name": "Memory implants", "kind": "hollows", "admin": True,
     "desc": "hollows_hunter: hollowed processes, injected PEs, shellcode, inline hooks, sleeping beacons in thread stacks. Report only, no dumps or kills."},
    {"id": "msert_quick", "name": "Microsoft Safety Scanner (quick)", "kind": "msert", "mode": "quick", "admin": True,
     "desc": "Standalone Microsoft malware scanner; works with Defender removed. Detect-only (nothing is deleted). Downloads about 200 MB on first run."},
    {"id": "msert_full", "name": "Microsoft Safety Scanner (full)", "kind": "msert", "mode": "full", "admin": True,
     "desc": "Same engine, every file on every drive. Detect-only. Takes one to several hours."},
]
MOD_BY_ID = {m["id"]: m for m in MODULES}
RES = {}


def load_results():
    for m in MODULES:
        f = os.path.join(RESULTS, m["id"] + ".json")
        if os.path.exists(f):
            try:
                with open(f, encoding="utf-8") as fh:
                    r = json.load(fh)
                if r.get("status") == "running":
                    r["status"] = "error"
                    r["error"] = "Interrupted (server restarted)"
                RES[m["id"]] = r
            except Exception:
                pass


def save_result(mid):
    with open(os.path.join(RESULTS, mid + ".json"), "w", encoding="utf-8") as fh:
        json.dump(RES[mid], fh)


# Section-aware rules for text modules: (section regex, line regex, severity, reason)
RULES = [
    (r"IFEO", r"\S", "high", "Image hijack / silent-exit monitor"),
    (r"WMI PERSISTENCE", r"^(Filter|CmdConsumer|ScriptConsumer|Binding)(?!.*(SCM Event Log|BVTFilter|DellCommandPowerManager))", "high", "WMI event subscription"),
    (r"WMI PERSISTENCE", r"DellCommandPowerManager", "info", "Dell Command | Power Manager subscription (vendor software)"),
    (r"WINLOGON", r"^Shell=(?!explorer\.exe$)", "high", "Non-default Winlogon shell"),
    (r"WINLOGON", r"(?i)^Userinit=(?!C:\\WINDOWS\\system32\\userinit\.exe,?$)", "high", "Non-default Userinit"),
    (r"WINLOGON", r"^AppInit_DLLs(\(32\))?=\S", "high", "AppInit DLL injection"),
    (r"^HOSTS FILE", r"\S", "med", "Hosts file override"),
    (r"PROXY", r"ProxyEnable=1|AutoConfigURL=\S", "med", "System proxy configured"),
    (r"^DEFENDER$", r"DefenderRemoved=True|RegisteredAV=None", "high", "No antivirus: Defender removed and nothing else registered"),
    (r"^DEFENDER$", r"PolicyDisable\w+=1|RTP=False|AV=False|Behavior=False", "high", "Defender protection disabled"),
    (r"^DEFENDER$", r"Tamper=False", "med", "Tamper protection off"),
    (r"^DEFENDER$", r"^(Excl\w+: \S|RegExcl)", "med", "Defender exclusion (malware adds these)"),
    (r"THREAT HISTORY", r"\S", "high", "Defender detection"),
    (r"DEFENDER EVENTS", r"\[(1116|1117|5001|5010|5012)\]", "high", "Defender detection / protection disabled event"),
    (r"DEFENDER EVENTS", r"\[5007\]", "low", "Defender configuration changed"),
    (r"REMOTE ACCESS SOFTWARE", r"^Service: .* Running", "med", "Remote-access service running"),
    (r"REMOTE ACCESS SOFTWARE", r"^(Installed|Service):", "low", "Remote-access software present"),
    (r"INCOMING SESSIONS", r"^RustDesk peer", "info", "Remote peer this PC connected with"),
    (r"INCOMING SESSIONS", r"^AnyDesk session: Outgoing", "info", "Outgoing AnyDesk session (this PC controlled another device)"),
    (r"INCOMING SESSIONS", r"^AnyDesk session: Incoming", "high", "Incoming AnyDesk session (someone controlled this PC)"),
    (r"INCOMING SESSIONS", r"Got new connection|Connection opened from|Logged in from|login from", "high", "Incoming remote-access session"),
    (r"INCOMING SESSIONS", r"Rejected unauthorized connection on ipc", "info", "Local IPC rejection (not a remote login)"),
    (r"UNSIGNED", r"HashMismatch|NotTrusted", "high", "Tampered signature"),
    (r"UNSIGNED", r"NotSigned", "low", "Unsigned running binary"),
    (r"NON-MICROSOFT SERVICES|DRIVERS", r"HashMismatch|NotTrusted", "high", "Tampered signature"),
    (r"NON-MICROSOFT SERVICES|DRIVERS", r"NotSigned", "med", "Unsigned service/driver"),
    (r"MICROSOFT-PATH TASKS", r"\S", "med", "Task under \\Microsoft\\ running a non-system binary"),
    (r"SCHEDULED TASKS", r"(?i)(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32).*(\\appdata\\|\\temp\\|http)", "high", "Task runs a script host from user space"),
    (r"PROCESSES RUNNING FROM", r"\S", "med", "Process in staging folder"),
    (r"RDP", r"fDenyTSConnections=0", "med", "Remote Desktop enabled"),
    (r"RDP", r"^(WinRM|sshd|RemoteRegistry) Running", "med", "Remote management service running"),
    (r"FIREWALL PROFILES", r"Enabled=False", "high", "Firewall profile disabled"),
    (r"ROOT CERTS", r"^LocalKey:", "med", "Root CA created on this PC (its private key is here; malware can mint trusted certs)"),
    (r"ROOT CERTS", r"^Recent:", "med", "Recently added root CA outside Microsoft's program (can intercept HTTPS)"),
    (r"ROOT CERTS", r"^Legacy:", "low", "Old root CA removed from Microsoft's program"),
    (r"RECENT EXECUTABLES", r"(?i)(NotSigned|HashMismatch)(?!.*\\temp\\(lwjgl_|jna|_mei\d|[0-9a-f-]{36}\.tmp\.|\d+windows-x86_64-|sqlite-|controlify-native|proxy_vole))", "med", "Recent unsigned executable in staging folder"),
    (r"RECENT EXECUTABLES", r"NotSigned", "low", "Recent unsigned file (runtime-extracted library)"),
    (r"RECENT EXECUTABLES", r"(?i)\.(ps1|vbs|js|hta|bat|cmd)$", "low", "Recent script in staging folder"),
    (r"POWERSHELL HISTORY", r"\S", "med", "Download/exec pattern in PowerShell history"),
    (r"NATIVE MESSAGING", r"\S", "info", "Browser native messaging host"),
    (r"EXTENSIONS", r"tabCapture|desktopCapture|debugger", "med", "Extension can capture tabs/screen or debug pages"),
    (r"CONSENT STORE: graphicsCapture", r"start=", "info", "App used Windows screen capture"),
    (r"STARTUP FOLDERS", r"\S", "info", "Startup folder item"),
    (r".", r"(?i)\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring|invoke-expression|mshta\s+http|certutil.+-urlcache", "high", "Obfuscated or download-and-run command"),
    (r"^(?!RECENT EXECUTABLES|PROCESSES RUNNING FROM|UNSIGNED)", r"(?i)\\(temp|downloads)\\|\\users\\public\\|\\windows\\temp\\", "med", "References a staging-folder path"),
]
RULES_C = [(re.compile(s), re.compile(l), sev, why) for s, l, sev, why in RULES]


def flag_text(text):
    flags, section = [], ""
    for i, line in enumerate(text.splitlines()):
        m = re.match(r"^=+ (.+?) =+$", line.strip())
        if m:
            section = m.group(1)
            continue
        if not line.strip() or line.strip().startswith("---"):
            continue
        best = None
        for s, l, sev, why in RULES_C:
            if s.search(section) and l.search(line) and (best is None or SEV[sev] > SEV[best[0]]):
                best = (sev, why)
        if best:
            flags.append({"line": i, "sev": best[0], "why": best[1], "section": section, "text": line.strip()[:300]})
    return flags


def stream(cmd, r, cwd=None):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NO_WINDOW, cwd=cwd)
    for raw in iter(p.stdout.readline, b""):
        r["text"] += raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "")
    p.wait()
    return p.returncode


def decode_tool(b):
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16")
    if len(b) > 1 and b[1:2] == b"\x00":
        return b.decode("utf-16-le")
    return b.decode("utf-8", "replace")


def vt_ratio(s):
    m = re.match(r"\s*(\d+)\|(\d+)", s or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def csv_table(text, cols, judge):
    rows = list(csv.DictReader(io.StringIO(text)))
    out, flags = [], []
    for row in rows:
        row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
        fl = judge(row)
        cells = [row.get(c, "") for c in cols]
        out.append({"cells": cells, "flags": fl, "level": level(fl), "key": " | ".join(x for x in cells[:3] if x)[:300]})
    out.sort(key=lambda r: -r["level"])
    for i, r in enumerate(out):
        for sev, why in r["flags"]:
            if SEV[sev] >= 1:
                flags.append({"line": i, "sev": sev, "why": why, "section": "", "text": r["key"]})
    return {"columns": cols, "rows": out}, flags


def judge_vt(row, signer_key):
    fl = []
    vt = vt_ratio(row.get("VT detection"))
    if vt and vt[0] >= 3:
        fl.append(("high", f"VirusTotal {vt[0]}/{vt[1]} engines detect this"))
    elif vt and vt[0] > 0:
        fl.append(("med", f"VirusTotal {vt[0]}/{vt[1]} (low count, often a false positive)"))
    elif (row.get("VT detection") or "").lower().startswith("unknown"):
        fl.append(("low", "Hash unknown to VirusTotal"))
    signer = row.get(signer_key, "")
    if signer.startswith("(Not verified)") or signer in ("Unsigned",):
        fl.append(("low", "Unsigned"))
    if "File not found" in row.get("Image Path", ""):
        fl.append(("low", "Entry points to a missing file"))
    return fl


JIT_PROCS = re.compile(r"(?i)^(chrome|msedge|msedgewebview2|firefox|floorp|vivaldi|brave|comet|electron|beeper|discord|slack|code|cursor|pishift|omp|.*node|bun|java|javaw|dotnet|steamwebhelper|raycast|mailclient.*|.*\.cef|wallpaper.*|webwallpaper64|ui32|chatgpt|claude|codex|steelseries.*|powershell|pwsh|textinputhost|searchhost|widgets|startmenuexperiencehost)\.exe$")


def is_jit(path, name):
    """JIT runtimes write executable code at runtime: known names, or Electron/Chromium bundles beside the exe."""
    if JIT_PROCS.match(name):
        return True
    d = os.path.dirname(path)
    return bool(d) and any(os.path.exists(os.path.join(d, f)) for f in ("v8_context_snapshot.bin", "snapshot_blob.bin", os.path.join("resources", "app.asar")))


def hollows_table(out):
    """Grade each hollows_hunter process report by detection type, not by mere presence."""
    cols = ["PID", "Process", "Implanted PE", "Shellcode", "Replaced", "Header mod", "Hooks/patches", "IAT hooks", "Path"]
    rows, flags = [], []
    for root, _, files in os.walk(out):
        if "scan_report.json" not in files:
            continue
        try:
            with open(os.path.join(root, "scan_report.json"), encoding="utf-8", errors="replace") as fh:
                rep = json.load(fh)
        except Exception:
            continue
        mod = (rep.get("scanned") or {}).get("modified") or {}
        n = lambda k: int(mod.get(k) or 0)
        path = rep.get("main_image_path") or ""
        name = os.path.basename(path) or "?"
        pe, shc, rep_, hdr = n("implanted_pe"), n("implanted_shc"), n("replaced"), n("hdr_modified")
        hooks, iat = n("patched"), n("iat_hooked")
        # Hook engines (Windhawk, TranslucentTB, overlays) allocate small private RX trampoline pages next to
        # every hook; a payload is usually a large region or carries a PE header.
        regions = [s["workingset_scan"] for s in rep.get("scans") or [] if isinstance(s, dict) and "workingset_scan" in s]
        big = [g for g in regions if g.get("has_pe") or int(str(g.get("module_size") or "0"), 16) > 0x10000]
        trampolines_only = shc and hooks and not big
        jit = is_jit(path, name)
        fl = []
        if pe or (rep_ and not jit):
            fl.append(("high", f"{'Implanted PE' if pe else 'Replaced/hollowed module'} in {name}"))
        elif rep_:
            fl.append(("med", f"Replaced module in {name} (self-modifying runtime such as bun/Electron; verify)"))
        if shc and trampolines_only:
            fl.append(("low", f"{shc} small executable page(s) beside {hooks} hook(s) in {name}: hook trampolines (Windhawk-style)"))
        elif shc and jit:
            fl.append(("low", f"Executable private memory in {name} (JIT runtime: V8/Chakra/.NET generate code at runtime)"))
        elif shc and not big:
            fl.append(("med", f"{shc} small executable page(s) without hooks in {name} (often ATL/runtime thunks; verify the binary's signature)"))
        elif shc:
            fl.append(("high", f"Shellcode-like memory in {name} ({len(big)} large region(s); not a JIT runtime)"))
        if hdr:
            fl.append(("med", f"Modified PE header in {name}"))
        if (hooks or iat) and not fl:
            fl.append(("low", f"Inline/IAT hooks only in {name} (hook injectors like Windhawk cause this)"))
        rows.append({"cells": [str(rep.get("pid", "")), name, str(pe), str(shc), str(rep_), str(hdr), str(hooks), str(iat), path],
                     "flags": fl, "level": level(fl), "key": f"{name} {path}"})  # no PID: it changes every run
    rows.sort(key=lambda r: -r["level"])
    for i, row in enumerate(rows):
        for sev, why in row["flags"]:
            flags.append({"line": i, "sev": sev, "why": why, "section": "MEMORY", "text": row["key"]})
    return {"columns": cols, "rows": rows}, flags


def run_module(mid):
    m = MOD_BY_ID[mid]
    r = {"status": "running", "started": datetime.now().isoformat(timespec="seconds"), "finished": None,
         "text": "", "flags": [], "table": None, "error": None, "elevated": ELEVATED}
    RES[mid] = r
    try:
        if m["kind"] == "ps":
            stream(ps_args(m["file"]), r)
            r["flags"] = flag_text(r["text"])
        elif m["kind"] == "msert":
            exe = os.path.join(TOOLS, "msert.exe")
            if not os.path.exists(exe) or time.time() - os.path.getmtime(exe) > 7 * 86400:
                r["text"] += "Downloading Microsoft Safety Scanner (~200 MB; definitions expire after 10 days)...\n"
                urllib.request.urlretrieve("https://go.microsoft.com/fwlink/?LinkId=212732", exe)
            listfile = os.path.join(RESULTS, ".msertsig.txt")
            with open(listfile, "w", encoding="utf-8") as fh:
                fh.write(exe)
            sig = json.loads(run_ps("sig.ps1", "-ListFile", listfile) or "[]")
            if not sig or sig[0]["status"] != "Valid" or "Microsoft" not in sig[0]["signer"]:
                raise RuntimeError(f"msert.exe signature check failed: {sig}")
            r["text"] += f"Signature: {sig[0]['status']} ({sig[0]['signer']})\nScanning ({m['mode']}, detect-only)...\n"
            log = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "debug", "msert.log")
            before = ""
            if os.path.exists(log):
                with open(log, "rb") as fh:
                    before = decode_tool(fh.read())
            subprocess.run([exe, "/Q", "/N"] + (["/F"] if m["mode"] == "full" else []), creationflags=NO_WINDOW, timeout=8 * 3600)
            with open(log, "rb") as fh:
                after = decode_tool(fh.read())
            r["text"] += after[len(before):] if after.startswith(before[:200]) else after
            r["flags"] = [{"line": i, "sev": "high", "why": "Microsoft Safety Scanner detection", "section": "MSERT", "text": l.strip()[:300]}
                          for i, l in enumerate(r["text"].splitlines())
                          if re.search(r"Threat Detected|Infected|^\s*(file|regkey|process|service|containerfile):", l, re.I)]
        elif m["kind"] == "autoruns":
            r["text"] = "Running autorunsc with VirusTotal hash lookups. This takes several minutes.\n"
            out = os.path.join(RESULTS, "autoruns.csv")
            subprocess.run([os.path.join(TOOLS, "autorunsc64.exe"), "-accepteula", "-nobanner", "-a", "*", "-c", "-h", "-m", "-s",
                            "-v", "-vt", "-o", out, "*"], capture_output=True, creationflags=NO_WINDOW, timeout=3600)
            with open(out, "rb") as fh:
                text = decode_tool(fh.read())
            cols = ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"]
            r["table"], r["flags"] = csv_table(text, cols, lambda row: judge_vt(row, "Signer"))
            r["text"] += f"{len(r['table']['rows'])} non-Microsoft autostart entries.\n"
        elif m["kind"] == "sigcheck":
            dirs = [os.environ["LOCALAPPDATA"], os.environ["APPDATA"], r"C:\ProgramData", os.environ["TEMP"],
                    os.path.join(os.environ["USERPROFILE"], "Downloads"), r"C:\Users\Public"]
            parts, header = [], None
            for d in dirs:
                r["text"] += f"Scanning {d} ...\n"
                cp = subprocess.run([os.path.join(TOOLS, "sigcheck64.exe"), "-accepteula", "-nobanner", "-c", "-e", "-s", "-u", "-h", d],
                                    capture_output=True, creationflags=NO_WINDOW, timeout=7200)
                t = decode_tool(cp.stdout).strip().splitlines()
                if t:
                    header = header or t[0]
                    parts.extend(t[1:])
            text = "\n".join([header] + parts) if header else ""
            cols = ["Path", "Verified", "Publisher", "Date", "SHA256"]
            judge = lambda row: [staging_grade(row.get("Path", ""))]
            r["table"], r["flags"] = csv_table(text, cols, judge)
            r["text"] += f"{len(r['table']['rows'])} unsigned executables.\n"
        elif m["kind"] == "hollows":
            out = os.path.join(RESULTS, "hollows")
            shutil.rmtree(out, ignore_errors=True)
            r["text"] = "Scanning every process's memory. Takes a few minutes; CPU will spike.\n"
            stream([os.path.join(TOOLS, "hollows_hunter64.exe"), "/hooks", "/shellc", "3", "/threads", "/dnet", "4",
                    "/ofilter", "1", "/quiet", "/dir", out], r)
            r["table"], r["flags"] = hollows_table(out)
            r["text"] += f"{len(r['table']['rows'])} processes with anomalies. Hook-only rows are typical of Windhawk, Process Lasso, overlays and anti-cheat.\n"
        r["status"] = "done"
    except Exception as e:
        r["status"] = "error"
        r["error"] = f"{type(e).__name__}: {e}"
    if STOPPING.is_set():  # shutdown killed this module's tool and already saved it as stopped
        return
    r["finished"] = datetime.now().isoformat(timespec="seconds")
    save_result(mid)
    record_module(V1, mid, dict(r))


def row_key(mid, row):
    """Stable identity of a table row's finding (what a finding exclusion stores)."""
    if row.get("key"):
        return row["key"]
    if mid == "memory":
        return f"{row['cells'][1]} {row['cells'][8]}"
    return " | ".join(x for x in row["cells"][:3] if x)[:300]


def visible_flags(mid, flags):
    return [f for f in flags or [] if not excl_for_finding(mid, f["text"])]


def module_summary(m):
    r = RES.get(m["id"]) or {}
    fl = visible_flags(m["id"], r.get("flags"))
    excluded = len(r.get("flags") or []) - len(fl)
    fl = active_flags(m["id"], fl, r.get("table"), engine_for(V1))
    counts = {k: sum(1 for f in fl if f["sev"] == k) for k in SEV}
    return {**{k: m.get(k) for k in ("id", "name", "desc", "admin", "confirm")},
            "status": r.get("status", "idle"), "started": r.get("started"), "finished": r.get("finished"),
            "error": r.get("error"), "counts": counts, "ranElevated": r.get("elevated"),
            "excludedCount": excluded,
            "top": sorted([f for f in fl if SEV[f["sev"]] >= 2], key=lambda f: -SEV[f["sev"]])[:40]}


def module_detail(mid):
    """Full result with finding exclusions applied: excluded flags are dropped, excluded table rows are ungraded."""
    r = dict(RES.get(mid) or {"status": "idle"})
    r["flags"] = visible_flags(mid, r.get("flags"))
    if r.get("table"):
        rows = []
        for row in r["table"]["rows"]:
            row = {**row, "key": row_key(mid, row)}
            apply_excl(row, excl_for_finding(mid, row["key"]))
            rows.append(row)
        r["table"] = {**r["table"], "rows": rows}
    return apply_module(mid, {**module_summary(MOD_BY_ID[mid]), **r}, engine_for(V1))


# ---------------------------------------------------------------- /api/v1 (sentinel package; legacy endpoints never depend on it)

V1 = None  # sentinel.app.App once start_v1() succeeds


def start_v1():
    """Build the v1 API beside the legacy server. Any failure leaves V1 = None: /api/v1 answers 503, legacy is unaffected."""
    global V1
    try:
        from sentinel.app import build_app, default_config
        from sentinel.foundation.legacy import ServerLegacyBridge
        V1 = build_app(default_config(port=PORT, token=TOKEN, results_dir=RESULTS), legacy=ServerLegacyBridge(sys.modules[__name__]))
    except Exception as e:
        V1 = None
        print(f"Sentinel v1 API unavailable: {type(e).__name__}: {e}", flush=True)


def mcp_selftest(tool, args):
    """Drive a real stdio MCP server end to end (Settings -> MCP server -> Test). Called by the v1 ``mcp.test`` job."""
    from sentinel_mcp.selftest import run
    return run(PORT, TOKEN, tool, args)


def v1_dispatch(h):
    """Route /api/v1 paths to the v1 app, which does its own Host/Origin/token checks. True if handled."""
    p = urlparse(h.path).path
    if p != "/api/v1" and not p.startswith("/api/v1/"):
        return False
    if V1 is None:
        n = int(h.headers.get("Content-Length") or 0) if (h.headers.get("Content-Length") or "").isdigit() else 0
        if 0 < n <= 65536:  # drain a small unread body so Windows does not reset the reply away
            h.rfile.read(n)
        rid = "req_" + secrets.token_hex(8)
        h._send(503, {"error": {"code": "v1_unavailable", "message": "The v1 API is not available; legacy endpoints still work.",
                                "request_id": rid}}, headers={"X-Request-Id": rid})
        return True
    return V1.handle(h)


# The token-bearing dashboard page: no framing (clickjacking of approval dialogs), no plugins, no foreign script or
# connections. Styles need 'unsafe-inline' (Radix injects a <style>; React sets style attributes). The built UI has no
# inline script; the legacy single-file fallback does, so only it gets 'unsafe-inline' for scripts.
UI_CSP = ("default-src 'self'; script-src 'self'{script}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
          "font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
          "frame-ancestors 'none'")


def page_headers(legacy_page=False):
    return {"Content-Security-Policy": UI_CSP.format(script=" 'unsafe-inline'" if legacy_page else ""),
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}


# ---------------------------------------------------------------- HTTP

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _ok_origin(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _send(self, code, body, ctype="application/json", headers=None):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if v1_dispatch(self):
            return
        if not self._ok_origin():
            return self._send(403, {"error": "bad host"})
        u = urlparse(self.path)
        dist = os.path.join(ROOT, "ui", "dist")
        if u.path == "/":
            page = os.path.join(dist, "index.html")
            legacy_page = not os.path.isfile(page)
            if legacy_page:  # UI not built: fall back to the single-file dashboard (inline script + onclick handlers)
                page = os.path.join(ROOT, "index.html")
            with open(page, "rb") as fh:
                return self._send(200, fh.read().replace(b"__TOKEN__", TOKEN.encode()), "text/html; charset=utf-8",
                                  headers=page_headers(legacy_page))
        if u.path.startswith("/assets/"):
            base = os.path.realpath(os.path.join(dist, "assets"))
            f = os.path.realpath(os.path.join(base, u.path[len("/assets/"):]))
            if not f.startswith(base + os.sep) or not os.path.isfile(f):
                return self._send(404, {})
            types = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".woff": "font/woff",
                     ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json"}
            with open(f, "rb") as fh:
                return self._send(200, fh.read(), types.get(os.path.splitext(f)[1].lower(), "application/octet-stream"),
                                  headers={"X-Content-Type-Options": "nosniff"})
        if self.headers.get("X-Token") != TOKEN:
            return self._send(403, {"error": "token"})
        if u.path == "/api/live":
            with LOCK:
                return self._send(200, {**LIVE, "elevated": ELEVATED, "sigPending": len(SIG_PENDING)})
        if u.path == "/api/modules":
            return self._send(200, [module_summary(m) for m in MODULES])
        if u.path.startswith("/api/module/"):
            mid = u.path.rsplit("/", 1)[1]
            if mid not in MOD_BY_ID:
                return self._send(404, {})
            return self._send(200, module_detail(mid))
        if u.path == "/api/exclusions":
            with EXCL_LOCK:
                return self._send(200, EXCL)
        if u.path == "/api/hash":
            path = parse_qs(u.query).get("path", [""])[0]
            h = hashlib.sha256()
            try:
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
            except OSError as e:
                return self._send(200, {"error": str(e)})
            return self._send(200, {"sha256": h.hexdigest()})
        self._send(404, {})

    def do_POST(self):
        if v1_dispatch(self):
            return
        if not self._ok_origin() or self.headers.get("X-Token") != TOKEN:
            return self._send(403, {"error": "forbidden"})
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        u = urlparse(self.path)
        if u.path == "/api/exclusions":
            kind, value = body.get("kind"), str(body.get("value") or "").strip()
            if kind not in EXCL_KINDS or not value or (kind == "finding" and body.get("module") not in MOD_BY_ID):
                return self._send(400, {"ok": False, "msg": "kind, value (and module for findings) are required"})
            if kind == "port" and not value.isdigit():
                return self._send(400, {"ok": False, "msg": "port must be a number"})
            with EXCL_LOCK:
                dup = next((e for e in EXCL if e["kind"] == kind and e["value"].lower() == value.lower() and e.get("module") == body.get("module")), None)
                if dup:
                    return self._send(200, {"ok": True, "exclusion": dup})
                e = {"id": secrets.token_hex(6), "kind": kind, "value": value, "module": body.get("module"),
                     "note": str(body.get("note") or "")[:200], "created": datetime.now().isoformat(timespec="seconds")}
                EXCL.append(e)
                save_exclusions()
            return self._send(200, {"ok": True, "exclusion": e})
        if u.path == "/api/exclusions/delete":
            with EXCL_LOCK:
                EXCL[:] = [e for e in EXCL if e["id"] != body.get("id")]
                save_exclusions()
            return self._send(200, {"ok": True})
        if u.path.startswith("/api/run/"):
            mid = u.path.rsplit("/", 1)[1]
            if mid not in MOD_BY_ID:
                return self._send(404, {})
            if (RES.get(mid) or {}).get("status") == "running":
                return self._send(409, {"error": "already running"})
            RES[mid] = {"status": "running", "text": "", "flags": []}
            threading.Thread(target=run_module, args=(mid,), daemon=True).start()
            return self._send(200, {"ok": True})
        if u.path == "/api/reveal":
            subprocess.Popen(["explorer.exe", "/select,", body.get("path", "")])
            return self._send(200, {"ok": True})
        if u.path == "/api/kill":
            pid = int(body.get("pid", 0))
            r = subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, creationflags=NO_WINDOW)
            return self._send(200, {"ok": r.returncode == 0, "msg": decode_tool(r.stdout + r.stderr).strip()})
        if u.path == "/api/elevate":
            args = f'"{os.path.abspath(__file__)}" --relaunched'
            exe = sys.executable.replace("python.exe", "pythonw.exe")
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, ROOT, 0)
            if rc <= 32:
                return self._send(200, {"ok": False, "msg": "Elevation was cancelled."})
            self._send(200, {"ok": True})
            threading.Thread(target=lambda: (time.sleep(0.5), os._exit(0)), daemon=True).start()
            return
        if u.path == "/api/shutdown":
            STOPPING.set()
            running = [m for m in MODULES if (RES.get(m["id"]) or {}).get("status") == "running"]
            stopped = kill_children()
            for m in running:  # a killed tool would otherwise be saved as "done" with partial output
                r = RES[m["id"]]
                r.update(status="error", error="Stopped by shutdown before it finished", finished=datetime.now().isoformat(timespec="seconds"))
                save_result(m["id"])
            self._send(200, {"ok": True, "stopped": len(stopped), "modules": [m["name"] for m in running]})
            threading.Thread(target=lambda: (time.sleep(0.3), os._exit(0)), daemon=True).start()
            return
        self._send(404, {})


def kill_children():
    """Kill every process tree this server started (scan modules, sigcheck, hollows_hunter, msert, live collectors)."""
    me = os.getpid()
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"Get-CimInstance Win32_Process -Filter 'ParentProcessId={me}' | Where-Object {{ $_.ProcessId -ne $PID }} | ForEach-Object {{ $_.ProcessId }}"],
        capture_output=True, timeout=30, creationflags=NO_WINDOW).stdout.decode("utf-8", "replace")
    pids = [int(x) for x in out.split() if x.isdigit()]
    for pid in pids:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, creationflags=NO_WINDOW)
    return pids


class Server(ThreadingHTTPServer):
    # HTTPServer enables SO_REUSEADDR, which on Windows lets a second instance bind the same port while the first keeps
    # answering. Exclusive binding makes a relaunch wait until the old instance has really exited.
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve():
    for attempt in range(60):  # an elevated relaunch waits for the old instance to release the port
        try:
            return Server(("127.0.0.1", PORT), H)
        except OSError:
            time.sleep(0.25)
    raise SystemExit(f"port {PORT} busy")


def already_running():
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", PORT)) == 0


if __name__ == "__main__":
    url = f"http://127.0.0.1:{PORT}/"
    # A launcher click while Sentinel runs just opens the dashboard. An elevated relaunch (--relaunched) must instead
    # wait for the old instance to exit, which serve() does.
    if "--relaunched" not in sys.argv and already_running():
        if "--open" in sys.argv:
            webbrowser.open(url)
        sys.exit(0)
    load_results()
    load_exclusions()
    start_v1()
    if V1 is not None:
        try:
            from sentinel_mcp.supervisor import start_supervisor
            start_supervisor(V1, PORT, TOKEN, ROOT)
        except Exception as e:  # the MCP HTTP transport is optional; Sentinel itself is unaffected
            print(f"MCP supervisor unavailable: {type(e).__name__}: {e}", flush=True)
    httpd = serve()
    for fn in (live_loop, sig_loop, status_loop):
        threading.Thread(target=fn, daemon=True).start()
    print(f"Sentinel listening on {url} (elevated={ELEVATED})", flush=True)
    if "--open" in sys.argv:
        webbrowser.open(url)
    httpd.serve_forever()
