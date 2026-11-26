"""Capability classification and packing heuristics from static evidence.

Basis vocabulary (LEDGER §8): ``imported`` (the import table names the API), ``referenced`` (an API name or a
telling string appears in the file's strings without being imported, e.g. resolved at run time), ``inferred``
(a combination of evidence or an analysis tool's rule match) and ``observed`` (runtime telemetry; never produced by
static analysis). Confidence is about whether the code *has* the capability, never about intent: legitimate
software uses every one of these APIs. Descriptions are deliberately non-operational.
"""
import hashlib
import re

from .peparse import sanitize

CATEGORIES = ("injection", "keyboard_monitoring", "screen_capture", "cryptography", "persistence", "network",
              "credential_access", "process_creation", "privilege")
BASES = ("imported", "referenced", "inferred", "observed")
CONFIDENCE = ("low", "medium", "high")

# id, category, name, {api: weight}, medium threshold, high threshold, description
CATALOG = [
    ("injection.cross_process", "injection", "Cross-process memory and thread manipulation",
     {"VirtualAllocEx": 1, "VirtualProtectEx": 1, "WriteProcessMemory": 2, "CreateRemoteThread": 2, "CreateRemoteThreadEx": 2,
      "NtCreateThreadEx": 2, "RtlCreateUserThread": 2, "QueueUserAPC": 1, "NtQueueApcThread": 1, "SetThreadContext": 1,
      "NtSetContextThread": 1, "NtUnmapViewOfSection": 2, "ZwUnmapViewOfSection": 2, "NtWriteVirtualMemory": 2,
      "ZwWriteVirtualMemory": 2, "NtMapViewOfSection": 1, "ZwMapViewOfSection": 1}, 2, 4,
     "Uses APIs that can allocate or write memory in, or start threads in, other processes. Debuggers, installers, "
     "accessibility and security software use them too."),
    ("keyboard.input_monitoring", "keyboard_monitoring", "Keyboard input monitoring",
     {"SetWindowsHookEx": 1, "GetAsyncKeyState": 2, "GetKeyboardState": 1, "GetKeyState": 1, "RegisterRawInputDevices": 1,
      "GetRawInputData": 2}, 2, 3,
     "Uses APIs that read keyboard state or receive keyboard input system-wide. Games, hotkey tools and remote-desktop "
     "software use them too."),
    ("screen.capture", "screen_capture", "Screen capture",
     {"BitBlt": 1, "StretchBlt": 1, "GetWindowDC": 1, "CreateCompatibleBitmap": 1, "GetDIBits": 1, "PrintWindow": 2,
      "CreateDCW": 1, "CreateDCA": 1}, 3, 4,
     "Uses graphics APIs that can copy screen or window contents into memory. Ordinary GUI drawing uses several of them."),
    ("crypto.api", "cryptography", "Cryptography",
     {"CryptEncrypt": 2, "CryptDecrypt": 2, "CryptAcquireContext": 1, "CryptGenKey": 1, "CryptImportKey": 1,
      "CryptDeriveKey": 1, "CryptCreateHash": 1, "CryptHashData": 1, "BCryptEncrypt": 2, "BCryptDecrypt": 2,
      "BCryptOpenAlgorithmProvider": 1, "BCryptGenerateSymmetricKey": 1, "BCryptCreateHash": 1, "BCryptHash": 1,
      "NCryptEncrypt": 2, "NCryptDecrypt": 2, "CryptProtectData": 1, "CryptUnprotectData": 1}, 2, 3,
     "Uses Windows cryptography APIs for encryption, decryption, hashing or key handling. Very common in legitimate software."),
    ("persistence.autostart", "persistence", "Autostart / persistence locations",
     {"RegSetValueEx": 1, "RegCreateKeyEx": 1, "CreateService": 2, "ChangeServiceConfig": 1, "ChangeServiceConfig2": 1}, 2, 3,
     "Writes registry values or registers services, and/or references locations Windows uses to start programs "
     "automatically. Installers and updaters do this legitimately."),
    ("network.client", "network", "Network communication",
     {"WSAStartup": 1, "socket": 1, "connect": 1, "send": 1, "recv": 1, "WSASend": 1, "WSARecv": 1, "WSAConnect": 1,
      "getaddrinfo": 1, "GetAddrInfoW": 1, "gethostbyname": 1, "InternetOpen": 2, "InternetOpenUrl": 2, "InternetConnect": 2,
      "HttpOpenRequest": 2, "HttpSendRequest": 2, "InternetReadFile": 1, "WinHttpOpen": 2, "WinHttpConnect": 2,
      "WinHttpSendRequest": 2, "URLDownloadToFile": 2, "DnsQuery": 1}, 2, 4,
     "Uses socket, WinINet, WinHTTP or URL-download APIs and/or contains network indicators. Indicators are recorded "
     "only; Sentinel never contacts them."),
    ("credentials.access", "credential_access", "Credential store access",
     {"CredEnumerate": 2, "CredRead": 2, "LsaRetrievePrivateData": 2, "LsaOpenPolicy": 1, "VaultEnumerateItems": 2,
      "VaultGetItem": 2, "CredUIPromptForCredentials": 1, "CredUIPromptForWindowsCredentials": 1, "LogonUser": 1,
      "MiniDumpWriteDump": 1, "CryptUnprotectData": 1}, 2, 3,
     "Uses APIs that read stored credentials, prompt for credentials or dump process memory. Password managers, "
     "backup and diagnostic tools use them too."),
    ("process.create", "process_creation", "Process creation",
     {"CreateProcess": 2, "CreateProcessAsUser": 2, "CreateProcessWithLogonW": 2, "CreateProcessWithTokenW": 2,
      "WinExec": 2, "NtCreateUserProcess": 2, "ShellExecute": 1, "ShellExecuteEx": 1}, 1, 2,
     "Starts other programs. Most applications, installers and updaters do."),
    ("privilege.token", "privilege", "Privilege and security-sensitive operations",
     {"AdjustTokenPrivileges": 2, "LookupPrivilegeValue": 1, "OpenProcessToken": 1, "DuplicateTokenEx": 1,
      "ImpersonateLoggedOnUser": 1, "SetThreadToken": 1, "CheckTokenMembership": 1, "NtLoadDriver": 2, "ZwLoadDriver": 2},
     2, 3,
     "Adjusts token privileges, impersonates users, loads drivers or requests elevated rights. System utilities and "
     "installers commonly do this."),
]
CAT_BY_ID = {c[0]: c for c in CATALOG}
ALL_APIS = {api for c in CATALOG for api in c[3]}
# ws2_32/wsock32 exports commonly imported by ordinal only
WS2_ORDINALS = {1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 9: "htons", 13: "listen", 16: "recv", 19: "send",
                23: "socket", 52: "gethostbyname", 115: "WSAStartup", 116: "WSACleanup"}

# (capability id, regex, weight, evidence label)
STRING_HINTS = [
    ("persistence.autostart", re.compile(r"(?i)\\CurrentVersion\\Run(?:Once|Services)?\b"), 2, "autostart registry key"),
    ("persistence.autostart", re.compile(r"(?i)\\CurrentVersion\\Winlogon\b"), 2, "Winlogon registry key"),
    ("persistence.autostart", re.compile(r"(?i)Image File Execution Options"), 2, "IFEO registry key"),
    ("persistence.autostart", re.compile(r"(?i)\\Start Menu\\Programs\\Startup\b"), 2, "Startup folder"),
    ("persistence.autostart", re.compile(r"(?i)\bschtasks(?:\.exe)?\b|\bSchedule\.Service\b"), 1, "scheduled-task reference"),
    ("privilege.token", re.compile(r"\bSe(?:Debug|LoadDriver|Tcb|Backup|Restore|TakeOwnership|Impersonate)Privilege\b"), 2,
     "privilege name"),
    ("credentials.access", re.compile(r"(?i)\blsass(?:\.exe)?\b"), 1, "LSASS process name"),
    ("screen.capture", re.compile(r"\bIDXGIOutputDuplication\b|\bDuplicateOutput\b"), 2, "desktop duplication API"),
]
API_TOKEN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,63}$")


def normalize_api(name):
    """``SetWindowsHookExW`` -> ``SetWindowsHookEx``; ``DnsQuery_W`` -> ``DnsQuery``; unknown names unchanged."""
    if not name:
        return name
    if name in ALL_APIS:
        return name
    if name.endswith(("_A", "_W")) and name[:-2] in ALL_APIS:
        return name[:-2]
    if name[-1] in "AW" and name[:-1] in ALL_APIS:
        return name[:-1]
    return name


def _confidence(score, medium, high):
    return "high" if score >= high else "medium" if score >= medium else "low"


def _cap_id(*parts):
    return "cap_" + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def classify_capabilities(*, imports, strings, indicators, pe=None, tool_results=()):
    """``imports``: [(dll, name|None, ordinal|None)]; ``strings``: iterable of values; ``indicators``: extracted
    network indicators. Returns ``(items, limitations)``."""
    imported = {}
    for dll, name, ordinal in imports:
        if not name and ordinal is not None and dll.lower() in ("ws2_32.dll", "wsock32.dll"):
            name = WS2_ORDINALS.get(ordinal)
        if name:
            api = normalize_api(name)
            if api in ALL_APIS:
                imported.setdefault(api, f"{dll}!{name}" if ordinal is None else f"{dll}!{name} (ordinal {ordinal})")
    referenced, hints = {}, {}
    for value in strings:
        if API_TOKEN.match(value):
            api = normalize_api(value)
            if api in ALL_APIS and api not in imported:
                referenced.setdefault(api, value)
        for cid, rx, weight, label in STRING_HINTS:
            if rx.search(value):
                hints.setdefault(cid, {}).setdefault(label, (weight, sanitize(value, 200)))

    items = []
    for cid, category, name, apis, medium, high, desc in CATALOG:
        imp = {a: imported[a] for a in apis if a in imported}
        ref = {a: referenced[a] for a in apis if a in referenced}
        hint = hints.get(cid, {})
        if imp:
            score = sum(apis[a] for a in imp)
            items.append(_item(cid, category, name, "imported", _confidence(score, medium, high), desc,
                               [{"type": "import", "value": v} for v in sorted(imp.values())]))
        if ref or hint:
            score = sum(apis[a] for a in ref) + sum(w for w, _ in hint.values())
            conf = "medium" if score >= high else "low"
            ev = [{"type": "string", "value": v} for v in sorted(ref.values())]
            ev += [{"type": "string", "value": v} for _, (_, v) in sorted(hint.items())]
            items.append(_item(cid, category, name, "referenced", conf, desc, ev[:20]))
    items += _inferred(imported, referenced, hints, indicators, pe)
    for tool in tool_results:
        items += tool.get("capabilities") or []
    items.sort(key=lambda i: (CATEGORIES.index(i["category"]), BASES.index(i["basis"]), i["name"]))
    limitations = ["Capabilities describe what the code can do according to static evidence; they are not a verdict and "
                   "legitimate software shows most of them.",
                   "Static analysis never produces 'observed' capabilities; those require runtime evidence."]
    if pe and pe.get("dotnet"):
        limitations.append("Managed (.NET) code calls Windows APIs through the runtime, so import-based capabilities are incomplete.")
    return items, limitations


def _item(cid, category, name, basis, confidence, description, evidence, source="sentinel.static", tag=""):
    return {"id": _cap_id(cid, basis, source, tag), "category": category, "name": name, "basis": basis,
            "confidence": confidence, "evidence": evidence, "description": description, "source": source}


def _inferred(imported, referenced, hints, indicators, pe):
    out = []
    has = lambda a: a in imported or a in referenced  # noqa: E731
    p = hints.get("persistence.autostart", {})
    if p and (has("RegSetValueEx") or has("RegCreateKeyEx") or has("CreateService")):
        api = next(a for a in ("RegSetValueEx", "RegCreateKeyEx", "CreateService") if has(a))
        c = CAT_BY_ID["persistence.autostart"]
        out.append(_item(c[0], c[1], c[2], "inferred", "medium", c[6],
                         [{"type": "api", "value": api}] + [{"type": "string", "value": v} for _, (_, v) in sorted(p.items())][:5]))
    cred = hints.get("credentials.access", {})
    if cred and has("MiniDumpWriteDump"):
        c = CAT_BY_ID["credentials.access"]
        out.append(_item(c[0], c[1], c[2], "inferred", "medium", c[6],
                         [{"type": "api", "value": "MiniDumpWriteDump"}] + [{"type": "string", "value": v} for _, (_, v) in sorted(cred.items())]))
    net_apis = [a for a in CAT_BY_ID["network.client"][3] if has(a)]
    if indicators and net_apis:
        c = CAT_BY_ID["network.client"]
        ev = [{"type": "api", "value": a} for a in sorted(net_apis)[:5]]
        ev += [{"type": i["type"], "value": i["value"]} for i in indicators[:5]]
        out.append(_item(c[0], c[1], c[2], "inferred", "medium", c[6], ev, tag="indicators"))
    elif indicators:
        c = CAT_BY_ID["network.client"]
        out.append(_item(c[0], c[1], c[2], "referenced", "low", c[6],
                         [{"type": i["type"], "value": i["value"]} for i in indicators[:10]], tag="indicators"))
    manifest = ((pe or {}).get("resources") or {}).get("manifest") or {}
    ev = []
    if manifest.get("execution_level") in ("requireAdministrator", "highestAvailable"):
        ev.append({"type": "manifest", "value": f"requestedExecutionLevel={manifest['execution_level']}"})
    if manifest.get("ui_access"):
        ev.append({"type": "manifest", "value": "uiAccess=true"})
    if manifest.get("auto_elevate"):
        ev.append({"type": "manifest", "value": "autoElevate=true"})
    if ev:
        c = CAT_BY_ID["privilege.token"]
        out.append(_item(c[0], c[1], c[2], "inferred", "high" if manifest.get("execution_level") == "requireAdministrator" else "medium",
                         "The application manifest requests elevated rights or UI access. Installers and administrative "
                         "tools commonly do this.", ev, tag="manifest"))
    return out


# -- packing heuristics

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite",
    "pec1": "PECompact", "pec2": "PECompact", ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".themida": "Themida",
    ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect", ".enigma1": "Enigma",
    ".enigma2": "Enigma", ".nsp0": "NsPack", ".nsp1": "NsPack", ".packed": "generic packer", ".rlpack": "RLPack",
    "fsg!": "FSG", "mew": "MEW", ".yp": "Y0da", "pelocknt": "PELock",
}


def packing(pe, imports, tool_results=()):
    """``{"suspected", "confidence", "reasons", "limitations"}``. Never a maliciousness verdict."""
    reasons, strong = [], 0
    limitations = ["Packing heuristics are uncertain: compressed installers, self-extracting archives, .NET single-file "
                   "apps and protected commercial software trigger them too. Packing is not a malicious verdict."]
    if pe:
        for s in pe.get("sections") or []:
            label = PACKER_SECTIONS.get(s["name"].lower())
            if label:
                reasons.append(f"Section name {s['name']!r} is used by {label}")
                strong += 1
            chars = s.get("characteristics") or []
            if "execute" in chars and s.get("entropy") is not None and s["entropy"] >= 7.2 and s["raw_size"] >= 1024:
                reasons.append(f"High entropy ({s['entropy']:.2f}) in executable section {s['name']!r}")
            if "execute" in chars and "write" in chars:
                reasons.append(f"Section {s['name']!r} is both writable and executable")
            if "execute" in chars and s["raw_size"] == 0 and s["virtual_size"] >= 4096:
                reasons.append(f"Executable section {s['name']!r} has no file data (filled at run time)")
        names = {n for _, n, _ in imports if n}
        if not pe.get("dotnet") and len(imports) < 10 and names & {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"} \
                and "GetProcAddress" in names:
            reasons.append("Very few imports, mostly dynamic library loading")
        ov = pe.get("overlay") or {}
        if (ov.get("entropy") or 0) >= 7.5 and pe.get("overlay_size", 0) > 0.5 * max(1, (ov.get("offset") or 0) + ov.get("size", 0)):
            reasons.append("Large high-entropy overlay (common for installers and self-extracting archives)")
    for t in tool_results:
        for r in t.get("packing_reasons") or []:
            reasons.append(r)
            strong += 1
    suspected = strong > 0 or len(reasons) >= 2
    return {"suspected": suspected, "confidence": "medium" if strong or len(reasons) >= 3 else "low",
            "reasons": reasons[:20], "limitations": limitations}
