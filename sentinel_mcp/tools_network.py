"""Home network inventory tools: list devices, scan the LAN, name a device. Thin pass-throughs to the /lan routes.

The MAC vendor lookup is deliberately UI-only: every outbound batch needs a person's approval in Sentinel.
"""
from . import envelope as E
from .runtime import tool
from .tools_investigation import budget, ident, job_failure, listing, page_q

CAPTURE_WORDS = {"camera": "camera", "camera_or_microphone": "camera or microphone", "microphone": "microphone"}


def device_findings(items):
    out = []
    for d in items:
        label = d.get("name") or d.get("hostname") or d.get("ip")
        cls = d.get("classification") or {}
        word = CAPTURE_WORDS.get(cls.get("capture"))
        if word:
            reason = (cls.get("reasons") or [""])[0]
            out.append(E.finding("lan.device", f"{d['id']}:capture", cls.get("severity"), "heuristic",
                                 f"{label} may have a {word}: {reason}", [d["id"]]))
        if d.get("new") and not d.get("name"):
            out.append(E.finding("lan.device", f"{d['id']}:new", "low", "confirmed", f"New unnamed device {d.get('ip')} ({d.get('mac')})",
                                 [d["id"]]))
        if 23 in (d.get("open_ports") or []):
            out.append(E.finding("lan.device", f"{d['id']}:telnet", "high", "confirmed", f"Telnet (port 23) open on {label}", [d["id"]]))
    return out


@tool("list_lan_devices")
def list_lan_devices(c, online: bool | None = None, limit: int = E.DEFAULT_LIMIT, offset: int = 0):
    q = page_q(limit, offset, online=None if online is None else ("true" if online else "false"))
    resp = c.v1("GET", "/lan/devices", query=q)
    env = listing("home-network device(s)", resp, q,
                  ["scan_lan refreshes the inventory", "name_lan_device records what a device is",
                   "Camera/microphone flags are heuristic guesses from vendor and open ports, not proof."])
    env["findings"] = device_findings(resp.get("items") or [])
    return env


@tool("scan_lan")
def scan_lan(c):
    resp = c.v1("POST", "/lan/scans", {})
    job = c.wait_job(resp["job"], budget("scan_lan"))
    bad = job_failure(job, "Network scan")
    if bad:
        return bad
    return list_lan_devices(c, online=True)


@tool("name_lan_device")
def name_lan_device(c, device_id: str, name: str | None = None, notes: str | None = None):
    if name is None and notes is None:
        return E.error("validation_failed", "give name, notes or both", "Pass name and/or notes.")
    body = {k: v for k, v in (("name", name), ("notes", notes)) if v is not None}
    d = c.v1("POST", f"/lan/devices/{ident(device_id, 'device_id')}", body)
    return E.ok(f"Device {d.get('ip')} ({d.get('mac')}) is now named {d.get('name')!r}", d)
