"""Home network inventory: devices on this PC's LAN/Wi-Fi /24, with user names/notes and heuristic camera/microphone flags.

Scanning stays on the local network (ping sweep + ARP table via ``modules/lan.ps1``, reverse DNS, short TCP connects to
``classify.PORTS``) and refuses non-private ranges. The only internet traffic is the optional MAC vendor lookup: one
``lan.vendor_lookup`` approval per batch, through ``ctx.outbound`` (``network.outbound_enabled``), sending only 3-byte
OUIs of non-randomized MACs to api.macvendors.com.
"""
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from sentinel.app import ROOT
from sentinel.foundation.errors import ApiError, Conflict, FeatureUnavailable, NotFound, ValidationFailed
from sentinel.foundation.jobs import ACTIVE as JOB_ACTIVE, JobBlocked, JobCancelled, JobTimeout
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import digest, dumps, iso, loads, new_id

from .classify import PORTS, classify, is_randomized, is_unicast, norm_mac, oui_of

JOB_SCAN = "lan.scan"
JOB_VENDORS = "lan.vendor_lookup"
ACTION = "lan.vendor_lookup"
VENDOR_HOST = "api.macvendors.com"
TARGET = {"scope": "lan"}
MAX_OUIS = 50
LOOKUP_GAP_S = 1.1
PROBE_TIMEOUT_S = 0.6
DNS_TIMEOUT_S = 15
SCRIPT = os.path.join(ROOT, "modules", "lan.ps1")
_NO_WINDOW = 0x08000000
_ACTIVE = ("queued", "running")
LOOKUP_PARAMS = {"type": "object", "required": ["ouis"], "additionalProperties": False,
                 "properties": {"ouis": {"type": "array", "minItems": 1, "maxItems": MAX_OUIS,
                                         "items": {"type": "string", "pattern": r"^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}\Z"}}}}
SENT_NOTE = ("Only the first three bytes (manufacturer prefix) of each MAC address. Full MAC addresses, IPs, hostnames and "
             "names are never sent; randomized MACs are skipped.")


def _ip_key(ip):
    return int(ipaddress.ip_address(ip))


class LanService:
    def __init__(self, ctx):
        self.ctx = ctx
        self._lock = threading.Lock()

    # -- seams (tests replace these)

    def collect(self):
        p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", SCRIPT], capture_output=True,
                           timeout=120, creationflags=_NO_WINDOW if os.name == "nt" else 0)
        return json.loads(p.stdout.decode("utf-8", "replace"))

    def reverse_dns(self, ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return None

    def probe(self, ip, port):
        try:
            socket.create_connection((ip, port), PROBE_TIMEOUT_S).close()
            return True
        except OSError:
            return False

    def pause(self, s):
        time.sleep(s)

    # -- scans

    def _job_active(self, job_id):
        try:
            return self.ctx.jobs.get(job_id, include_result=False)["state"] in JOB_ACTIVE
        except NotFound:
            return False

    def _is_live(self, row):
        """A scan counts as active only while its job does: a row a crash left 'running' is not active."""
        return row["status"] in _ACTIVE and bool(row["job_id"]) and self._job_active(row["job_id"])

    def start_scan(self, request_id=None):
        ctx = self.ctx
        with self._lock:
            if any(self._is_live(r) for r in ctx.db.query("SELECT * FROM lan_scans WHERE status IN ('queued', 'running')")):
                raise ApiError("lan_scan_busy", "a network scan is already running", status=409)
            sid, now = new_id("lns"), iso(ctx.clock.now())
            ctx.db.execute("INSERT INTO lan_scans(id, status, created_at, updated_at) VALUES (?,?,?,?)", (sid, "queued", now, now))
            try:
                job, _ = ctx.jobs.submit(JOB_SCAN, {"scan_id": sid}, request_id=request_id)
            except ApiError as e:
                self._finish(sid, "failed", error=e.code)
                raise
            ctx.db.execute("UPDATE lan_scans SET job_id = ? WHERE id = ?", (job["id"], sid))
        ctx.audit.record("system", "lan.scan.start", actor="user", target=sid, request_id=request_id, details={"job_id": job["id"]})
        return job, sid

    def _finish(self, sid, status, error=None):
        now = iso(self.ctx.clock.now())
        self.ctx.db.execute("UPDATE lan_scans SET status = ?, error = ?, updated_at = ?, finished_at = ? WHERE id = ?",
                            (status, error, now, now, sid))

    def run_scan(self, job):
        ctx, sid = self.ctx, job.params["scan_id"]
        if ctx.db.query_one("SELECT id FROM lan_scans WHERE id = ?", (sid,)) is None:
            raise JobBlocked("not_found", "network scan not found")
        ctx.db.execute("UPDATE lan_scans SET status = 'running', updated_at = ? WHERE id = ?", (iso(ctx.clock.now()), sid))
        try:
            result = self._scan(job, sid)
            job.add_result_ref("lan_scan", sid)
            return result
        except (JobCancelled, JobTimeout) as e:
            timed_out = isinstance(e, JobTimeout)
            self._finish(sid, "failed" if timed_out else "cancelled", error="timeout" if timed_out else None)
            raise
        except JobBlocked as e:
            self._finish(sid, "failed", error=e.code)
            raise
        except Exception as e:  # noqa: BLE001 - recorded, then re-raised for the job manager
            self._finish(sid, "failed", error=type(e).__name__)
            raise

    def _read_network(self):
        try:
            data = self.collect()
        except (json.JSONDecodeError, subprocess.TimeoutExpired):
            data = None
        if isinstance(data, dict) and data.get("error") == "no_gateway":
            raise JobBlocked("no_network", "No active network adapter with a default gateway")
        iface = data.get("interface") if isinstance(data, dict) else None
        try:
            ip = ipaddress.ip_address(iface["ip"])
        except (TypeError, KeyError, ValueError):
            raise JobBlocked("collect_failed", "Could not read the network neighbor table") from None
        if not ip.is_private:
            raise JobBlocked("not_private", "The active network is not a private home/office range; refusing to scan")
        return data, iface, ip

    def _devices(self, data, iface, ip):
        subnet = ipaddress.ip_network(f"{ip}/24", strict=False)
        devices = {}

        def add(mac, addr, is_self):
            devices[mac] = {"mac": mac, "ip": str(addr), "is_self": is_self, "is_gateway": False, "hostname": None, "open_ports": []}

        for n in data.get("neighbors") or []:
            mac = norm_mac(n.get("mac")) if isinstance(n, dict) else None
            if mac is None or not is_unicast(mac):
                continue
            try:
                addr = ipaddress.ip_address(n.get("ip"))
            except ValueError:
                continue
            if addr in subnet and addr not in (subnet.network_address, subnet.broadcast_address):
                add(mac, addr, False)
        own = norm_mac(iface.get("mac"))
        if own is not None:
            add(own, ip, True)
        gateway = iface.get("gateway")
        for d in devices.values():
            d["is_gateway"] = d["ip"] == gateway
        return subnet, devices

    def _scan(self, job, sid):
        ctx = self.ctx
        job.stage("sweep")
        data, iface, ip = self._read_network()
        subnet, devices = self._devices(data, iface, ip)

        job.stage("names", 0.3)
        ex = ThreadPoolExecutor(16)
        try:
            futs = {ex.submit(self.reverse_dns, d["ip"]): d for d in devices.values()}
            done, _ = wait(futs, timeout=DNS_TIMEOUT_S)
            for f in done:
                if f.exception() is None:
                    futs[f]["hostname"] = f.result()
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
        job.check()

        job.stage("ports", 0.5)
        targets = [d for d in devices.values() if not d["is_self"]]
        ex = ThreadPoolExecutor(64)
        try:
            pending = [(d, [(p, ex.submit(self.probe, d["ip"], p)) for p in PORTS]) for d in targets]
            for i, (d, futs) in enumerate(pending, 1):
                d["open_ports"] = [p for p, f in futs if f.result()]
                job.check()
                job.progress(0.5 + 0.5 * i / len(pending))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        now = iso(ctx.clock.now())
        with ctx.db.transaction() as conn:
            known = {r[0] for r in conn.execute("SELECT id FROM lan_devices").fetchall()}
            conn.execute("UPDATE lan_devices SET online = 0")
            new = 0
            for d in devices.values():
                did, ports = d["mac"].replace(":", ""), dumps(d["open_ports"])
                if did in known:
                    conn.execute("UPDATE lan_devices SET last_ip = ?, open_ports = ?, is_self = ?, is_gateway = ?, online = 1,"
                                 " last_scan_id = ?, last_seen = ?, hostname = COALESCE(?, hostname) WHERE id = ?",
                                 (d["ip"], ports, int(d["is_self"]), int(d["is_gateway"]), sid, now, d["hostname"], did))
                else:
                    new += 1
                    conn.execute("INSERT INTO lan_devices(id, mac, oui, randomized, hostname, last_ip, open_ports, is_self,"
                                 " is_gateway, online, first_scan_id, last_scan_id, first_seen, last_seen)"
                                 " VALUES (?,?,?,?,?,?,?,?,?,1,?,?,?,?)",
                                 (did, d["mac"], oui_of(d["mac"]), int(is_randomized(d["mac"])), d["hostname"], d["ip"], ports,
                                  int(d["is_self"]), int(d["is_gateway"]), sid, sid, now, now))
            conn.execute("UPDATE lan_scans SET status = 'completed', subnet = ?, interface = ?, device_count = ?, new_count = ?,"
                         " updated_at = ?, finished_at = ? WHERE id = ?",
                         (str(subnet), dumps({k: iface.get(k) for k in ("ip", "prefix", "gateway", "mac", "alias")}),
                          len(devices), new, now, now, sid))
        return {"scan_id": sid, "devices": len(devices), "new": new}

    def _scan_out(self, r):
        status = r["status"]
        if status in _ACTIVE and not self._is_live(r):
            status = "interrupted"
        return {"id": r["id"], "status": status, "job_id": r["job_id"], "subnet": r["subnet"], "interface": loads(r["interface"], {}),
                "device_count": r["device_count"], "new_count": r["new_count"], "error": r["error"],
                "created_at": r["created_at"], "finished_at": r["finished_at"]}

    def list_scans(self, *, limit=50, offset=0):
        db = self.ctx.db
        rows = db.query("SELECT * FROM lan_scans ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", (limit, offset))
        return [self._scan_out(r) for r in rows], db.scalar("SELECT COUNT(*) FROM lan_scans")

    def get_scan(self, sid):
        row = self.ctx.db.query_one("SELECT * FROM lan_scans WHERE id = ?", (sid,))
        if row is None:
            raise NotFound("lan scan")
        return self._scan_out(row)

    # -- devices

    def _latest_scan(self):
        return self.ctx.db.scalar("SELECT id FROM lan_scans WHERE status = 'completed' ORDER BY created_at DESC, id DESC LIMIT 1")

    def _cache(self):
        return {r["oui"]: r["vendor"] for r in self.ctx.db.query("SELECT oui, vendor FROM lan_oui_cache")}

    @staticmethod
    def device_view(row, cache, latest_sid):
        randomized, oui = bool(row["randomized"]), row["oui"]
        vendor = None if randomized else cache.get(oui)
        if randomized:
            status = "randomized"
        elif oui not in cache:
            status = "not_looked_up"
        else:
            status = "found" if vendor is not None else "not_found"
        ports = loads(row["open_ports"], [])
        return {"id": row["id"], "mac": row["mac"], "oui": oui, "name": row["name"], "notes": row["notes"],
                "hostname": row["hostname"], "ip": row["last_ip"], "online": bool(row["online"]), "is_self": bool(row["is_self"]),
                "is_gateway": bool(row["is_gateway"]), "randomized": randomized, "new": row["first_scan_id"] == latest_sid,
                "open_ports": ports, "vendor": vendor, "vendor_status": status,
                "classification": classify({"open_ports": ports, "randomized": randomized, "is_self": bool(row["is_self"])}, vendor),
                "first_seen": row["first_seen"], "last_seen": row["last_seen"]}

    def list_devices(self, *, online=None, limit=50, offset=0):
        sql, p = ("SELECT * FROM lan_devices WHERE online = ?", (int(online),)) if online is not None else ("SELECT * FROM lan_devices", ())
        rows = self.ctx.db.query(sql, p)
        rows.sort(key=lambda r: (-r["online"], -r["is_gateway"], -r["is_self"], _ip_key(r["last_ip"])))
        cache, latest = self._cache(), self._latest_scan()
        return [self.device_view(r, cache, latest) for r in rows[offset:offset + limit]], len(rows)

    def get_device(self, did):
        row = self.ctx.db.query_one("SELECT * FROM lan_devices WHERE id = ?", (did,))
        if row is None:
            raise NotFound("lan device")
        return self.device_view(row, self._cache(), self._latest_scan())

    def update_device(self, did, body, request_id=None):
        self.get_device(did)
        sets, vals = [], []
        if "name" in body:
            name = (body["name"] or "").strip()
            sets.append("name = ?")
            vals.append(name or None)
        if "notes" in body:
            sets.append("notes = ?")
            vals.append(body["notes"].strip())
        if sets:
            self.ctx.db.execute(f"UPDATE lan_devices SET {', '.join(sets)} WHERE id = ?", (*vals, did))
        self.ctx.audit.record("system", "lan.device.update", actor="user", target=did, request_id=request_id,
                              details={"fields": sorted(body)})
        return self.get_device(did)

    # -- vendor lookup

    def pending_ouis(self):
        rows = self.ctx.db.query("SELECT DISTINCT oui FROM lan_devices WHERE randomized = 0 AND oui NOT IN"
                                 " (SELECT oui FROM lan_oui_cache) ORDER BY oui LIMIT ?", (MAX_OUIS,))
        return [r["oui"] for r in rows]

    def bind(self, ctx, target, params):
        """``lan.vendor_lookup`` binder: the exact OUI set, each still pending, recomputed at issue and at consumption."""
        if target != TARGET:
            raise ValidationFailed("invalid approval target", [{"path": "$.target", "code": "invalid",
                                                               "message": 'target must be exactly {"scope": "lan"}'}])
        ouis = list((params or {}).get("ouis") or [])
        pending = set(self.pending_ouis())
        if not ouis:
            raise ValidationFailed("no OUIs", [{"path": "$.params.ouis", "code": "min_items", "message": "at least one OUI"}])
        if len(set(ouis)) != len(ouis):
            raise ValidationFailed("duplicate OUI", [{"path": "$.params.ouis", "code": "unique", "message": "OUIs must be unique"}])
        for i, o in enumerate(ouis):
            if o not in pending:
                raise ValidationFailed("OUI is not pending lookup", [{"path": f"$.params.ouis[{i}]", "code": "invalid",
                                                                      "message": "OUI is not pending lookup"}])
        ouis = sorted(ouis)
        return Binding(target_digest=digest({"ouis": ouis}), scope="lan.vendors", destination=VENDOR_HOST,
                       budget={"max_requests": len(ouis)},
                       preview={"destination": f"https://{VENDOR_HOST}/<oui>", "requests": len(ouis), "ouis": ouis, "sent": SENT_NOTE})

    def start_vendor_lookup(self, body, request_id=None):
        ctx = self.ctx
        pending = self.pending_ouis()
        if not pending:
            raise Conflict("every known device vendor is already looked up")
        if not ctx.outbound.enabled():
            raise FeatureUnavailable(ACTION, "outbound network access is disabled (network.outbound_enabled = false)")
        approval_id = body.get("approval_id")
        if not approval_id:
            raise ApiError("approval_required", "vendor lookups contact api.macvendors.com and need a lan.vendor_lookup approval",
                           details={"approval_request": {"action": ACTION, "target": dict(TARGET), "params": {"ouis": pending},
                                                         "confirm": True}})
        ouis = body.get("ouis")
        if not ouis:
            raise ValidationFailed("ouis required", [{"path": "$.ouis", "code": "required",
                                                      "message": "send the approved ouis together with approval_id"}])
        ctx.approvals.consume(approval_id, action=ACTION, target=dict(TARGET), params={"ouis": ouis}, request_id=request_id)
        job, _ = ctx.jobs.submit(JOB_VENDORS, {"ouis": ouis}, request_id=request_id)
        ctx.audit.record("outbound", "lan.vendor_lookup.submit", actor="user", target="lan", request_id=request_id,
                         details={"requests": len(ouis), "approval_id": approval_id, "job_id": job["id"]})
        return job

    def run_vendors(self, job):
        ctx, ouis = self.ctx, job.params["ouis"]
        cached = 0
        for i, oui in enumerate(ouis):
            job.check()
            if i:
                self.pause(LOOKUP_GAP_S)
            job.progress(i / len(ouis), oui)
            try:
                r = ctx.outbound.request("GET", f"https://{VENDOR_HOST}/{oui}", purpose=f"lan.vendor_lookup {oui}", policy="public",
                                         headers={"Accept": "text/plain"}, timeout_s=10, max_bytes=4096)
            except ApiError as e:
                job.log(f"vendor lookup for {oui} failed: {e.code}")
                continue
            if r.status == 429:
                job.mark_partial("rate limited by api.macvendors.com")
                break
            if r.status not in (200, 404):
                job.log(f"vendor lookup for {oui} returned HTTP {r.status}")
                continue
            vendor = (r.body.decode("utf-8", "replace").strip()[:200] or None) if r.status == 200 else None
            ctx.db.execute("INSERT OR REPLACE INTO lan_oui_cache(oui, vendor, looked_up_at) VALUES (?,?,?)",
                           (oui, vendor, iso(ctx.clock.now())))
            cached += 1
        return {"looked_up": cached, "requested": len(ouis)}
