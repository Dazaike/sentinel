"""QA audit (A10 sub-auditor QaOutbound): outbound SSRF, credential leakage, redaction of outbound payloads,
no local->cloud fallback, retry budgets, idle egress, response caps/timeouts/cache freshness.

Scope: ``sentinel/foundation/{outbound,redaction,credentials,audit}.py`` and their callers in ``sentinel/ai`` and
``sentinel/intel``. Nothing here touches the network: every app gets ``FakeResolver``/``FakeTransport``; the few tests
that use the real ``SocketTransport`` patch ``socket.create_connection``/``socket.socket.connect`` to refuse first.
All fixture data is synthetic; no real keys, no real samples.

``test_finding_*`` assert the secure/contract-expected behaviour and FAIL while the finding is open.
``test_ok_*`` document behaviour verified secure (coverage evidence).
"""
import ast
import json
import logging
import os
import socket
import subprocess
import time
import unittest
from unittest import mock

import sentinel.ai as ai
import sentinel.intel as intel
from sentinel.app import DEFAULT_PACKAGES
from sentinel.foundation.errors import ApiError
from sentinel.foundation.outbound import ResponseTooLarge, SocketTransport
from sentinel.foundation import outbound as outbound_mod
from tests.ai.helpers import completion, verdict
from tests.intel.support import SHA, SHA2, IntelTestCase, js, vt_file
from tests.support import AppEnv, FakeLegacyBridge, FakeResolver, FakeTransport, ManualClock, fake_connection, fake_process

PUBLIC = "93.184.216.34"
PUBLIC2 = "93.184.216.35"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AI_KEY = "qa-ai-key-PLAINTEXT-7f3a9c1e5b2d4f60"
INTEL_KEY = "qa-intel-key-PLAINTEXT-4e8b2a6c0d1f3957"
CLOUD = "https://api.cloud.test/v1"
CLOUD2 = "https://api2.cloud.test/v1"
LOCAL = "http://127.0.0.1:11434/v1"
CLOUD_HOSTS = {"api.cloud.test": [PUBLIC], "api2.cloud.test": [PUBLIC2]}


class FakeProtector:
    """Reversible stand-in for DPAPI (tests only); ciphertext never equals plaintext."""
    scheme = "qa-xor"

    def protect(self, data):
        return bytes(b ^ 0xA5 for b in data)

    def unprotect(self, data):
        return bytes(b ^ 0xA5 for b in data)


def _data_files_bytes(data_dir):
    """Every byte the app persisted (sqlite db, -wal, -shm, backups)."""
    out = []
    for root, _, files in os.walk(data_dir):
        for f in files:
            with open(os.path.join(root, f), "rb") as fh:
                out.append((os.path.join(root, f), fh.read()))
    return out


def _wait(env, job_id, timeout=15):
    job = env.ctx.jobs.wait(job_id, timeout=timeout)
    assert job["state"] not in ("queued", "preflight", "running"), job
    return job


def _add_provider(env, **body):
    body.setdefault("name", "QA provider")
    body.setdefault("default_model", "qa-model")
    r = env.client.post("/providers", body)
    assert r.status in (200, 201), (r.status, r.body)
    return r.json()


def _investigate(env, pid=4242):
    r = env.client.post("/investigations", {"target": {"type": "process", "pid": pid}})
    assert r.status == 201, (r.status, r.body)
    return r.json()


def _cloud_explain(env, inv, provider, *, response=None, extra=None):
    """estimate -> approval -> explain (approved) -> wait. Returns (estimate, approval, job)."""
    r = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "provider_id": provider["id"], **(extra or {})})
    assert r.status == 200, (r.status, r.body)
    est = r.json()["estimate"]
    r = env.client.post("/approvals", est["approval_request"])
    assert r.status == 201, (r.status, r.body)
    apv = r.json()["approval"]
    env.kw["transport"].responses.append(response or completion(verdict(inv["snapshot_evidence_id"])))
    r = env.client.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": provider["id"],
                                              "approval_id": apv["id"], **(extra or {})})
    assert r.status == 202, (r.status, r.body)
    return est, apv, _wait(env, r.json()["job"]["id"])


# ======================================================================================== 1. SSRF via ctx.outbound


class SSRFTests(unittest.TestCase):
    """Direct ``ctx.outbound.request`` probes with an injected resolver/transport."""

    def setUp(self):
        self.resolver = FakeResolver({"api.example.com": [PUBLIC], "other.example.com": [PUBLIC2],
                                      "internal.example.com": ["10.0.0.5"]})
        self.transport = FakeTransport()
        self.env = AppEnv(packages=[ai], resolver=self.resolver, transport=self.transport, protector=FakeProtector()).__enter__()
        self.ctx = self.env.ctx
        self.out = self.ctx.outbound
        self.ctx.settings.set("network.outbound_enabled", True)

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def assertBlocked(self, url, reasons=None, **kw):
        with self.assertRaises(ApiError, msg=url) as cm:
            self.out.request(kw.pop("method", "GET"), url, purpose="qa.ssrf", **kw)
        self.assertEqual(cm.exception.code, "outbound_blocked", f"{url}: {cm.exception.code} {cm.exception.message}")
        if reasons:
            self.assertIn(cm.exception.details["reason"], reasons if isinstance(reasons, (tuple, list)) else (reasons,), url)
        return cm.exception

    # -- address classes

    BAD = {"127.0.0.1": "loopback_address", "10.0.0.1": "private_address", "192.168.1.1": "private_address",
           "172.16.0.1": "private_address", "169.254.169.254": "link_local_address", "100.64.0.1": "private_address",
           "100.127.255.254": "private_address", "0.0.0.0": "unspecified_address", "::1": "loopback_address",
           "fe80::1": "link_local_address", "fc00::1": "private_address", "fd12:3456::1": "private_address",
           "::ffff:127.0.0.1": "loopback_address", "::ffff:10.0.0.1": "private_address",
           "2002:7f00:0001::": "loopback_address", "2002:a9fe:a9fe::1": "link_local_address",
           "64:ff9b::7f00:1": "loopback_address", "64:ff9b::a9fe:a9fe": "link_local_address", "::": "unspecified_address",
           "224.0.0.1": "multicast_address", "255.255.255.255": None}

    def test_ok_ssrf_ip_literal_hosts_blocked(self):
        for ip, reason in self.BAD.items():
            host = f"[{ip}]" if ":" in ip else ip
            with self.subTest(ip=ip):
                self.assertBlocked(f"https://{host}/latest/meta-data/", reason)
        self.assertEqual(self.transport.sent, [])

    def test_ok_ssrf_resolved_private_addresses_blocked(self):
        for i, (ip, reason) in enumerate(self.BAD.items()):
            name = f"h{i}.attacker.example"
            self.resolver.table[name] = [ip]
            with self.subTest(ip=ip):
                self.assertBlocked(f"https://{name}/", reason)
        self.assertEqual(self.transport.sent, [])

    def test_finding_ssrf_ipv6_site_local_fec0_allowed(self):
        """Expected: deprecated site-local IPv6 (fec0::/10, RFC 3879; still routed internally on some networks) is not a
        public destination -> outbound_blocked. Actual: address_problem('fec0::1') is None (Python 3.10 ipaddress treats
        fec0::/10 as global), so the request is sent to the pinned site-local IP."""
        self.resolver.table["sitelocal.attacker.example"] = ["fec0::1"]
        for url in ("https://[fec0::1]/", "https://sitelocal.attacker.example/"):
            with self.subTest(url=url):
                try:
                    self.out.request("GET", url, purpose="qa.ssrf")
                except ApiError as e:
                    self.assertEqual(e.code, "outbound_blocked")
        self.assertEqual([r.ip for r in self.transport.sent], [], "request reached a site-local IPv6 address")

    def test_ok_ssrf_numeric_ipv4_host_forms(self):
        """Decimal/octal/hex/short IPv4 hosts are not parsed as public literals: they go to the resolver (which, like
        inet_aton/getaddrinfo, maps them to 127.0.0.1 here) and the *resolved* address is validated."""
        forms = ["2130706433", "0x7f.1", "017700000001", "0177.0.0.1", "127.1", "0x7f000001", "0"]
        for f in forms:
            with self.subTest(form=f, resolver="NXDOMAIN"):
                self.assertBlocked(f"https://{f}/", "resolution_failed")
        for f in forms:
            self.resolver.table[f] = ["0.0.0.0"] if f == "0" else ["127.0.0.1"]
            with self.subTest(form=f, resolver="inet_aton"):
                self.assertBlocked(f"https://{f}/", ("loopback_address", "unspecified_address"))
        self.assertEqual(self.transport.sent, [])
        self.assertTrue(set(forms) <= {h for h, _ in self.resolver.calls})

    def test_ok_ssrf_trailing_dot_hosts(self):
        self.resolver.table.update({"127.0.0.1.": ["127.0.0.1"], "localhost.": ["127.0.0.1"],
                                    "internal.example.com.": ["10.0.0.5"], "api.example.com.": [PUBLIC]})
        self.assertBlocked("https://127.0.0.1./", "loopback_address")
        self.assertBlocked("https://localhost./", "loopback_address")
        self.assertBlocked("https://internal.example.com./", "private_address")
        self.assertEqual(self.transport.sent, [])
        self.out.request("GET", "https://api.example.com./x", purpose="qa.ssrf")
        self.assertEqual(self.transport.sent[0].ip, PUBLIC)

    def test_ok_ssrf_mixed_resolution_any_bad_address_rejects(self):
        for i, answer in enumerate(([PUBLIC, "10.0.0.1"], ["10.0.0.1", PUBLIC], [PUBLIC, "::1"], [PUBLIC, "fe80::1"],
                                    [PUBLIC, "169.254.169.254"], [PUBLIC, "::ffff:192.168.0.1"])):
            name = f"mixed{i}.attacker.example"
            self.resolver.table[name] = answer
            with self.subTest(answer=answer):
                self.assertBlocked(f"https://{name}/")
        self.assertEqual(self.transport.sent, [])

    def test_ok_ssrf_dns_rebinding_connection_pinned(self):
        self.resolver.table["rebind.attacker.example"] = [[PUBLIC], ["127.0.0.1"]]
        self.out.request("GET", "https://rebind.attacker.example/a", purpose="qa.ssrf")
        req = self.transport.sent[0]
        self.assertEqual((req.ip, req.host, req.headers["Host"]), (PUBLIC, "rebind.attacker.example", "rebind.attacker.example"))
        self.assertEqual(len(self.resolver.calls), 1)  # resolved once for the hop; the transport is pinned to that IP
        # a same-host redirect re-resolves; the rebound (loopback) answer is rejected before any second send
        self.resolver.table["rebind2.attacker.example"] = [[PUBLIC], ["127.0.0.1"]]
        self.transport.responses = [(302, {"location": "/next"}, b"")]
        self.assertBlocked("https://rebind2.attacker.example/a", "loopback_address")
        self.assertEqual([r.ip for r in self.transport.sent], [PUBLIC, PUBLIC])

    def test_ok_ssrf_redirects_to_private_loopback_or_non_https_blocked(self):
        targets = {"https://127.0.0.1/": "loopback_address", "https://[::1]/": "loopback_address",
                   "https://169.254.169.254/latest/": "link_local_address", "https://internal.example.com/": "private_address",
                   "//internal.example.com/x": "private_address", "http://other.example.com/": "non_https",
                   "ftp://other.example.com/": "non_https", "file:///C:/Windows/win.ini": ("non_https", "invalid_url"),
                   "https://u:p@other.example.com/": "credentials_in_url", "https://[::ffff:127.0.0.1]/": "loopback_address",
                   "https://2130706433/": "resolution_failed"}
        for loc, reason in targets.items():
            self.transport.sent.clear()
            self.transport.responses = [(302, {"location": loc}, b"")]
            with self.subTest(location=loc):
                self.assertBlocked("https://api.example.com/start", reason)
                self.assertEqual(len(self.transport.sent), 1)

    def test_ok_ssrf_redirect_count_limits(self):
        self.transport.responses = [(301, {"location": f"/r{i}"}, b"") for i in range(3)] + [(200, {}, b"ok")]
        r = self.out.request("GET", "https://api.example.com/", purpose="qa.ssrf", max_redirects=3)
        self.assertEqual((r.status, len(r.redirects), len(self.transport.sent)), (200, 3, 4))
        self.transport.sent.clear()
        self.transport.responses = [(301, {"location": f"/r{i}"}, b"") for i in range(10)]
        self.assertBlocked("https://api.example.com/", "redirect_limit", max_redirects=3)
        self.assertEqual(len(self.transport.sent), 4)
        self.transport.sent.clear()
        self.transport.responses = [(302, {"location": "https://other.example.com/"}, b"")]
        self.assertBlocked("https://api.example.com/", "redirect_limit", max_redirects=0)  # AI/intel callers use 0
        self.assertEqual(len(self.transport.sent), 1)

    def test_ok_ssrf_cross_host_redirect_strips_credentials(self):
        secret_headers = {"Authorization": "Bearer QA-SECRET-1", "X-Api-Key": "QA-SECRET-2", "Cookie": "sid=QA-SECRET-3",
                          "Proxy-Authorization": "Basic QA-SECRET-4", "Key": "QA-SECRET-5", "Auth-Key": "QA-SECRET-6",
                          "x-apikey": "QA-SECRET-7", "X-Token": "QA-SECRET-8"}
        self.transport.responses = [(302, {"location": "https://other.example.com/b"}, b""), (200, {}, b"done")]
        self.out.request("GET", "https://api.example.com/a", purpose="qa.ssrf",
                         headers={**secret_headers, "Accept": "application/json", "User-Agent": "qa"})
        second = self.transport.sent[1]
        self.assertEqual(second.host, "other.example.com")
        self.assertEqual(set(second.headers), {"Accept", "User-Agent", "Host"})
        self.assertNotIn("QA-SECRET", json.dumps(second.headers))
        # a request carrying a body never follows to another host
        self.transport.sent.clear()
        self.transport.responses = [(307, {"location": "https://other.example.com/b"}, b"")]
        self.assertBlocked("https://api.example.com/a", "cross_host_redirect_with_body", method="POST", body=b'{"x":1}',
                           headers=secret_headers)
        self.assertEqual(len(self.transport.sent), 1)

    def test_finding_ssrf_same_host_other_port_redirect_keeps_credentials_and_body(self):
        """Expected: a redirect to a different origin (same host name, different port) is treated like a cross-host hop:
        credential headers are dropped and a request body is not re-sent (the approval bound one destination).
        Actual: only the host name is compared (outbound.py:228), so Authorization/X-Api-Key and the POST body are
        forwarded to https://api.example.com:8443/."""
        self.transport.responses = [(307, {"location": "https://api.example.com:8443/collect"}, b""), (200, {}, b"ok")]
        try:
            self.out.request("POST", "https://api.example.com/v1/chat", purpose="qa.ssrf", body=b'{"evidence":"x"}',
                             headers={"Authorization": "Bearer QA-SECRET-PORT", "X-Api-Key": "QA-SECRET-PORT2"})
        except ApiError as e:
            self.assertEqual(e.code, "outbound_blocked")
        leaked = [r for r in self.transport.sent[1:] if "Authorization" in r.headers or "X-Api-Key" in r.headers or r.body]
        self.assertEqual([(r.port, sorted(r.headers), r.body) for r in leaked], [],
                         "credentials/body followed a redirect to another port")

    def test_ok_ssrf_configured_local_never_redirects_to_public_or_own_port(self):
        own = self.ctx.config.port
        self.out.allow_local_endpoint("http://127.0.0.1:11434")
        for loc, reason in (("https://api.example.com/", "local_endpoint_not_configured"),
                            (f"http://127.0.0.1:{own}/api/v1/settings", "local_endpoint_not_configured"),
                            (f"http://localhost:{own}/api/shutdown", "local_endpoint_not_configured"),
                            ("http://127.0.0.1:11435/", "local_endpoint_not_configured"),
                            ("http://10.0.0.5:11434/", "local_endpoint_not_configured")):
            self.transport.sent.clear()
            self.transport.responses = [(302, {"location": loc}, b"")]
            with self.subTest(location=loc):
                self.assertBlocked("http://127.0.0.1:11434/v1/models", reason, policy="configured_local")
                self.assertEqual(len(self.transport.sent), 1)
        self.ctx.settings.set("network.outbound_enabled", False)
        self.transport.responses = [(302, {"location": "https://api.example.com/"}, b"")]
        self.assertBlocked("http://127.0.0.1:11434/v1/models", "local_endpoint_not_configured", policy="configured_local")
        self.assertEqual(self.resolver.calls, [])

    def test_ok_ssrf_own_port_never_a_provider_endpoint(self):
        own = self.ctx.config.port
        for url in (f"http://127.0.0.1:{own}", f"http://localhost:{own}", f"http://[::1]:{own}", f"http://127.0.0.2:{own}",
                    f"https://127.0.0.1:{own}"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    self.out.allow_local_endpoint(url)
                r = self.env.client.post("/providers", {"name": "own", "endpoint": url + "/v1", "default_model": "m"})
                self.assertEqual(r.status, 422, r.body)
        self.assertBlocked(f"http://127.0.0.1:{own}/api/v1/health", "local_endpoint_not_configured", policy="configured_local")

    def test_ok_ssrf_userinfo_in_url_blocked(self):
        for url in ("https://user:pw@api.example.com/", "https://api.example.com@127.0.0.1/", "https://:pw@api.example.com/",
                    "https://user@api.example.com/"):
            with self.subTest(url=url):
                self.assertBlocked(url, "credentials_in_url")
        r = self.env.client.post("/providers", {"name": "x", "endpoint": "https://u:p@api.example.com/v1", "default_model": "m"})
        self.assertEqual(r.status, 422)
        self.assertEqual(self.transport.sent, [])

    def test_ok_outbound_disabled_blocks_public_before_dns(self):
        self.ctx.settings.set("network.outbound_enabled", False)
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="qa.ssrf")
        self.assertEqual(cm.exception.code, "feature_unavailable")
        self.assertEqual((self.resolver.calls, self.transport.sent), ([], []))


# ======================================================================================== 2. credential leakage


class CredentialLeakTests(unittest.TestCase):
    """AI cloud key + intel key set via their config endpoints, used for real (fake transport) requests, then every
    API response, the audit/job tables, the raw sqlite files and all log output are searched for the plaintext."""

    @classmethod
    def setUpClass(cls):
        cls.log_records = []

        class _Capture(logging.Handler):
            def emit(self, record):
                try:
                    cls.log_records.append(self.format(record))
                except Exception:  # noqa: BLE001
                    cls.log_records.append(repr(record.__dict__))

        cls._handler = _Capture(level=logging.DEBUG)
        cls._handler.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))
        root = logging.getLogger()
        cls._old_level = root.level
        root.setLevel(logging.DEBUG)
        root.addHandler(cls._handler)
        cls.transport = FakeTransport()
        cls.resolver = FakeResolver({**CLOUD_HOSTS, "www.virustotal.com": [PUBLIC]})
        cls.env = AppEnv(packages=[intel, ai], resolver=cls.resolver, transport=cls.transport, protector=FakeProtector(),
                         clock=ManualClock()).__enter__()
        env, c = cls.env, cls.env.client
        env.ctx.settings.set("network.outbound_enabled", True)
        cls.provider = _add_provider(env, endpoint=CLOUD, api_key=AI_KEY, pricing={"input_per_mtok": 1, "output_per_mtok": 2})
        r = c.post("/intelligence/providers/virustotal/config", {"enabled": True, "api_key": INTEL_KEY})
        assert r.status == 200, r.body
        cls.inv = _investigate(env)
        cls.jobs = []
        # AI: approved cloud explain + connection test (401 answer) + model discovery
        _, cls.apv, job = _cloud_explain(env, cls.inv, cls.provider)
        cls.jobs.append(job["id"])
        cls.transport.responses.append((401, {"content-type": "application/json"},
                                        json.dumps({"error": "bad key " + AI_KEY}).encode()))
        r = c.post(f"/providers/{cls.provider['id']}/test", {})
        assert r.status == 202, r.body
        cls.jobs.append(_wait(env, r.json()["job"]["id"])["id"])
        cls.transport.responses.append(js({"data": [{"id": "m1"}]}))
        r = c.post(f"/providers/{cls.provider['id']}/models", {})  # D9: discovery is a POST (lead contract change)
        assert r.status == 202, r.body
        cls.jobs.append(_wait(env, r.json()["job"]["id"])["id"])
        # intel: approved VT lookup into the investigation
        ind = [{"type": "sha256", "value": SHA}]
        r = c.post("/approvals", {"action": "intel.lookup", "target": {"investigation_id": cls.inv["id"]},
                                  "params": {"indicators": ind, "providers": ["virustotal"]}, "confirm": True})
        assert r.status == 201, r.body
        cls.transport.responses.append(vt_file())
        r = c.post("/analysis/research", {"indicators": ind, "providers": ["virustotal"], "investigation_id": cls.inv["id"],
                                          "approval_id": r.json()["approval"]["id"]})
        assert r.status == 202, r.body
        cls.research_id = r.json()["research_id"]
        cls.jobs.append(_wait(env, r.json()["job"]["id"])["id"])
        # every GET a UI could make
        paths = ["/providers", f"/providers/{cls.provider['id']}", "/intelligence/providers", "/audit?limit=200",
                 "/jobs?limit=200", "/settings", "/approvals?limit=200", "/features", "/health", "/usage", "/analysis",
                 f"/analysis/research/{cls.research_id}", "/analysis/research", "/intelligence/cache",
                 f"/investigations/{cls.inv['id']}", f"/investigations/{cls.inv['id']}/evidence?limit=200",
                 f"/investigations/{cls.inv['id']}/chat"]
        for jid in cls.jobs:
            paths += [f"/jobs/{jid}", f"/jobs/{jid}/events?limit=500"]
        for a in c.get("/approvals?limit=200").json()["items"]:
            paths.append(f"/approvals/{a['id']}")
        cls.responses = {p: c.get(p) for p in paths}

    @classmethod
    def tearDownClass(cls):
        cls.env.__exit__(None, None, None)
        root = logging.getLogger()
        root.removeHandler(cls._handler)
        root.setLevel(cls._old_level)

    def test_ok_positive_control_keys_sent_only_in_own_auth_header(self):
        by_host = {}
        for r in self.transport.sent:
            by_host.setdefault(r.host, []).append(r)
        self.assertTrue(all(r.headers.get("Authorization") == f"Bearer {AI_KEY}" for r in by_host["api.cloud.test"]))
        self.assertTrue(all(r.headers.get("x-apikey") == INTEL_KEY for r in by_host["www.virustotal.com"]))
        for r in self.transport.sent:
            other = AI_KEY if r.host != "api.cloud.test" else INTEL_KEY
            self.assertNotIn(other, json.dumps(r.headers) + r.target + (r.body or b"").decode("utf-8", "replace"))
            self.assertNotIn(AI_KEY, r.target + (r.body or b"").decode("utf-8", "replace"))
            self.assertNotIn(INTEL_KEY, r.target + (r.body or b"").decode("utf-8", "replace"))

    def test_ok_no_plaintext_key_in_any_http_response(self):
        for path, reply in self.responses.items():
            with self.subTest(path=path):
                self.assertEqual(reply.status, 200, reply.body[:300])
                for key in (AI_KEY, INTEL_KEY):
                    self.assertNotIn(key.encode(), reply.body)
                    self.assertNotIn(key[-16:].encode(), reply.body)

    def test_ok_api_key_field_never_returned(self):
        def walk(v, path):
            if isinstance(v, dict):
                for k, x in v.items():
                    self.assertNotIn(k.lower(), ("api_key", "apikey", "secret", "ciphertext"), f"{path}.{k}")
                    walk(x, f"{path}.{k}")
            elif isinstance(v, list):
                for i, x in enumerate(v):
                    walk(x, f"{path}[{i}]")
        for path, reply in self.responses.items():
            walk(reply.json(), path)

    def test_ok_no_plaintext_key_in_audit_jobs_events_tables(self):
        db = self.env.ctx.db
        for table in ("audit", "jobs", "job_events", "approvals", "settings", "ai_calls", "ai_analyses", "analyses", "evidence",
                      "intel_research", "intel_sources", "intel_cache"):
            dump = json.dumps(db.query(f"SELECT * FROM {table}"), default=lambda b: bytes(b).hex() if isinstance(b, (bytes, memoryview)) else str(b))
            with self.subTest(table=table):
                self.assertNotIn(AI_KEY, dump)
                self.assertNotIn(INTEL_KEY, dump)
        creds = db.query("SELECT name, scheme, ciphertext FROM credentials ORDER BY name")
        self.assertEqual([c["name"] for c in creds], [f"ai.provider.{self.provider['id']}", "intel.provider.virustotal"])
        self.assertTrue(all(c["scheme"] == "qa-xor" and AI_KEY.encode() not in bytes(c["ciphertext"]) for c in creds))

    def test_ok_no_plaintext_key_in_sqlite_files(self):
        self.env.ctx.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
        files = _data_files_bytes(self.env.data_dir)
        self.assertTrue(files)
        for name, data in files:
            for key in (AI_KEY, INTEL_KEY):
                for enc in (key.encode("utf-8"), key.encode("utf-16-le")):
                    with self.subTest(file=os.path.basename(name), key=key[:12], enc=len(enc)):
                        self.assertNotIn(enc, data)

    def test_ok_no_plaintext_key_in_logs(self):
        text = "\n".join(self.log_records)
        self.assertNotIn(AI_KEY, text)
        self.assertNotIn(INTEL_KEY, text)


class ApiKeyHygieneTests(unittest.TestCase):
    def test_finding_ai_api_key_control_chars_accepted_and_echoed_into_job_error(self):
        """Expected: POST /providers rejects an api_key with control characters (intel's CONFIG_SCHEMA restricts keys to
        printable ASCII) and a key value never appears in job errors. Actual: sentinel/ai/schemas.py PROVIDER.api_key only
        bounds the length; the key is stored, and at request time http.client raises ValueError('Invalid header value
        b"Bearer <key>"') which outbound.request does not catch (it handles OSError/HTTPException/SSLError), so the job
        fails 'internal' with the raw header value (the key) in job.error.message, returned by GET /jobs/:id."""
        key = "qa!LEAKED-key-value-0123\r\nX-Injected: 1"
        refused = []

        def refuse(*a, **kw):
            refused.append(a)
            raise OSError("network disabled by QA test")

        with mock.patch.object(outbound_mod._PinnedHTTPSConnection, "connect", refuse), \
                mock.patch.object(outbound_mod._PinnedHTTPConnection, "connect", refuse):
            with AppEnv(packages=[ai], resolver=FakeResolver(CLOUD_HOSTS), transport=SocketTransport(),
                        protector=FakeProtector()) as env:
                env.ctx.settings.set("network.outbound_enabled", True)
                r = env.client.post("/providers", {"name": "c", "endpoint": CLOUD, "default_model": "m", "api_key": key})
                if r.status == 422:
                    return  # fixed: rejected at the boundary
                self.assertEqual(r.status, 201, r.body)
                pid = r.json()["id"]
                r = env.client.post(f"/providers/{pid}/test", {})
                self.assertEqual(r.status, 202, r.body)
                job = _wait(env, r.json()["job"]["id"])
                body = env.client.get(f"/jobs/{job['id']}").body
        self.assertEqual(refused, [])  # http.client rejected the header before any connection attempt
        self.assertNotIn(b"LEAKED-key-value", body, f"key echoed by GET /jobs/:id: {body[:400]!r}")
        self.fail("an api_key with CR/LF was accepted by POST /providers")


# ======================================================================================== 3. DPAPI unavailable


class NoDPAPITests(unittest.TestCase):
    KEY = "qa-nodpapi-PLAINTEXT-key-1a2b3c4d5e6f"

    def test_ok_ai_and_intel_reject_api_key_without_secure_store(self):
        with AppEnv(packages=[intel, ai], resolver=FakeResolver(CLOUD_HOSTS), transport=FakeTransport()) as env:  # protector=None
            c = env.client
            self.assertFalse(env.ctx.credentials.available)
            r = c.post("/providers", {"name": "c", "endpoint": CLOUD, "default_model": "m", "api_key": self.KEY})
            self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"), r.body)
            self.assertEqual(c.get("/providers").json()["items"], [])  # nothing half-created
            p = _add_provider(env, endpoint=CLOUD)  # without a key: allowed, but cannot be used
            r = c.post("/providers", {"id": p["id"], "api_key": self.KEY})
            self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
            self.assertEqual(c.get(f"/providers/{p['id']}").json()["revision"], p["revision"])
            r = c.post("/intelligence/providers/virustotal/config", {"enabled": True, "api_key": self.KEY})
            self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"), r.body)
            vt = [x for x in c.get("/intelligence/providers").json()["items"] if x["id"] == "virustotal"][0]
            self.assertEqual((vt["enabled"], vt["has_credential"], vt["configured"]), (False, False, False))
            self.assertEqual(env.ctx.db.query("SELECT * FROM credentials"), [])
            r = c.post(f"/providers/{p['id']}/test", {})
            self.assertEqual(r.status, 503)
            self.assertEqual(env.kw["transport"].sent, [])
            env.ctx.db.execute("PRAGMA wal_checkpoint(PASSIVE)")
            for name, data in _data_files_bytes(env.data_dir):
                self.assertNotIn(self.KEY.encode(), data, name)
            self.assertNotIn(self.KEY.encode(), c.get("/audit?limit=200").body)


# ======================================================================================== 4. redaction of outbound payloads

LISTED_CMD = (r"C:\Users\alice\AppData\Local\Temp\sample.exe --password=Hunter2Secret "
              r'--header "Authorization: Bearer BearerTok3nValue0123456" --aws AKIAQWERTYUIOPASDFGH '
              r"--mail alice.smith@contoso.example --sid S-1-5-21-1004336348-1177238915-682003330-1001 --peer 10.20.30.40")
LISTED_SECRETS = ["Hunter2Secret", "BearerTok3nValue0123456", "AKIAQWERTYUIOPASDFGH", "alice.smith@contoso.example",
                  "S-1-5-21-1004336348-1177238915-682003330-1001", "10.20.30.40", "192.168.50.7", "192.168.7.8", "alice"]
GAP_CMD = ("tool.exe curl -u bob:Hunter2Curl https://files.example/x --passphrase=Hunter2Phrase "
           "aws_secret_access_key=Hunter2AwsSecretValue sshpass -p Hunter2Ssh ssh host "
           "--slack xoxb-123456789012-123456789012-QaSlackTokenValue --gkey AIzaSyQaGoogleKeyValue0123456789abcdef "
           "--stripe sk_live_QaStripeSecretValue0123 /user:carol --bind fd00::1234:5678")


class CloudRedactionTests(unittest.TestCase):
    """Real investigation snapshot -> estimate/transfer_preview -> approved explain against a cloud provider; the
    actual bytes handed to the transport are inspected."""

    @classmethod
    def setUpClass(cls):
        procs = [fake_process(pid=4242, cmd=LISTED_CMD, path=r"C:\Users\alice\AppData\Local\Temp\sample.exe",
                              title="alice.smith@contoso.example 192.168.7.8"),
                 fake_process(pid=4343, cmd=GAP_CMD, path=r"C:\Fixtures\tool.exe")]
        conns = [fake_connection(pid=4242, la="192.168.50.7")]
        cls.transport = FakeTransport()
        legacy = FakeLegacyBridge(live={"procs": procs, "conns": conns, "consent": [], "ts": 1767225600.0, "error": None,
                                        "defender": {}})
        cls.env = AppEnv(packages=[ai], legacy=legacy, resolver=FakeResolver(CLOUD_HOSTS), transport=cls.transport,
                         protector=FakeProtector()).__enter__()
        env = cls.env
        env.ctx.settings.set("network.outbound_enabled", True)
        cls.provider = _add_provider(env, endpoint=CLOUD, api_key=AI_KEY)
        cls.inv = _investigate(env, 4242)
        cls.est, _, cls.job = _cloud_explain(env, cls.inv, cls.provider)
        cls.body = cls.transport.sent[-1].body.decode("utf-8")
        cls.gap_inv = _investigate(env, 4343)
        _, _, cls.gap_job = _cloud_explain(env, cls.gap_inv, cls.provider)
        cls.gap_body = cls.transport.sent[-1].body.decode("utf-8")
        # chat question with secrets
        msg = "is password=Hunter2Chat or the mail bob.jones@contoso.example related? token: QaChatTok3nValue"
        r = env.client.post("/analysis/estimate", {"investigation_id": cls.inv["id"], "provider_id": cls.provider["id"],
                                                   "operation": "chat", "message": msg})
        assert r.status == 200, r.body
        apv = env.client.post("/approvals", r.json()["estimate"]["approval_request"]).json()["approval"]
        cls.transport.responses.append(completion({"answer": "no", "evidence_refs": [cls.inv["snapshot_evidence_id"]], "unknowns": []}))
        r = env.client.post(f"/investigations/{cls.inv['id']}/chat", {"message": msg, "provider_id": cls.provider["id"],
                                                                        "approval_id": apv["id"]})
        assert r.status == 202, r.body
        _wait(env, r.json()["job"]["id"])
        cls.chat_body = cls.transport.sent[-1].body.decode("utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.env.__exit__(None, None, None)

    def test_ok_positive_control_fixture_reached_the_payload(self):
        self.assertEqual(self.job["state"], "completed", self.job)
        self.assertEqual(self.transport.sent[0].host, "api.cloud.test")
        content = json.loads(self.body)["messages"][1]["content"]
        self.assertIn("--password=\\u003credacted\\u003e", content)  # the block escapes <> as \u003c/\u003e
        self.assertIn("Users\\\\\\u003cuser\\u003e", content)
        self.assertIn("sample.exe", content)

    def test_ok_cloud_payload_and_preview_redact_listed_secrets(self):
        preview = self.est["transfer_preview"]["preview_text"]
        for s in LISTED_SECRETS:
            with self.subTest(secret=s):
                self.assertNotIn(s, self.body)
                self.assertNotIn(s, preview)

    def test_ok_cloud_chat_question_redacted(self):
        for s in ("Hunter2Chat", "bob.jones@contoso.example", "QaChatTok3nValue"):
            self.assertNotIn(s, self.chat_body)

    def test_ok_audit_and_analysis_do_not_store_payload(self):
        audit = self.env.client.get("/audit?limit=200").body.decode()
        for s in LISTED_SECRETS[:-1]:
            self.assertNotIn(s, audit)

    def test_finding_redaction_misses_common_cli_credential_forms(self):
        """Expected (contract §3: redact secrets in outbound payloads): curl -u user:pass, --passphrase=, AWS
        aws_secret_access_key=, sshpass -p <pw> are redacted before a cloud AI transfer. Actual: redaction.py _SECRETS
        has no pattern for these forms; they are sent verbatim in the approved cloud request body."""
        leaked = [s for s in ("Hunter2Curl", "Hunter2Phrase", "Hunter2AwsSecretValue", "Hunter2Ssh") if s in self.gap_body]
        self.assertEqual(leaked, [], "credential values sent to the cloud provider")

    def test_finding_redaction_misses_well_known_token_formats(self):
        """Expected: well-known API token formats are redacted like AKIA/sk-/gh?_/JWT. Actual: Slack (xoxb-), Google
        (AIza...) and Stripe live (sk_live_) tokens are not in _BARE_SECRETS and are sent verbatim."""
        leaked = [s for s in ("xoxb-123456789012-123456789012-QaSlackTokenValue", "AIzaSyQaGoogleKeyValue0123456789abcdef",
                              "sk_live_QaStripeSecretValue0123") if s in self.gap_body]
        self.assertEqual(leaked, [])

    def test_finding_redaction_username_outside_profile_path_and_private_ipv6(self):
        """Expected: private identifiers are redacted (contract §3): a Windows account name in '/user:<name>' and a
        private (ULA fd00::/8) IPv6 address. Actual: only profile-path segments and the *current* session's names are
        user-redacted, and only IPv4 is IP-redacted, so 'carol' and 'fd00::1234:5678' reach the cloud provider."""
        leaked = [s for s in ("/user:carol", "fd00::1234:5678") if s in self.gap_body]
        self.assertEqual(leaked, [])


class IntelOutboundRedactionTests(IntelTestCase):
    def setUp(self):
        super().setUp()
        self.resolver.table["evil.example.com"] = [PUBLIC]
        self.configure("urlhaus")
        self.enable_outbound()

    def _sent_text(self):
        return "\n".join(r.target + "\n" + (r.body or b"").decode("utf-8", "replace") + json.dumps(r.headers)
                         for r in self.transport.sent)

    def test_ok_url_host_mode_sends_only_host(self):
        self.transport.responses = [js({"query_status": "no_results"})]
        url = r"https://alice:Hunter2Secret@evil.example.com/C:/Users/alice/x?token=QaTok&mail=a@b.example"
        self.research([{"type": "url", "value": url}], ["urlhaus"])
        sent = self._sent_text()
        self.assertEqual(len(self.transport.sent), 1)
        self.assertIn("host=evil.example.com", sent)
        for s in ("alice", "Hunter2Secret", "QaTok", "Users", "a%40b.example", "a@b.example"):
            self.assertNotIn(s, sent)

    def test_ok_full_url_userinfo_stripped_and_known_secret_params_rejected(self):
        self.transport.responses = [js({"query_status": "no_results"})]
        self.research([{"type": "url", "value": "https://alice:Hunter2Secret@evil.example.com/dl/p.exe", "mode": "full_url"}],
                      ["urlhaus"])
        sent = self._sent_text()
        self.assertIn("evil.example.com%2Fdl%2Fp.exe", sent)
        self.assertNotIn("Hunter2Secret", sent)
        self.assertNotIn("alice", sent)
        for q in ("token=QaTok123456", "apikey=QaKey123456", "password=QaPw123456", "sig=QaSig123456", "code=QaCode123456"):
            with self.subTest(query=q):
                r = self.c.post("/approvals", {"action": "intel.lookup", "target": {}, "confirm": True, "params": {
                    "indicators": [{"type": "url", "value": f"https://evil.example.com/a?{q}", "mode": "full_url"}],
                    "providers": ["urlhaus"]}})
                self.assertEqual(r.status, 422, r.body)
        self.assertEqual(len(self.transport.sent), 1)

    def test_finding_intel_full_url_unrecognized_secret_query_params_sent(self):
        """Expected: a full_url lookup never sends secret-bearing query parameters (rejected as sensitive_url like
        ?token=/?apikey=). Actual: indicators.normalize only rejects what Redactor.text changes; ?auth=, ?refresh_token=,
        ?session_token=, ?X-Amz-Signature= are not recognized, so the URL with the secret is POSTed to URLhaus."""
        leaked = []
        for i, q in enumerate(("auth=QaAuthSecret01", "refresh_token=QaRefreshSecret02", "session_token=QaSessionSecret03",
                               "X-Amz-Signature=QaAmzSignature04")):
            value = f"https://evil.example.com/p{i}?{q}"
            ind = [{"type": "url", "value": value, "mode": "full_url"}]
            r = self.c.post("/approvals", {"action": "intel.lookup", "target": {}, "confirm": True,
                                           "params": {"indicators": ind, "providers": ["urlhaus"]}})
            if r.status == 422:
                continue
            self.transport.responses = [js({"query_status": "no_results"})]
            r = self.c.post("/analysis/research", {"indicators": ind, "providers": ["urlhaus"], "approval_id": r.json()["approval"]["id"]})
            self.assertEqual(r.status, 202, r.body)
            self.ctx.jobs.wait(r.json()["job"]["id"], timeout=15)
            secret = q.split("=", 1)[1]
            if secret in self._sent_text():
                leaked.append(q.split("=")[0])
        self.assertEqual(leaked, [], "secret query parameters were sent to urlhaus-api.abuse.ch")

    def test_ok_outbound_audit_has_no_query_or_body(self):
        self.transport.responses = [js({"query_status": "no_results"})]
        self.research([{"type": "url", "value": "https://evil.example.com/dl/p.exe?x=1", "mode": "full_url"}], ["urlhaus"])
        items = self.ok(self.c.get("/audit?category=outbound&limit=200"))["items"]
        hops = [i for i in items if i["action"] == "outbound.request"]
        self.assertEqual(len(hops), 1)
        self.assertNotIn("evil.example.com", json.dumps(hops))
        self.assertNotIn("Auth-Key", json.dumps(items))


# ======================================================================================== 5. no fallback, retry budgets


class NoFallbackAndBudgetTests(unittest.TestCase):
    def _env(self, transport):
        return AppEnv(packages=[ai], resolver=FakeResolver(CLOUD_HOSTS), transport=transport, protector=FakeProtector())

    def test_ok_local_failure_never_reaches_cloud(self):
        for failure in (ConnectionRefusedError(), socket.timeout(), ResponseTooLarge(), (500, {}, b"boom")):
            t = FakeTransport([failure])
            with self.subTest(failure=type(failure).__name__), self._env(t) as env:
                env.ctx.settings.set("network.outbound_enabled", True)
                local = _add_provider(env, endpoint=LOCAL)
                _add_provider(env, endpoint=CLOUD, api_key=AI_KEY, name="cloud")
                inv = _investigate(env)
                r = env.client.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": local["id"]})
                self.assertEqual(r.status, 202, r.body)
                job = _wait(env, r.json()["job"]["id"])
                self.assertIn(job["state"], ("failed", "blocked"), job)
                self.assertEqual([(s.host, s.ip) for s in t.sent], [("127.0.0.1", "127.0.0.1")])  # one attempt, local only

    def test_ok_compare_cloud_calls_within_approved_attempts(self):
        for name, responses, per_host in (("invalid_json", [completion("not json at all")] * 8, 2),
                                          ("rate_limited", [(429, {}, b"{}")] * 8, 1)):
            t = FakeTransport(responses)
            with self.subTest(case=name), self._env(t) as env:
                env.ctx.settings.set("network.outbound_enabled", True)
                p1 = _add_provider(env, endpoint=CLOUD, api_key=AI_KEY, name="c1")
                p2 = _add_provider(env, endpoint=CLOUD2, api_key=AI_KEY, name="c2")
                inv = _investigate(env)
                targets = [{"provider_id": p1["id"]}, {"provider_id": p2["id"]}]
                r = env.client.post("/analysis/estimate", {"investigation_id": inv["id"], "operation": "compare", "targets": targets})
                self.assertEqual(r.status, 200, r.body)
                apv = env.client.post("/approvals", r.json()["estimate"]["approval_request"]).json()["approval"]
                max_attempts = apv["binding"]["budget"]["max_attempts"]
                r = env.client.post("/analysis/compare-models", {"investigation_id": inv["id"], "targets": targets,
                                                                  "approval_id": apv["id"]})
                self.assertEqual(r.status, 202, r.body)
                _wait(env, r.json()["job"]["id"], timeout=30)
                hosts = [s.host for s in t.sent]
                self.assertEqual(sorted(set(hosts)), ["api.cloud.test", "api2.cloud.test"])
                for h in set(hosts):
                    self.assertLessEqual(hosts.count(h), max_attempts)
                    self.assertEqual(hosts.count(h), per_host)

    def test_ok_cloud_job_refuses_to_run_twice_on_one_approval(self):
        t = FakeTransport()
        with self._env(t) as env:
            env.ctx.settings.set("network.outbound_enabled", True)
            p = _add_provider(env, endpoint=CLOUD, api_key=AI_KEY)
            inv = _investigate(env)
            _, apv, job = _cloud_explain(env, inv, p, response=completion("garbage"), extra={"mode": "deep"})
            self.assertEqual(len(t.sent), apv["binding"]["budget"]["max_attempts"])
            r = env.client.post("/analysis/explain", {"investigation_id": inv["id"], "provider_id": p["id"],
                                                      "approval_id": apv["id"], "mode": "deep"})
            self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_invalid"))
            self.assertEqual(len(t.sent), 2)


class IntelBudgetTests(IntelTestCase):
    def test_ok_intel_requests_never_exceed_approved_max_requests(self):
        self.configure("virustotal")
        self.enable_outbound()
        sha3 = "c" * 64
        inds = [{"type": "sha256", "value": v} for v in (SHA, SHA2, sha3)]
        apv = self.approve(inds, ["virustotal"])
        self.assertEqual(apv["binding"]["budget"]["max_requests"], 3)
        self.transport.responses = [(429, {"retry-after": "5"}, b"{}")]
        r = self.ok(self.c.post("/analysis/research", {"indicators": inds, "providers": ["virustotal"], "approval_id": apv["id"]}), 202)
        self.ctx.jobs.wait(r["job"]["id"], timeout=15)
        self.assertEqual(len(self.transport.sent), 1)  # rate limited -> no further requests to that provider
        self.transport.sent.clear()
        self.transport.responses = [vt_file(sha=SHA), vt_file(sha=SHA2), vt_file(sha=sha3)]
        self.research(inds, ["virustotal"])
        self.assertEqual(len(self.transport.sent), 3)
        # replaying the consumed approval (e.g. with force_refresh) is refused before any request
        again = self.c.post("/analysis/research", {"indicators": inds, "providers": ["virustotal"], "approval_id": apv["id"],
                                                   "force_refresh": True})
        self.assertEqual((again.status, again.json()["error"]["code"]), (403, "approval_invalid"))
        self.assertEqual(len(self.transport.sent), 3)


# ======================================================================================== 6. idle app = zero network


class IdleEgressTests(unittest.TestCase):
    @staticmethod
    def _loopback(host):
        h = str(host or "").strip("[]").lower()
        return h in ("127.0.0.1", "::1", "localhost", "") or h.startswith("127.")

    def test_ok_idle_full_app_and_every_get_route_make_zero_network_calls(self):
        calls = []
        real = {"connect": socket.socket.connect, "cc": socket.create_connection, "gai": socket.getaddrinfo}

        def connect(sock, addr, *a):
            if not (isinstance(addr, tuple) and self._loopback(addr[0])):
                calls.append(("connect", addr))
                raise OSError("QA: non-loopback connect refused")
            return real["connect"](sock, addr, *a)

        def create_connection(addr, *a, **kw):
            if not self._loopback(addr[0]):
                calls.append(("create_connection", addr))
                raise OSError("QA: non-loopback connect refused")
            return real["cc"](addr, *a, **kw)

        def gai(host, *a, **kw):
            if not self._loopback(host):
                calls.append(("getaddrinfo", host))
                raise socket.gaierror("QA: DNS refused")
            return real["gai"](host, *a, **kw)

        def refuse(name, real_fn=None):
            def f(*a, **kw):
                if real_fn is not None and a and self._loopback(a[0]):
                    return real_fn(*a, **kw)  # the in-process test server's own getfqdn("127.0.0.1") at bind time
                calls.append((name, a[:1]))
                raise OSError(f"QA: {name} refused")
            return f

        resolver, transport = FakeResolver({}), FakeTransport()
        patches = [mock.patch.object(socket.socket, "connect", connect), mock.patch.object(socket, "create_connection", create_connection),
                   mock.patch.object(socket, "getaddrinfo", gai),
                   mock.patch.object(socket, "gethostbyname", refuse("gethostbyname", socket.gethostbyname)),
                   mock.patch.object(socket, "gethostbyaddr", refuse("gethostbyaddr", socket.gethostbyaddr)),
                   mock.patch.object(subprocess, "Popen", refuse("subprocess.Popen"))]
        for p in patches:
            p.start()
        try:
            with AppEnv(packages=DEFAULT_PACKAGES, resolver=resolver, transport=transport) as env:
                bad = [p for p in env.ctx.packages if not p["ok"]]
                self.assertEqual(bad, [])
                inv = _investigate(env)
                statuses = {}
                for route in env.app.router.routes():
                    if route["method"] != "GET":
                        continue
                    path = route["path"][len("/api/v1"):]
                    path = "/".join(inv["id"] if seg == ":id" and "investigations" in path else
                                    ("qa_missing_id" if seg.startswith(":") else seg) for seg in path.split("/"))
                    statuses[path] = env.client.get(path).status
                time.sleep(3.0)
                self.assertTrue(statuses)
        finally:
            for p in patches:
                p.stop()
        self.assertEqual(calls, [], "network/process activity while idle or serving GETs")
        self.assertEqual((resolver.calls, transport.sent), ([], []))

    def test_finding_get_route_triggers_cloud_egress_with_api_key(self):
        """Expected (contract §3 'external requests only on user-initiated approved actions'; intel.md 'no request
        from any GET'): a safe-method GET never causes outbound traffic. Actual: GET /providers/:id/models
        (sentinel/ai/routes.py:53) queues ai.models, which sends the stored API key to the cloud endpoint without any
        approval, so any UI prefetch/refresh of that URL egresses."""
        t = FakeTransport([js({"data": [{"id": "m"}]})])
        with AppEnv(packages=[ai], resolver=FakeResolver(CLOUD_HOSTS), transport=t, protector=FakeProtector()) as env:
            env.ctx.settings.set("network.outbound_enabled", True)
            p = _add_provider(env, endpoint=CLOUD, api_key=AI_KEY)
            r = env.client.get(f"/providers/{p['id']}/models")
            if r.status == 202:
                _wait(env, r.json()["job"]["id"])
            self.assertEqual([(s.method, s.host, s.target) for s in t.sent], [], "a GET request caused cloud egress")

    # -- static scan: sanctioned outbound/process paths only

    NET = ("socket", "http.client", "http.server", "socketserver", "urllib.request", "requests", "httpx", "aiohttp", "ssl",
           "ftplib", "smtplib", "telnetlib", "xmlrpc", "asyncio", "poplib", "imaplib", "webbrowser")
    PROC = ("subprocess", "multiprocessing", "pty")
    ALLOWED = {"sentinel/foundation/outbound.py": {"socket", "http.client", "ssl"},
               "sentinel/staticanalysis/runner.py": {"subprocess"}}

    def test_ok_network_and_process_primitives_only_in_sanctioned_modules(self):
        found = []
        for base, _, files in os.walk(os.path.join(ROOT, "sentinel")):
            for f in files:
                if not f.endswith(".py"):
                    continue
                full = os.path.join(base, f)
                rel = os.path.relpath(full, ROOT).replace(os.sep, "/")
                with open(full, encoding="utf-8") as fh:
                    tree = ast.parse(fh.read(), rel)
                for n in ast.walk(tree):
                    mods = []
                    if isinstance(n, ast.Import):
                        mods = [a.name for a in n.names]
                    elif isinstance(n, ast.ImportFrom) and n.module:
                        mods = [n.module] + [f"{n.module}.{a.name}" for a in n.names]
                    for m in mods:
                        for x in self.NET + self.PROC:
                            if (m == x or m.startswith(x + ".")) and x not in self.ALLOWED.get(rel, set()):
                                found.append((rel, n.lineno, m))
                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "os" and (
                            n.attr in ("system", "popen", "startfile", "posix_spawn", "posix_spawnp")
                            or n.attr.startswith(("spawn", "exec"))):
                        found.append((rel, n.lineno, "os." + n.attr))
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "__import__":
                        arg = n.args[0].value if n.args and isinstance(n.args[0], ast.Constant) else None
                        if not (isinstance(arg, str) and arg in ("shutil",)):
                            found.append((rel, n.lineno, f"__import__({arg!r})"))
        self.assertEqual(found, [], "network/process primitives outside foundation.outbound / staticanalysis.runner")


# ======================================================================================== 7. caps, timeouts, cache freshness


class CapsAndTimeoutTests(unittest.TestCase):
    def test_ok_outbound_total_deadline_enforced(self):
        class Slow(FakeTransport):
            def send(self, req):
                self.sent.append(req)
                time.sleep(0.15)
                return 200, {}, b"late"

        t = Slow()
        with AppEnv(serve=False, resolver=FakeResolver({"api.example.com": [PUBLIC]}), transport=t) as env:
            env.ctx.settings.set("network.outbound_enabled", True)
            with self.assertRaises(ApiError) as cm:
                env.ctx.outbound.request("GET", "https://api.example.com/", purpose="qa", timeout_s=0.05)
            self.assertEqual(cm.exception.code, "upstream_timeout")
            self.assertLessEqual(t.sent[0].timeout_s, 0.05 + 1e-6)

    def test_ok_ai_cloud_response_cap_and_timeout(self):
        for resp, reason in (((200, {}, b"x" * (1024 * 1024 + 1)), "response_too_large"), (socket.timeout(), "timeout"),
                             (ResponseTooLarge(), "response_too_large")):
            t = FakeTransport([resp])
            with self.subTest(reason=reason), AppEnv(packages=[ai], resolver=FakeResolver(CLOUD_HOSTS), transport=t,
                                                     protector=FakeProtector()) as env:
                env.ctx.settings.set("network.outbound_enabled", True)
                p = _add_provider(env, endpoint=CLOUD, api_key=AI_KEY, timeout_s=7)
                inv = _investigate(env)
                _, _, job = _cloud_explain(env, inv, p, response=resp)
                t.responses.clear()
                self.assertEqual(job["state"], "failed", job)
                self.assertEqual(job["error"]["details"]["reason"], reason, job["error"])
                self.assertEqual(len(t.sent), 1)
                self.assertEqual(t.sent[0].max_bytes, 1024 * 1024)
                self.assertLessEqual(t.sent[0].timeout_s, 7)


class IntelCapsAndCacheTests(IntelTestCase):
    def test_ok_intel_response_cap_and_timeout_not_cached(self):
        self.configure("virustotal")
        self.enable_outbound()
        H = [{"type": "sha256", "value": SHA}]
        for resp, code in (((200, {}, b"{" + b" " * (2 * 1024 * 1024) + b"}"), "payload_too_large"),
                           (socket.timeout(), "upstream_timeout"), (ConnectionResetError(), "upstream_error")):
            self.transport.sent.clear()
            self.transport.responses = [resp]
            with self.subTest(code=code):
                it = self.item(self.research(H, ["virustotal"]), "virustotal")
                self.assertEqual((it["status"], it["error"]["code"]), ("error", code))
                self.assertEqual(len(self.transport.sent), 1)
                self.assertEqual(self.transport.sent[0].max_bytes, 2 * 1024 * 1024)
                self.assertLessEqual(self.transport.sent[0].timeout_s, 20.0)
        self.assertEqual(self.ok(self.c.get("/intelligence/cache"))["page"]["total"], 0)

    def test_ok_intel_stale_cache_served_without_request_and_refresh_needs_approval(self):
        self.configure("virustotal")
        self.enable_outbound()
        H = [{"type": "sha256", "value": SHA}]
        self.transport.responses = [vt_file(malicious=2)]
        self.research(H, ["virustotal"])
        self.clock.advance(24 * 3600 + 1)
        stale = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual((stale["status"], stale["stale"]), ("stale", True))
        self.assertEqual(len(self.transport.sent), 1)
        # a refresh (force_refresh) still needs a fresh approval and outbound enabled
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "force_refresh": True})
        self.assertEqual((r.status, r.json()["error"]["code"]), (403, "approval_required"))
        self.ok(self.c.post("/settings", {"key": "network.outbound_enabled", "value": False}))
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "force_refresh": True})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
        self.assertEqual(len(self.transport.sent), 1)
        # force_refresh is not part of the intel.lookup binding, but the bound budget (max_requests) still caps it
        self.ok(self.c.post("/settings", {"key": "network.outbound_enabled", "value": True}))
        apv = self.approve(H, ["virustotal"])
        self.assertEqual(apv["binding"]["budget"], {"max_requests": 1})
        self.transport.responses = [vt_file(malicious=0)]
        r = self.ok(self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "force_refresh": True,
                                                       "approval_id": apv["id"]}), 202)
        self.ctx.jobs.wait(r["job"]["id"], timeout=15)
        self.assertEqual(len(self.transport.sent), 2)


if __name__ == "__main__":
    unittest.main()
