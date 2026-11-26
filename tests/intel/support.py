"""Shared fixtures for intel tests: fake credential protector, provider DNS table, response builders, research helper.

All fixture data is synthetic. Nothing here touches the network: AppEnv injects FakeResolver/FakeTransport.
"""
import hashlib
import json
import unittest

import sentinel.intel as intel
from tests.support import AppEnv, FakeLegacyBridge, FakeResolver, FakeTransport, ManualClock

PUBLIC = "93.184.216.34"
HOSTS = {"www.virustotal.com", "mb-api.abuse.ch", "urlhaus-api.abuse.ch", "api.abuseipdb.com", "generativelanguage.googleapis.com"}
SHA = hashlib.sha256(b"harmless sentinel intel fixture").hexdigest()
SHA2 = hashlib.sha256(b"second harmless fixture").hexdigest()
KEYS = {"virustotal": "VTKEY-fixture-0123456789abcdef", "malwarebazaar": "MBKEY-fixture-0123456789abcdef",
        "urlhaus": "UHKEY-fixture-0123456789abcdef", "abuseipdb": "AIKEY-fixture-0123456789abcdef", "general_search": "GMKEY-fixture-0123456789abcdef"}
AUTH_HEADER = {"virustotal": "x-apikey", "malwarebazaar": "Auth-Key", "urlhaus": "Auth-Key", "abuseipdb": "Key",
               "general_search": "x-goog-api-key"}
HOST_OF = {"virustotal": "www.virustotal.com", "malwarebazaar": "mb-api.abuse.ch", "urlhaus": "urlhaus-api.abuse.ch",
           "abuseipdb": "api.abuseipdb.com", "general_search": "generativelanguage.googleapis.com"}


class FakeProtector:
    """Reversible test-only protector (credentials are DPAPI in production)."""
    scheme = "test-xor"

    def protect(self, data):
        return bytes(b ^ 0x5A for b in data)

    def unprotect(self, data):
        return bytes(b ^ 0x5A for b in data)


def js(obj, status=200, headers=None):
    return status, {"content-type": "application/json", **(headers or {})}, json.dumps(obj).encode()


def vt_file(sha=SHA, malicious=0, suspicious=0, undetected=60, harmless=0, **attrs):
    a = {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "undetected": undetected, "harmless": harmless,
                                 "timeout": 0, "type-unsupported": 5, "failure": 0},
         "last_analysis_date": 1767225600, "meaningful_name": "fixture.exe", "type_description": "Win32 EXE",
         "size": 1234, "reputation": 0, "names": ["fixture.exe"]}
    a.update(attrs)
    return js({"data": {"id": sha, "type": "file", "attributes": a}})


def vt_ip(ip=PUBLIC, malicious=0):
    return js({"data": {"id": ip, "type": "ip_address", "attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "undetected": 30, "harmless": 60},
        "last_analysis_date": 1767225600, "as_owner": "Fixture Networks", "asn": 64500, "country": "US", "reputation": 0}}})


def gemini(text="Serein is a Minecraft server manager by the Serein project.", sites=("github.com", "serein.cc")):
    return js({"candidates": [{"content": {"role": "model", "parts": [{"text": text}]},
                               "groundingMetadata": {"webSearchQueries": ["serein.exe"],
                                                     "groundingChunks": [{"web": {"uri": "https://vertexaisearch.example/r/1", "title": s}} for s in sites]}}]})


def vt_not_found():
    return js({"error": {"code": "NotFoundError", "message": "not found"}}, status=404)


def abuseipdb(ip=PUBLIC, score=0, reports=0):
    return js({"data": {"ipAddress": ip, "isPublic": True, "ipVersion": 4, "isWhitelisted": False, "abuseConfidenceScore": score,
                        "countryCode": "US", "usageType": "Content Delivery Network", "isp": "Fixture CDN", "domain": "fixture.test",
                        "hostnames": [], "isTor": False, "totalReports": reports, "numDistinctUsers": reports,
                        "lastReportedAt": "2025-12-31T10:00:00+00:00" if reports else None}})


class IntelTestCase(unittest.TestCase):
    protector = FakeProtector

    def setUp(self):
        self.clock = ManualClock()
        self.resolver = FakeResolver({h: [PUBLIC] for h in HOSTS})
        self.transport = FakeTransport()
        self.legacy = FakeLegacyBridge()
        self.env = AppEnv(packages=[intel], clock=self.clock, resolver=self.resolver, transport=self.transport,
                          protector=self.protector() if self.protector else None, legacy=self.legacy).__enter__()
        self.ctx, self.c = self.env.ctx, self.env.client

    def tearDown(self):
        self.env.__exit__(None, None, None)

    # -- helpers

    def ok(self, reply, status=200):
        self.assertEqual(reply.status, status, reply.body[:600])
        return reply.json()

    def configure(self, *pids, key=True):
        for pid in pids:
            body = {"enabled": True, **({"api_key": KEYS[pid]} if key else {})}
            self.ok(self.c.post(f"/intelligence/providers/{pid}/config", body))

    def enable_outbound(self):
        self.ok(self.c.post("/settings", {"key": "network.outbound_enabled", "value": True}))

    def approve(self, indicators, providers, inv=None):
        r = self.c.post("/approvals", {"action": "intel.lookup", "target": {"investigation_id": inv} if inv else {},
                                       "params": {"indicators": indicators, "providers": providers}, "confirm": True})
        return self.ok(r, 201)["approval"]

    def research(self, indicators, providers, *, inv=None, force=False, approve=True, expect=202):
        body = {"indicators": indicators, "providers": providers, "force_refresh": force}
        if inv:
            body["investigation_id"] = inv
        if approve:
            body["approval_id"] = self.approve(indicators, providers, inv)["id"]
        r = self.c.post("/analysis/research", body)
        if expect != 202:
            self.assertEqual(r.status, expect, r.body[:600])
            return r.json()
        data = self.ok(r, 202)
        job = self.ctx.jobs.wait(data["job"]["id"], timeout=15)
        self.assertIn(job["state"], ("completed", "partial", "blocked", "failed"), job)
        self.job = job
        return self.ok(self.c.get(f"/analysis/research/{data['research_id']}"))

    def investigation(self):
        return self.ok(self.c.post("/investigations", {"target": {"type": "process", "pid": 4242}}), 201)["id"]

    def item(self, research, provider, value=None):
        found = [it for it in research["items"] if it["provider"] == provider and (value is None or it["indicator"]["value"] == value)]
        self.assertEqual(len(found), 1, research["items"])
        return found[0]

    def all_text(self):
        """Every persisted row (audit, jobs, research, sources, cache, evidence, approvals) as one string."""
        db = self.ctx.db
        parts = []
        for table in ("audit", "jobs", "job_events", "intel_research", "intel_sources", "intel_cache", "evidence", "approvals", "settings"):
            parts.append(json.dumps(db.query(f"SELECT * FROM {table}"), default=str))
        return "\n".join(parts)
