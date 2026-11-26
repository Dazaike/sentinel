"""End-to-end intel research through the real v1 app with FakeTransport/FakeResolver (no network)."""
import json
import unittest
from urllib.parse import parse_qs

from tests.intel.support import (AUTH_HEADER, HOST_OF, HOSTS, KEYS, PUBLIC, SHA, SHA2, IntelTestCase, abuseipdb, gemini, js,
                                 vt_file, vt_ip, vt_not_found)

H = [{"type": "sha256", "value": SHA}]
AUTORUNS_COLS = ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"]


class IdleAndConfigTests(IntelTestCase):
    def test_idle_app_makes_zero_requests(self):
        for path in ("/intelligence/providers", "/features", "/intelligence/cache", "/analysis/research", "/health"):
            self.ok(self.c.get(path))
        self.configure("virustotal", "abuseipdb")
        self.enable_outbound()
        self.ok(self.c.get("/intelligence/providers"))
        self.assertEqual(self.transport.sent, [])
        self.assertEqual(self.resolver.calls, [])

    def test_provider_listing_and_config_never_return_secret(self):
        items = {p["id"]: p for p in self.ok(self.c.get("/intelligence/providers"))["items"]}
        self.assertEqual(set(items), {"virustotal", "malwarebazaar", "urlhaus", "abuseipdb", "autoruns_vt", "general_search"})
        vt = items["virustotal"]
        self.assertEqual((vt["enabled"], vt["has_credential"], vt["configured"]), (False, False, False))
        self.assertEqual(vt["ttl_by_type"], {"sha256": 86400, "domain": 21600, "ip": 21600})
        self.assertEqual(vt["ttl_s"], 21600)
        self.assertTrue(vt["terms_note"])
        self.assertTrue(items["autoruns_vt"]["configured"])
        self.assertFalse(items["general_search"]["configured"])
        self.assertEqual(items["general_search"]["endpoint_host"], "generativelanguage.googleapis.com")
        r = self.ok(self.c.post("/intelligence/providers/virustotal/config", {"enabled": True, "api_key": KEYS["virustotal"]}))
        self.assertEqual((r["enabled"], r["has_credential"], r["configured"]), (True, True, True))
        self.assertNotIn(KEYS["virustotal"], json.dumps(r))
        self.assertEqual(self.ctx.credentials.get("intel.provider.virustotal"), KEYS["virustotal"])
        self.assertNotIn(KEYS["virustotal"], self.all_text())
        # header injection / junk keys rejected; local provider takes no key; unknown provider 404
        self.assertEqual(self.c.post("/intelligence/providers/virustotal/config", {"api_key": "abc\r\nX-Evil: 1"}).status, 422)
        self.assertEqual(self.c.post("/intelligence/providers/autoruns_vt/config", {"api_key": "x" * 20}).status, 422)
        self.assertEqual(self.c.post("/intelligence/providers/nope/config", {"enabled": True}).status, 404)
        r = self.ok(self.c.post("/intelligence/providers/virustotal/config", {"clear_api_key": True}))
        self.assertFalse(r["has_credential"])
        feats = self.ok(self.c.get("/features"))["features"]
        self.assertFalse(feats["intel.provider.general_search"]["enabled"])
        self.assertFalse(feats["intel.binary_upload"]["available"])
        self.assertFalse(feats["intel.lookup"]["enabled"])


class NoCredentialStoreTests(IntelTestCase):
    protector = None

    def test_key_rejected_without_secure_store(self):
        r = self.c.post("/intelligence/providers/virustotal/config", {"enabled": True, "api_key": KEYS["virustotal"]})
        self.assertEqual(r.status, 503)
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
        self.assertNotIn(KEYS["virustotal"], self.all_text())


class ProviderLookupTests(IntelTestCase):
    def test_virustotal_file_lookup_sends_only_the_hash(self):
        self.configure("virustotal")
        self.enable_outbound()
        apv = self.approve(H, ["virustotal"])
        req = apv["preview"]["requests"]
        self.assertEqual(len(req), 1)
        self.assertEqual(req[0]["url"], f"https://www.virustotal.com/api/v3/files/{SHA}")
        self.assertEqual(req[0]["sends"], {"type": "sha256", "value": SHA})
        self.assertNotIn(KEYS["virustotal"], json.dumps(apv))
        self.assertEqual(apv["binding"]["destination"], "virustotal")
        self.assertEqual(apv["binding"]["budget"], {"max_requests": 1})
        self.transport.responses = [vt_file(malicious=2)]
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "approval_id": apv["id"]})
        data = self.ok(r, 202)
        self.assertEqual((data["estimate"]["max_requests"], data["estimate"]["price_known"]), (1, False))
        self.ctx.jobs.wait(data["job"]["id"])
        res = self.ok(self.c.get(f"/analysis/research/{data['research_id']}"))
        self.assertEqual(res["status"], "completed")
        it = self.item(res, "virustotal")
        self.assertEqual((it["status"], it["assessment"], it["stale"]), ("ok", "flagged", False))
        self.assertEqual(it["summary"]["malicious"], 2)
        self.assertEqual(it["expires_at"], "2026-01-02T00:00:00.000Z")  # file TTL 24h
        sent = self.transport.sent[0]
        self.assertEqual((sent.method, sent.host, sent.ip, sent.target, sent.body), ("GET", "www.virustotal.com", PUBLIC,
                                                                                 f"/api/v3/files/{SHA}", None))
        self.assertEqual(sent.headers["x-apikey"], KEYS["virustotal"])
        src = self.ok(self.c.get(f"/intelligence/sources/{it['source_ids'][0]}"))
        self.assertEqual((src["provider"], src["trust_class"]), ("virustotal", "external_claim"))
        self.assertEqual(src["url"], f"https://www.virustotal.com/gui/file/{SHA}")
        self.assertTrue(src["digest"] and src["retrieved_at"] and src["excerpt"])
        self.assertTrue(any(l.startswith("A hash match") for l in res["limitations"]))
        audits = self.ctx.audit.list(category="outbound", limit=50)[0]
        hop = [a for a in audits if a["action"] == "outbound.request"][0]
        self.assertEqual(hop["details"]["purpose"], "intel.lookup virustotal sha256")

    def test_malwarebazaar_and_not_found(self):
        self.configure("malwarebazaar")
        self.enable_outbound()
        self.transport.responses = [
            js({"query_status": "ok", "data": [{"sha256_hash": SHA, "first_seen": "2025-01-02 03:04:05", "signature": "Fixture"}]}),
            js({"query_status": "hash_not_found"})]
        res = self.research(H + [{"type": "sha256", "value": SHA2}], ["malwarebazaar"])
        a, b = self.item(res, "malwarebazaar", SHA), self.item(res, "malwarebazaar", SHA2)
        self.assertEqual((a["status"], a["assessment"]), ("ok", "flagged"))
        self.assertEqual((b["status"], b["assessment"]), ("not_found", "unknown"))
        self.assertFalse(b["summary"]["known"])
        self.assertEqual(len(b["source_ids"]), 1)
        sent = self.transport.sent[0]
        self.assertEqual((sent.method, sent.host, sent.target), ("POST", "mb-api.abuse.ch", "/api/v1/"))
        self.assertEqual(parse_qs(sent.body.decode()), {"query": ["get_info"], "hash": [SHA]})
        self.assertEqual(sent.headers["Auth-Key"], KEYS["malwarebazaar"])

    def test_abuseipdb_check(self):
        self.configure("abuseipdb")
        self.enable_outbound()
        self.transport.responses = [abuseipdb(score=0, reports=0)]
        res = self.research([{"type": "ip", "value": PUBLIC}], ["abuseipdb"])
        it = self.item(res, "abuseipdb")
        self.assertEqual((it["status"], it["assessment"]), ("ok", "not_flagged"))
        self.assertEqual(it["expires_at"], "2026-01-01T06:00:00.000Z")  # network TTL 6h
        sent = self.transport.sent[0]
        self.assertEqual((sent.method, sent.host), ("GET", "api.abuseipdb.com"))
        self.assertEqual(sent.target, f"/api/v2/check?ipAddress={PUBLIC}&maxAgeInDays=90")
        self.assertEqual(sent.headers["Key"], KEYS["abuseipdb"])

    def test_indicator_urls_are_never_requested(self):
        self.configure("urlhaus", "virustotal")
        self.enable_outbound()
        url = "http://user:secretpw@sample-fixture.example.com:8080/drop/payload.exe?id=7#x"
        listed = "http://other-fixture.example.net/stage2.exe"
        self.resolver.table["sample-fixture.example.com"] = [PUBLIC]
        self.resolver.table["other-fixture.example.net"] = [PUBLIC]
        self.transport.responses = [
            js({"query_status": "ok", "host": "sample-fixture.example.com", "url_count": "1", "urlhaus_reference":
                "https://urlhaus.abuse.ch/host/sample-fixture.example.com/", "urls": [{"url": listed, "url_status": "online"}]}),
            js({"data": {"id": "sample-fixture.example.com", "attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}}),
            js({"query_status": "ok", "url": "http://sample-fixture.example.com:8080/drop/payload.exe?id=7", "url_status": "online",
                "threat": "malware_download", "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/", "payloads": [{"x": 1}]})]
        res = self.research([{"type": "url", "value": url}], ["urlhaus", "virustotal"])
        self.assertEqual([it["indicator"] for it in res["items"]],
                         [{"type": "domain", "value": "sample-fixture.example.com", "derived_from": "url"}] * 2)
        res2 = self.research([{"type": "url", "value": url, "mode": "full_url"}], ["urlhaus"])
        it = self.item(res2, "urlhaus")
        self.assertEqual((it["status"], it["indicator"]["value"]),
                         ("ok", "http://sample-fixture.example.com:8080/drop/payload.exe?id=7"))
        # Only provider hosts were resolved or contacted; the indicator/listed URL hosts never were.
        self.assertEqual({h for h, _ in self.resolver.calls}, {"urlhaus-api.abuse.ch", "www.virustotal.com"})
        self.assertTrue(all(s.host in HOSTS for s in self.transport.sent))
        bodies = [s.body.decode() for s in self.transport.sent if s.body]
        self.assertEqual(parse_qs(bodies[0]), {"host": ["sample-fixture.example.com"]})
        self.assertEqual(parse_qs(bodies[1]), {"url": ["http://sample-fixture.example.com:8080/drop/payload.exe?id=7"]})
        self.assertNotIn("secretpw", self.all_text() + "".join(bodies))
        everything = json.dumps([res, res2])
        self.assertNotIn(listed, everything)  # listed malicious URLs appear only defanged
        self.assertIn("hxxp://other-fixture[.]example[.]net/stage2[.]exe", everything)
        for sid in {s for r in (res, res2) for i in r["items"] for s in i["source_ids"]}:
            src = self.ok(self.c.get(f"/intelligence/sources/{sid}"))
            self.assertTrue(src["url"] is None or src["url"].startswith(("https://urlhaus.abuse.ch/", "https://www.virustotal.com/gui/")))

    def test_full_url_with_secret_query_rejected(self):
        self.configure("urlhaus")
        self.enable_outbound()
        r = self.c.post("/analysis/research", {"indicators": [{"type": "url", "value": "https://cdn.example.com/x?token=abcdef123",
                                                               "mode": "full_url"}], "providers": ["urlhaus"]})
        self.assertEqual(r.status, 422)
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "sensitive_url")
        self.assertEqual(self.transport.sent, [])


class FailureModeTests(IntelTestCase):
    def test_rate_limited_with_retry_after_and_no_hammering(self):
        self.configure("virustotal")
        self.enable_outbound()
        self.transport.responses = [js({"error": {"code": "QuotaExceededError"}}, status=429, headers={"retry-after": "60"})]
        res = self.research(H + [{"type": "sha256", "value": SHA2}], ["virustotal"])
        self.assertEqual(len(self.transport.sent), 1)
        for v in (SHA, SHA2):
            it = self.item(res, "virustotal", v)
            self.assertEqual((it["status"], it["retry_after_s"]), ("rate_limited", 60))
        self.assertEqual(res["status"], "partial")
        self.assertEqual(self.job["state"], "partial")
        self.assertEqual(self.ok(self.c.get("/intelligence/cache"))["page"]["total"], 0)  # failures are not cached

    def test_missing_credentials_unconfigured_without_request(self):
        self.configure("virustotal", key=False)  # enabled, no key
        self.enable_outbound()
        r = self.c.post("/approvals", {"action": "intel.lookup", "target": {}, "params": {"indicators": H, "providers": ["virustotal", "malwarebazaar"]},
                                       "confirm": True})
        self.assertEqual(r.status, 409)  # nothing would be sent, so there is nothing to approve
        res = self.research(H, ["virustotal", "malwarebazaar"], approve=False)
        for pid in ("virustotal", "malwarebazaar"):
            self.assertEqual(self.item(res, pid)["status"], "unconfigured")
        self.assertEqual(self.transport.sent, [])
        self.assertEqual(self.resolver.calls, [])

    def test_outbound_disabled_is_feature_unavailable_with_zero_calls(self):
        self.configure("virustotal")
        apv = self.approve(H, ["virustotal"])
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "approval_id": apv["id"]})
        self.assertEqual(r.status, 503)
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
        self.assertEqual(self.ok(self.c.get(f"/approvals/{apv['id']}"))["status"], "active")  # not consumed
        self.assertEqual((self.transport.sent, self.resolver.calls), ([], []))

    def test_outbound_disabled_mid_research_stops_further_requests(self):
        self.configure("virustotal")
        self.enable_outbound()
        ctx, inner = self.ctx, self.transport

        class DisableAfterFirst:
            def send(self, req):
                out = inner.send(req)
                ctx.settings.set("network.outbound_enabled", False)  # user flips the switch while the job runs
                return out

        self.ctx.outbound.transport = DisableAfterFirst()
        self.transport.responses = [vt_file(), vt_file(sha=SHA2)]
        res = self.research(H + [{"type": "sha256", "value": SHA2}], ["virustotal"])
        self.assertEqual(self.item(res, "virustotal", SHA)["status"], "ok")
        self.assertEqual(self.item(res, "virustotal", SHA2)["error"]["code"], "feature_unavailable")
        self.assertEqual(len(self.transport.sent), 1)

    def test_redirects_are_never_followed(self):
        # Includes providers whose auth headers (Auth-Key, Key) the foundation does not strip on cross-host redirects:
        # the adapter sends with max_redirects=0, so a redirect can never carry a key to another host.
        self.configure("virustotal", "urlhaus", "abuseipdb")
        self.enable_outbound()
        self.resolver.table["evil.example.net"] = [PUBLIC]
        self.transport.responses = [(302, {"location": "https://evil.example.net/steal"}, b"")] * 3
        res = self.research([{"type": "ip", "value": PUBLIC}], ["virustotal", "urlhaus", "abuseipdb"])
        for pid in ("virustotal", "urlhaus", "abuseipdb"):
            it = self.item(res, pid)
            self.assertEqual((it["status"], it["error"]["code"], it["error"]["reason"]), ("error", "outbound_blocked", "redirect_limit"))
        self.assertEqual([s.host for s in self.transport.sent], ["www.virustotal.com", "urlhaus-api.abuse.ch", "api.abuseipdb.com"])
        self.assertNotIn("evil.example.net", [h for h, _ in self.resolver.calls])

    def test_private_and_rebinding_resolution_blocked(self):
        self.configure("virustotal")
        self.enable_outbound()
        for answer, reason in (([["10.0.0.5"]], "private_address"), ([[PUBLIC, "127.0.0.1"]], "loopback_address"),
                               ([["169.254.169.254"]], "link_local_address"), ([["::ffff:192.168.0.10"]], "private_address")):
            with self.subTest(answer=answer):
                self.resolver.table["www.virustotal.com"] = answer
                res = self.research(H, ["virustotal"], force=True)
                it = self.item(res, "virustotal")
                self.assertEqual((it["error"]["code"], it["error"]["reason"]), ("outbound_blocked", reason))
        self.assertEqual(self.transport.sent, [])
        # DNS rebinding across requests: first answer public, second private -> second request never sent
        self.resolver.table["www.virustotal.com"] = [[PUBLIC], ["127.0.0.1"]]
        self.transport.responses = [vt_file()]
        res = self.research(H + [{"type": "sha256", "value": SHA2}], ["virustotal"], force=True)
        self.assertEqual(self.item(res, "virustotal", SHA)["status"], "ok")
        self.assertEqual(self.item(res, "virustotal", SHA2)["error"]["reason"], "loopback_address")
        self.assertEqual(len(self.transport.sent), 1)

    def test_oversized_response_capped(self):
        self.configure("virustotal")
        self.enable_outbound()
        self.transport.responses = [(200, {"content-type": "application/json"}, b"{" + b" " * (2 * 1024 * 1024 + 10) + b"}")]
        it = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual((it["status"], it["error"]["code"]), ("error", "payload_too_large"))
        self.assertEqual(self.transport.sent[0].max_bytes, 2 * 1024 * 1024)

    def test_malformed_and_mismatched_responses(self):
        self.configure("virustotal")
        self.enable_outbound()
        self.transport.responses = [(200, {}, b"not json"), vt_file(sha="0" * 64), (500, {}, b"oops"), (401, {}, b"{}")]
        hashes = [SHA, SHA2, "1" * 64, "2" * 64]
        res = self.research([{"type": "sha256", "value": h} for h in hashes], ["virustotal"])
        codes = [self.item(res, "virustotal", h)["error"]["code"] for h in hashes]
        self.assertEqual(codes, ["bad_response", "response_mismatch", "upstream_status", "provider_auth_failed"])
        self.assertEqual(self.ok(self.c.get("/intelligence/cache"))["page"]["total"], 0)

    def test_malformed_indicators_rejected_before_anything(self):
        self.configure("virustotal", "urlhaus")
        self.enable_outbound()
        for ind in ({"type": "sha256", "value": "xyz"}, {"type": "ip", "value": "192.168.1.1"},
                    {"type": "url", "value": "http://127.0.0.1:8765/api/v1/health"}, {"type": "url", "value": "javascript:alert(1)"},
                    {"type": "domain", "value": "host.local"}, {"type": "url", "value": "http://a b.com/"}):
            with self.subTest(ind=ind):
                r = self.c.post("/analysis/research", {"indicators": [ind], "providers": ["virustotal", "urlhaus"]})
                self.assertEqual(r.status, 422, r.body)
                r = self.c.post("/approvals", {"action": "intel.lookup", "target": {}, "confirm": True,
                                               "params": {"indicators": [ind], "providers": ["virustotal"]}})
                self.assertEqual(r.status, 422, r.body)
        self.assertEqual(self.c.post("/analysis/research", {"indicators": H, "providers": ["shodan"]}).status, 422)
        self.assertEqual((self.transport.sent, self.resolver.calls), ([], []))


class CacheTests(IntelTestCase):
    def test_fresh_then_stale_cache_without_requests_and_manual_refresh(self):
        self.configure("virustotal")
        self.enable_outbound()
        self.transport.responses = [vt_file(malicious=1)]
        first = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual(first["status"], "ok")
        cached = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual((cached["status"], cached["stale"], cached["cached_status"]), ("cached", False, "ok"))
        self.assertEqual(cached["source_ids"], first["source_ids"])
        self.clock.advance(25 * 3600)
        stale = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual((stale["status"], stale["stale"], stale["fetched_at"]), ("stale", True, first["fetched_at"]))
        self.assertEqual(len(self.transport.sent), 1)  # stale served as stale, no hidden refresh
        listing = self.ok(self.c.get(f"/intelligence/cache?provider=virustotal&type=sha256&value={SHA}"))
        self.assertEqual((listing["page"]["total"], listing["items"][0]["stale"]), (1, True))
        self.transport.responses = [js({"error": {}}, status=429)]
        failed = self.item(self.research(H, ["virustotal"], force=True), "virustotal")
        self.assertEqual((failed["status"], failed["cache_fallback"], failed["stale"]), ("rate_limited", True, True))
        self.assertEqual(failed["summary"]["malicious"], 1)
        self.transport.responses = [vt_file(malicious=0)]
        fresh = self.item(self.research(H, ["virustotal"], force=True), "virustotal")
        self.assertEqual((fresh["status"], fresh["assessment"], fresh["stale"]), ("ok", "not_flagged", False))
        self.assertNotEqual(fresh["source_ids"], first["source_ids"])  # new content -> new immutable source
        self.assertEqual(len(self.transport.sent), 3)
        self.ok(self.c.get(f"/intelligence/sources/{first['source_ids'][0]}"))  # old citation still resolves

    def test_ttl_is_configurable(self):
        self.ok(self.c.post("/settings", {"key": "intel.cache.ttl_file_s", "value": 3600}))
        self.configure("virustotal")
        self.enable_outbound()
        self.transport.responses = [vt_file()]
        it = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual(it["expires_at"], "2026-01-01T01:00:00.000Z")

    def test_sanitizer_v1_rows_never_serve_markup(self):
        """Rows written by sanitizer v1 (raw HTML kept): sources are re-sanitized on read, digest unchanged; v1 cache keys
        are never served, so the next lookup refetches and is sanitized by v2."""
        from sentinel.foundation.util import digest
        self.configure("virustotal")
        self.enable_outbound()
        self.transport.responses = [vt_file(malicious=1)]
        first = self.item(self.research(H, ["virustotal"]), "virustotal")
        sid, db = first["source_ids"][0], self.ctx.db
        stored_digest = self.ok(self.c.get(f"/intelligence/sources/{sid}"))["digest"]
        db.execute("UPDATE intel_sources SET title = ?, excerpt = ? WHERE id = ?",
                   ("<b>VT</b>", "<img src=x onerror=alert(1)> [click](javascript:alert(2))", sid))
        db.execute("UPDATE intel_cache SET key = ?", (digest(["intel-cache", "virustotal", "vt-v3.1", "sha256", SHA]),))
        src = self.ok(self.c.get(f"/intelligence/sources/{sid}"))
        self.assertEqual((src["title"], src["digest"]), ("VT", stored_digest))
        self.assertNotRegex(src["excerpt"], r"[<>]|onerror|\]\(")
        self.transport.responses = [vt_file(malicious=1)]
        again = self.item(self.research(H, ["virustotal"]), "virustotal")
        self.assertEqual((again["status"], len(self.transport.sent)), ("ok", 2))


class ApprovalTests(IntelTestCase):
    def test_approval_required_bound_and_single_use(self):
        self.configure("virustotal")
        self.enable_outbound()
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"]})
        self.assertEqual(r.status, 403)
        err = r.json()["error"]
        self.assertEqual(err["code"], "approval_required")
        self.assertEqual(err["details"]["preview"]["requests"][0]["sends"]["value"], SHA)
        apv = self.approve(H, ["virustotal"])
        other = [{"type": "sha256", "value": SHA2}]
        r = self.c.post("/analysis/research", {"indicators": other, "providers": ["virustotal"], "approval_id": apv["id"]})
        self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "changed"))
        # same set, different spelling (case / duplicates) is the same normalized set
        same = [{"type": "sha256", "value": SHA.upper()}, {"type": "sha256", "value": SHA}]
        self.transport.responses = [vt_file()]
        self.ok(self.c.post("/analysis/research", {"indicators": same, "providers": ["virustotal"], "approval_id": apv["id"]}), 202)
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "approval_id": apv["id"]})
        self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "consumed"))

    def test_key_change_invalidates_approval(self):
        self.configure("virustotal")
        self.enable_outbound()
        apv = self.approve(H, ["virustotal"])
        self.clock.advance(1)
        self.ok(self.c.post("/intelligence/providers/virustotal/config", {"api_key": "VTKEY-another-0123456789"}))
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "approval_id": apv["id"]})
        self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "changed"))
        self.assertEqual(self.transport.sent, [])

    def test_investigation_scope(self):
        self.configure("virustotal")
        self.enable_outbound()
        inv = self.investigation()
        apv = self.approve(H, ["virustotal"])  # ad-hoc scope
        r = self.c.post("/analysis/research", {"indicators": H, "providers": ["virustotal"], "approval_id": apv["id"],
                                               "investigation_id": inv})
        self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "wrong_scope"))

    def test_no_binary_upload_path(self):
        r = self.c.post("/approvals", {"action": "intel.binary_upload", "target": {}, "params": {}, "confirm": True})
        self.assertEqual((r.status, r.json()["error"]["code"]), (503, "feature_unavailable"))
        intel_routes = [x for x in self.env.app.router.routes() if x["owner"] == "sentinel.intel"]
        self.assertEqual(len(intel_routes), 7)
        self.assertFalse([x for x in intel_routes if "upload" in x["path"] or "submit" in x["path"] or "file" in x["path"]])
        self.configure(*KEYS)
        self.enable_outbound()
        self.transport.responses = [vt_file(), js({"query_status": "hash_not_found"})]
        self.research(H, ["virustotal", "malwarebazaar"])
        for s in self.transport.sent:  # only tiny GETs / form posts, never file content
            self.assertIn(s.method, ("GET", "POST"))
            self.assertLess(len(s.body or b""), 512)
            self.assertNotIn("multipart", json.dumps(s.headers).lower())


class SecretsTests(IntelTestCase):
    def test_keys_only_in_their_own_auth_header(self):
        providers = [p for p in KEYS if p != "general_search"]
        self.configure(*providers)
        self.enable_outbound()
        self.transport.responses = [vt_file(), js({"query_status": "hash_not_found"}), vt_ip(),
                                    js({"query_status": "no_results"}), abuseipdb()]
        inv = self.investigation()
        res = self.research(H + [{"type": "ip", "value": PUBLIC}], providers, inv=inv)
        self.assertEqual(len(self.transport.sent), 5)
        for s in self.transport.sent:
            pid = next(p for p, h in HOST_OF.items() if h == s.host)
            for other, key in KEYS.items():
                blob = s.target + (s.body or b"").decode() + json.dumps({k: v for k, v in s.headers.items() if k != AUTH_HEADER[pid]})
                self.assertNotIn(key, blob)
                if other != pid:
                    self.assertNotIn(key, json.dumps(s.headers))
            self.assertEqual(s.headers[AUTH_HEADER[pid]], KEYS[pid])
        text = self.all_text() + json.dumps(res) + json.dumps(self.ok(self.c.get("/audit?limit=200")))
        for key in KEYS.values():
            self.assertNotIn(key, text)


class EvidenceAndCitationTests(IntelTestCase):
    def test_contradictions_preserved_and_every_citation_resolves(self):
        self.configure("virustotal", "abuseipdb")
        self.enable_outbound()
        self.legacy.modules["autoruns"] = {
            "id": "autoruns", "status": "done", "started": "2026-01-01T00:30:00", "finished": "2026-01-01T00:40:00", "flags": [],
            "table": {"columns": AUTORUNS_COLS, "rows": [{"cells": ["FixtureRun", "Logon", "HKCU\\Run", "(Not verified) F", "0|72",
                                                                     "C:\\f.exe", "f.exe", SHA.upper()], "flags": [], "level": 0}]}}
        inv = self.investigation()
        self.transport.responses = [vt_file(malicious=5), vt_ip(malicious=3), abuseipdb(score=0, reports=0)]
        res = self.research(H + [{"type": "ip", "value": PUBLIC}], ["virustotal", "abuseipdb", "autoruns_vt"], inv=inv)
        self.assertEqual(len(self.transport.sent), 3)  # autoruns_vt is local
        local = self.item(res, "autoruns_vt")
        self.assertEqual((local["status"], local["assessment"], local["summary"]["vt_positives"]), ("ok", "not_flagged", 0))
        self.assertTrue(local["fetched_at"].endswith("Z"))
        self.assertEqual(len(res["contradictions"]), 2)
        by = {c["indicator"]["type"]: c for c in res["contradictions"]}
        self.assertEqual([x["provider"] for x in by["sha256"]["flagged_by"]], ["virustotal"])
        self.assertEqual([x["provider"] for x in by["sha256"]["not_flagged_by"]], ["autoruns_vt"])
        self.assertEqual([x["provider"] for x in by["ip"]["not_flagged_by"]], ["abuseipdb"])
        # no fabricated citations: every referenced source id resolves, unknown ids do not
        ids = {s for it in res["items"] for s in it["source_ids"]}
        ids |= {s for c in res["contradictions"] for side in ("flagged_by", "not_flagged_by") for x in c[side] for s in x["source_ids"]}
        self.assertEqual(len(ids), 4)
        evs = self.ok(self.c.get(f"/investigations/{inv}/evidence?kind=intel.reputation"))["items"]
        self.assertEqual(len(evs), 2)
        for ev in evs:
            self.assertEqual(ev["trust_class"], "external_claim")
            self.assertEqual(ev["data"]["research_id"], res["id"])
            for s in ev["data"]["sources"]:
                self.assertIn(s["id"], ids)
        for sid in ids:
            src = self.ok(self.c.get(f"/intelligence/sources/{sid}"))
            self.assertEqual(src["trust_class"], "external_claim")
            self.assertEqual(len(src["evidence_refs"]), 1)
            self.assertIn(src["evidence_refs"][0], {e["id"] for e in evs})
        for it in res["items"]:
            self.assertIn(it["evidence_id"], {e["id"] for e in evs})
        self.assertEqual(self.c.get("/intelligence/sources/src_0123456789abcdef0123456789ab").status, 404)

    def test_web_search_text_query(self):
        self.configure("general_search")
        self.enable_outbound()
        self.transport.responses = [gemini()]
        res = self.research([{"type": "text", "value": "serein.exe"}], ["general_search"])
        it = self.item(res, "general_search")
        self.assertEqual((it["status"], it["assessment"]), ("ok", "unknown"))
        self.assertTrue(it["summary"]["grounded"])
        self.assertEqual(it["summary"]["cited_sites"], ["github.com", "serein.cc"])
        sent = self.transport.sent[0]
        self.assertEqual(sent.headers["x-goog-api-key"], KEYS["general_search"])
        self.assertIn("serein.exe", sent.body.decode())
        self.assertNotIn(KEYS["general_search"], self.all_text())
        src = self.ok(self.c.get(f"/intelligence/sources/{it['source_ids'][0]}"))
        self.assertEqual((src["trust_class"], src["url"]), ("external_claim", None))

    def test_web_search_refuses_private_text(self):
        for bad in (r"C:\\Users\\alice\\app\\serein.exe", "serein.exe on 192.168.1.5", "mail alice@example.com"):
            r = self.c.post("/analysis/research", {"indicators": [{"type": "text", "value": bad}], "providers": ["general_search"]})
            self.assertEqual(r.status, 422, bad)
        self.assertEqual(self.transport.sent, [])

    def test_autoruns_without_scan(self):
        res = self.research(H, ["autoruns_vt"], approve=False)
        it = self.item(res, "autoruns_vt")
        self.assertEqual((it["status"], it["error"]["code"]), ("unconfigured", "no_scan"))
        self.assertEqual(self.transport.sent, [])


if __name__ == "__main__":
    unittest.main()
