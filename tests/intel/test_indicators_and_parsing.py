"""Pure unit tests: indicator normalization and provider response interpretation (no app, no network)."""
import unittest

from sentinel.foundation.redaction import Redactor
from sentinel.intel import indicators as I
from sentinel.intel.providers import ALL, AbuseIPDB, AutorunsVT, MalwareBazaar, URLhaus, VirusTotal
from sentinel.intel.sanitize import EXCERPT_MAX, clean
from tests.intel.support import PUBLIC, SHA


def norm(t, v, mode=None):
    item = {"type": t, "value": v}
    if mode:
        item["mode"] = mode
    return I.normalize(item, Redactor(usernames=["fixtureuser"], computer_names=["FIXTUREPC"]))


class IndicatorTests(unittest.TestCase):
    def test_valid_normalization(self):
        self.assertEqual(norm("sha256", "  " + SHA.upper() + " "), {"type": "sha256", "value": SHA})
        self.assertEqual(norm("domain", "Sample-Fixture.Example.COM."), {"type": "domain", "value": "sample-fixture.example.com"})
        self.assertEqual(norm("domain", "b\u00fccher.example.com")["value"], "xn--bcher-kva.example.com")
        self.assertEqual(norm("ip", PUBLIC), {"type": "ip", "value": PUBLIC})
        self.assertEqual(norm("ip", "2606:4700:0000::1111")["value"], "2606:4700::1111")
        self.assertEqual(norm("url", "https://user:pw@Sample-Fixture.example.com:8443/a/b.exe?x=1#frag"),
                         {"type": "domain", "value": "sample-fixture.example.com", "derived_from": "url"})
        self.assertEqual(norm("url", "https://user:pw@Sample-Fixture.example.com:8443/a/b.exe?id=1#frag", "full_url"),
                         {"type": "url", "value": "https://sample-fixture.example.com:8443/a/b.exe?id=1"})
        self.assertEqual(norm("url", "http://[2606:4700::1111]/p", "full_url")["value"], "http://[2606:4700::1111]/p")
        self.assertEqual(norm("text", "  Contoso   Updater  release notes "), {"type": "text", "value": "Contoso Updater release notes"})

    def test_malformed_rejected(self):
        bad = [
            ("sha256", "abc"), ("sha256", SHA[:-1] + "g"), ("sha256", SHA + "0"),
            ("domain", "localhost"), ("domain", "printer.local"), ("domain", "corp.internal"), ("domain", "under_score.example.com"),
            ("domain", "-bad.example.com"), ("domain", "single"), ("domain", "1.2.3.4"), ("domain", "a..example.com"),
            ("domain", "evil.com/path"), ("domain", "evil.com\u202e"), ("domain", "x" * 64 + ".com"),
            ("ip", "10.0.0.1"), ("ip", "127.0.0.1"), ("ip", "169.254.169.254"), ("ip", "::1"), ("ip", "fe80::1%12"),
            ("ip", "::ffff:192.168.1.1"), ("ip", "0177.0.0.1"), ("ip", "2130706433"), ("ip", "203.0.113.10"), ("ip", "1.2.3"),
            ("url", "javascript:alert(1)"), ("url", "ftp://files.example.com/x"), ("url", "file:///C:/Windows/x"),
            ("url", "http://127.0.0.1/admin"), ("url", "http://[::1]:8765/api"), ("url", "http://localhost:8765/"),
            ("url", "http://10.1.2.3/x"), ("url", "http://2130706433/"), ("url", "http://0x7f.1/"), ("url", "https://evil.com\\@good.com/"),
            ("url", "https://exa mple.com/"), ("url", "https://evil.com/\r\nHost: x"), ("url", "https:///nohost"),
            ("url", "https://evil.com:99999/"), ("url", "http://" + "a" * 2050 + ".com/"), ("url", "//evil.com/x"),
            ("text", "\x00bad"), ("text", "x" * 201), ("text", "   "),
            ("bogus", "x"),
        ]
        for t, v in bad:
            with self.subTest(t=t, v=v[:40]):
                with self.assertRaises(I.IndicatorError):
                    norm(t, v)

    def test_full_url_with_private_data_rejected(self):
        for url in ("https://cdn.example.com/x?token=abc123def", "https://cdn.example.com/C:/Users/fixtureuser/x",
                    "https://cdn.example.com/u/someone@example.org", "https://cdn.example.com/FIXTUREPC/share"):
            with self.subTest(url=url):
                with self.assertRaises(I.IndicatorError) as cm:
                    norm("url", url, "full_url")
                self.assertEqual(cm.exception.code, "sensitive_url")
        # host mode of the same URL is fine: only the host is sent
        self.assertEqual(norm("url", "https://cdn.example.com/x?token=abc123def")["value"], "cdn.example.com")

    def test_mode_only_for_urls(self):
        with self.assertRaises(I.IndicatorError):
            norm("domain", "example.com", "full_url")

    def test_full_url_query_allow_list(self):
        # Only allow-listed names with short plain values are kept; everything else is dropped (host + path only).
        self.assertEqual(norm("url", "https://cdn.example.com/d/p.exe?id=7&utm_source=QaSecret0123&file=p.exe&v=2", "full_url")
                         ["value"], "https://cdn.example.com/d/p.exe?id=7&file=p.exe&v=2")
        self.assertEqual(norm("url", "https://cdn.example.com/d/p.exe?x=1&id=" + "a" * 41, "full_url")["value"],
                         "https://cdn.example.com/d/p.exe")
        self.assertEqual(norm("url", "https://cdn.example.com/d?id=a%2Fb", "full_url")["value"], "https://cdn.example.com/d")
        # Secret-looking names reject the URL, whatever their spelling or encoding.
        for q in ("auth=QaA1", "refresh_token=QaR2", "session_token=QaS3", "X-Amz-Signature=QaZ4", "Api-Key=QaK5",
                  "client%5Fsecret=QaC6", "SAMLResponse=QaM7", "id=1&access_token=QaT8", "jwt=QaJ9", "pass=QaP10"):
            with self.subTest(q=q), self.assertRaises(I.IndicatorError) as cm:
                norm("url", f"https://cdn.example.com/x?{q}", "full_url")
            self.assertEqual(cm.exception.code, "sensitive_url")

    def test_full_url_secret_names_matched_per_token(self):
        """QA-48: secret words are matched on name tokens, so ordinary names are only dropped, never refused."""
        for q in ("sessionToken=QaT1", "accessToken=QaT2", "PHPSESSID=QaT3", "jsessionid=QaT4", "apikey=QaT5",
                  "%74oken=QaT6", "AWSAccessKeyId=QaT7", "X-Goog-Credential=QaT8", "sig=QaT9", "user=QaT10", "email=QaT11",
                  "auth_code=QaT12", "csrfToken=QaT13", "token2=QaT14"):
            with self.subTest(q=q), self.assertRaises(I.IndicatorError) as cm:
                norm("url", f"https://cdn.example.com/x?{q}", "full_url")
            self.assertEqual(cm.exception.code, "sensitive_url")
        for q in ("keyword=malware", "side=left", "codec=h264", "assessment=1", "design=2", "gmail_ref=x", "author=a",
                  "passage=3", "monkey=4"):
            with self.subTest(q=q):
                self.assertEqual(norm("url", f"https://cdn.example.com/x?{q}&id=1", "full_url")["value"],
                                 "https://cdn.example.com/x?id=1")

    def test_full_url_path_parameters_dropped(self):
        """QA-47: ``;name=value`` path parameters (session ids) never reach a provider."""
        for url, want in (("https://cdn.example.com/app/login.jsp;jsessionid=QaSess01", "https://cdn.example.com/app/login.jsp"),
                          ("https://cdn.example.com/dl;sid=QaSid02/p.exe;v=1?id=7", "https://cdn.example.com/dl/p.exe?id=7"),
                          ("https://cdn.example.com/;x=1", "https://cdn.example.com/")):
            with self.subTest(url=url):
                self.assertEqual(norm("url", url, "full_url")["value"], want)


class SanitizeTests(unittest.TestCase):
    def test_clean(self):
        s = clean("a\x00b\u202ec\n\n d http://evil.example.net/x javascript:alert(1)", 500)
        self.assertNotIn("\x00", s)
        self.assertNotIn("\u202e", s)
        self.assertNotIn("http://", s)
        self.assertIn("hxxp://evil.example.net/x", s)
        self.assertIn("javascript[:]", s)
        self.assertEqual(len(clean("x" * 5000, 100)), 100)

    def test_clean_strips_html_and_markdown_links(self):
        hostile = ("<script>alert(1)</script> <img src=x onerror=alert(2)> \"><svg onload=alert(5)> <!-- c --> "
                   "[click](javascript:alert(4)) ![pix](https://evil.example/p.png) <https://evil.example/auto> "
                   "a < b > c [ref]: hxxp://x [.](y) javascript:(z) <<script>script>")
        s = clean(hostile, 2000)
        self.assertNotRegex(s, r"[<>]")
        self.assertNotRegex(s, r"(?i)\bon(error|load)\s*=")
        self.assertNotRegex(s, r"\]\s*[(:]")
        self.assertNotRegex(s, r"!?\[[^\]]*\]\([^)]*\)")
        self.assertIn("alert(1)", s)  # text content stays readable, parentheses included
        self.assertIn("\uff3bclick\uff3d(javascript[:]alert(4))", s)
        self.assertEqual(clean(s, 2000), s)  # idempotent: re-sanitizing stored text is a no-op
        self.assertEqual(clean("Trojan.Win32 (generic) [.] x", 100), "Trojan.Win32 (generic) [.] x")

    def test_clean_keeps_non_tag_angle_text(self):
        """QA-49: ``<`` followed by a space never opens a tag, so the text is kept with fullwidth brackets."""
        self.assertEqual(clean("if size < max and flag > 0"), "if size \uff1c max and flag \uff1e 0")
        self.assertEqual(clean("< script>x"), "\uff1c script\uff1ex")
        self.assertEqual(clean("a <b>bold</b> c"), "a bold c")


class ParsingTests(unittest.TestCase):
    sha = {"type": "sha256", "value": SHA}
    ip = {"type": "ip", "value": PUBLIC}

    def test_virustotal_file(self):
        evil_name = "<script>alert(1)</script> http://evil.example.net/" + "n" * 3000
        r = VirusTotal().parse(self.sha, 200, {"data": {"id": SHA, "attributes": {
            "last_analysis_stats": {"malicious": 4, "suspicious": 1, "undetected": 50, "harmless": 0, "bogus": 9, "failure": "x"},
            "last_analysis_date": 1767225600, "meaningful_name": evil_name,
            "popular_threat_classification": {"suggested_threat_label": "trojan.fixture"}}}})
        self.assertEqual((r["status"], r["assessment"]), ("ok", "flagged"))
        self.assertEqual(r["summary"]["malicious"], 4)
        self.assertNotIn("bogus", r["summary"]["last_analysis_stats"])
        self.assertNotIn("failure", r["summary"]["last_analysis_stats"])
        self.assertLessEqual(len(r["summary"]["meaningful_name"]), 200)
        self.assertNotIn("http://", r["source"]["excerpt"])
        self.assertLessEqual(len(r["source"]["excerpt"]), EXCERPT_MAX)
        self.assertEqual(r["source"]["url"], f"https://www.virustotal.com/gui/file/{SHA}")
        self.assertEqual(r["source"]["published_at"], "2026-01-01T00:00:00.000Z")

    def test_virustotal_mismatch_and_garbage(self):
        r = VirusTotal().parse(self.sha, 200, {"data": {"id": "0" * 64, "attributes": {}}})
        self.assertEqual(r["error"]["code"], "response_mismatch")
        self.assertEqual(VirusTotal().parse(self.sha, 200, {"data": "nope"})["error"]["code"], "bad_response")
        self.assertIsNone(VirusTotal().parse(self.sha, 500, None))
        nf = VirusTotal().parse(self.sha, 404, None)
        self.assertEqual((nf["status"], nf["assessment"]), ("not_found", "unknown"))

    def test_malwarebazaar(self):
        mb = MalwareBazaar()
        ok = mb.parse(self.sha, 200, {"query_status": "ok", "data": [{"sha256_hash": SHA, "first_seen": "2025-01-02 03:04:05",
                                                                      "signature": "FixtureFamily", "tags": ["exe", "exe", "fixture"],
                                                                      "file_name": "invoice\u202eexe.pdf"}]})
        self.assertEqual((ok["status"], ok["assessment"]), ("ok", "flagged"))
        self.assertEqual(ok["summary"]["first_seen"], "2025-01-02T03:04:05.000Z")
        self.assertEqual(ok["summary"]["tags"], ["exe", "fixture"])
        self.assertNotIn("\u202e", ok["summary"]["reported_file_name"])
        self.assertEqual(ok["source"]["url"], f"https://bazaar.abuse.ch/sample/{SHA}/")
        self.assertEqual(mb.parse(self.sha, 200, {"query_status": "hash_not_found"})["status"], "not_found")
        self.assertEqual(mb.parse(self.sha, 200, {"query_status": "illegal_hash"})["error"]["code"], "provider_rejected_indicator")
        self.assertEqual(mb.parse(self.sha, 200, {"query_status": "unknown_auth_key"})["error"]["code"], "provider_auth_failed")
        self.assertEqual(mb.parse(self.sha, 200, {"query_status": "ok", "data": [{"sha256_hash": "f" * 64}]})["error"]["code"],
                         "response_mismatch")

    def test_urlhaus_host_never_links_listed_urls(self):
        host = {"type": "domain", "value": "sample-fixture.example.com"}
        r = URLhaus().parse(host, 200, {"query_status": "ok", "urlhaus_reference": "https://evil.example.net/phish/",
                                        "host": "sample-fixture.example.com", "firstseen": "2025-03-01 10:00:00 UTC", "url_count": "2",
                                        "urls": [{"url": "http://sample-fixture.example.com/a.exe", "url_status": "online",
                                                  "threat": "malware_download", "tags": ["fixture"]},
                                                 {"url": "https://sample-fixture.example.com/b.exe", "url_status": "offline"}]})
        self.assertEqual((r["status"], r["assessment"]), ("ok", "flagged"))
        self.assertEqual(r["source"]["url"], "https://urlhaus.abuse.ch/host/sample-fixture.example.com/")
        self.assertEqual(r["summary"]["sample_urls_defanged"][0], "hxxp://sample-fixture[.]example[.]com/a[.]exe")
        self.assertEqual(r["summary"]["online_count"], 1)
        self.assertEqual(URLhaus().parse(host, 200, {"query_status": "no_results"})["status"], "not_found")

    def test_abuseipdb_thresholds(self):
        a = AbuseIPDB()
        self.assertEqual(a.parse(self.ip, 200, {"data": {"ipAddress": PUBLIC, "abuseConfidenceScore": 0, "totalReports": 0}})["assessment"],
                         "not_flagged")
        self.assertEqual(a.parse(self.ip, 200, {"data": {"ipAddress": PUBLIC, "abuseConfidenceScore": 10, "totalReports": 2}})["assessment"],
                         "unknown")
        r = a.parse(self.ip, 200, {"data": {"ipAddress": PUBLIC, "abuseConfidenceScore": 80, "totalReports": 40}})
        self.assertEqual(r["assessment"], "flagged")
        self.assertIn("not proof of compromise", r["source"]["excerpt"])
        self.assertEqual(a.parse(self.ip, 422, None)["error"]["code"], "provider_rejected_indicator")

    def test_autoruns_local(self):
        cols = ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"]
        raw = {"status": "done", "finished": "2026-01-01T01:00:00", "table": {"columns": cols, "rows": [
            {"cells": ["FixtureRun", "Logon", "HKCU\\Run", "(Not verified) Fixture", "3|72", "C:\\f.exe", "f.exe", SHA.upper()]}]}}
        r = AutorunsVT().lookup(raw, self.sha, "2026-01-01T01:00:00.000Z")
        self.assertEqual((r["status"], r["assessment"]), ("ok", "flagged"))
        self.assertEqual((r["summary"]["vt_positives"], r["summary"]["vt_total"]), (3, 72))
        self.assertIsNone(r["source"]["url"])
        self.assertEqual(r["source"]["published_at"], "2026-01-01T01:00:00.000Z")
        self.assertEqual(AutorunsVT().lookup(None, self.sha, None)["status"], "unconfigured")
        self.assertEqual(AutorunsVT().lookup(raw, {"type": "sha256", "value": "0" * 64}, None)["status"], "not_found")

    def test_registry(self):
        self.assertEqual(sorted(ALL), ["abuseipdb", "autoruns_vt", "general_search", "malwarebazaar", "urlhaus", "virustotal"])


if __name__ == "__main__":
    unittest.main()
