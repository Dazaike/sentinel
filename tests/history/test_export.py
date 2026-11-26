"""Report export: injected payloads stay inert, no external resources, redaction by default, raw data only with approval."""
import json
import os
import re
import unittest
from html.parser import HTMLParser

from sentinel.history.export import CSP, build_report, md, render
from tests.history.helpers import approve, feed, history_env, proc
from tests.support import FakeResolver, FakeTransport

ALLOWED_TAGS = {"html", "head", "meta", "title", "style", "body", "h1", "h2", "h3", "table", "thead", "tbody", "tr", "th", "td",
                "ul", "li", "pre"}
ALLOWED_ATTRS = {("html", "lang"), ("meta", "charset"), ("meta", "http-equiv"), ("meta", "content"), ("meta", "name"),
                 ("li", "class")}


class TagCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs))

    def data_in(self, tag):
        return sum(1 for t, _ in self.tags if t == tag)



USER = os.environ.get("USERNAME") or "fixtureuser"
PAYLOADS = ["<script>alert(1)</script>", "javascript:alert(2)", "[click](javascript:alert(3))", "![x](http://evil.example/x.png)",
            "<img src=x onerror=alert(4)>", "</td></tr></table><iframe src=//evil.example>", "<https://evil.example/auto>",
            "`code` ```fence``` | pipe | ** _em_ #head", "\"><svg onload=alert(5)>"]


def hostile_proc():
    return proc(name=PAYLOADS[0] + ".exe", path=fr"C:\Users\{USER}\AppData\{PAYLOADS[3]}\x.exe",
                cmd=" ".join(PAYLOADS) + " --password=hunter2", title=PAYLOADS[1])


class ExportTests(unittest.TestCase):
    def _setup(self, env):
        env.legacy.live["procs"] = [hostile_proc()]
        feed(env, [hostile_proc()])
        inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}, "notes": PAYLOADS[2] + PAYLOADS[4]})
        self.assertEqual(inv.status, 201, inv.body)
        inv = inv.json()["id"]
        env.ctx.evidence.add(kind="ai.interpretation", source="sentinel.ai", trust_class="model_interpretation", investigation_id=inv,
                             observed_at="2026-01-01T00:00:05.000Z",
                             data={"verdict": PAYLOADS[5], "confidence": "low", "summary": PAYLOADS[6], "model": PAYLOADS[8]})
        env.client.post("/fp-reviews", {"investigation_id": inv, "decision": "needs_more_info", "note": PAYLOADS[7] + PAYLOADS[0]})
        return inv

    def test_html_is_inert(self):
        transport, resolver = FakeTransport(), FakeResolver({})
        with history_env(transport=transport, resolver=resolver) as env:
            inv = self._setup(env)
            r = env.client.post(f"/investigations/{inv}/export", {"format": "html"})
            self.assertEqual(r.status, 200, r.body)
            out = r.json()
            self.assertEqual(out["media_type"], "text/html; charset=utf-8")
            self.assertTrue(out["filename"].endswith(".html"))
            self.assertTrue(out["redacted"])
            doc = out["content"]
            parser = TagCollector()
            parser.feed(doc)
            self.assertTrue({t for t, _ in parser.tags} <= ALLOWED_TAGS, parser.tags)
            for tag, attrs in parser.tags:
                for name, _ in attrs:
                    self.assertIn((tag, name), ALLOWED_ATTRS, (tag, name))
            self.assertEqual(parser.data_in("style"), 1)  # the single hashed stylesheet
            self.assertNotIn("<script", doc.lower())
            self.assertNotIn("url(", doc.lower())
            self.assertIn(f"content=\"{CSP}\"", doc.replace("&#x27;", "'"))
            self.assertIn("default-src 'none'", CSP)
            self.assertIn("script-src 'none'", CSP)
            self.assertIn("&lt;script&gt;", doc)  # payload present, escaped as text
            self.assertNotIn("hunter2", doc)
            if len(USER) >= 2:
                self.assertNotIn(USER, doc)
            self.assertEqual(transport.sent, [])
            self.assertEqual(resolver.calls, [])

    def test_markdown_and_json_are_inert(self):
        with history_env() as env:
            inv = self._setup(env)
            mdoc = env.client.post(f"/investigations/{inv}/export", {"format": "md"}).json()["content"]
            self.assertIsNone(re.search(r"(?<!\\)<[A-Za-z/!?]", mdoc), "unescaped HTML in markdown")
            self.assertIsNone(re.search(r"(?<!\\)\[[^\]]*(?<!\\)\]\(", mdoc), "unescaped markdown link")
            self.assertIsNone(re.search(r"(?<!\\)!(?<!\\)\[", mdoc), "unescaped markdown image")
            self.assertIsNone(re.search(r"(?<!\\)<https?:", mdoc), "unescaped autolink")
            self.assertNotIn("](javascript", mdoc)
            self.assertIn(r"\[click\]\(javascript\:alert\(3\)\)", mdoc)
            jdoc = env.client.post(f"/investigations/{inv}/export", {"format": "json"}).json()["content"]
            self.assertNotIn("<", jdoc)
            self.assertNotIn(">", jdoc)
            data = json.loads(jdoc)
            self.assertFalse(data["include_raw"])
            self.assertTrue(all("data" not in e for e in data["evidence"]))
            self.assertTrue(data["sources"])
            self.assertTrue(data["limitations"])
            self.assertNotIn("hunter2", jdoc)

    def test_md_escape_unit(self):
        self.assertEqual(md("[a](b)"), r"\[a\]\(b\)")
        self.assertEqual(md("line1\nline2"), "line1 line2")
        self.assertEqual(md("<b>"), r"\<b\>")

    def test_bidi_controls_stripped_in_every_format(self):
        bidi = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
        with history_env() as env:
            p = proc(name="invoice\u202efdp.exe", path="C:\\Fixtures\\invoice\u202efdp.exe", title="t" + bidi)
            env.legacy.live["procs"] = [p]
            feed(env, [p])
            inv = env.client.post("/investigations", {"target": {"type": "process", "pid": 4242}, "notes": "n" + bidi}).json()["id"]
            env.client.post("/fp-reviews", {"investigation_id": inv, "decision": "needs_more_info", "note": "r\u2067x\u2069"})
            for fmt in ("md", "html", "json"):
                doc = env.client.post(f"/investigations/{inv}/export", {"format": fmt}).json()["content"]
                self.assertFalse(set(doc) & set(bidi), fmt)
                self.assertIn("invoicefdp", doc.replace("\\", ""), fmt)
            raw = render(build_report(env.ctx, inv, include_raw=True), "json")
            self.assertFalse(set(raw) & set(bidi))
            json.loads(raw)

    def test_raw_requires_approval(self):
        with history_env() as env:
            inv = self._setup(env)
            r = env.client.post(f"/investigations/{inv}/export", {"format": "json", "include_raw": True})
            self.assertEqual(r.status, 403)
            self.assertEqual(r.json()["error"]["code"], "approval_required")
            apv = approve(env, "history.export_raw", {"investigation_id": inv}, {"format": "html"})
            r = env.client.post(f"/investigations/{inv}/export", {"format": "json", "include_raw": True, "approval_id": apv})
            self.assertEqual(r.status, 403)  # approved for html only
            self.assertEqual(r.json()["error"]["details"]["reason"], "changed")
            apv = approve(env, "history.export_raw", {"investigation_id": inv}, {"format": "json"})
            # evidence added after approval invalidates it (bound to the evidence bundle digest)
            env.ctx.evidence.add(kind="history.correlation", source="sentinel.history", trust_class="machine_observation",
                                 investigation_id=inv, data={"x": 1})
            r = env.client.post(f"/investigations/{inv}/export", {"format": "json", "include_raw": True, "approval_id": apv})
            self.assertEqual(r.status, 403)
            apv = approve(env, "history.export_raw", {"investigation_id": inv}, {"format": "html"})
            r = env.client.post(f"/investigations/{inv}/export", {"format": "html", "include_raw": True, "approval_id": apv})
            self.assertEqual(r.status, 200, r.body)
            doc = r.json()["content"]
            self.assertIn("hunter2", doc)  # raw: unredacted, by explicit approved choice
            self.assertNotIn("<script", doc.lower())
            self.assertFalse(r.json()["redacted"])
            r = env.client.post(f"/investigations/{inv}/export", {"format": "html", "include_raw": True, "approval_id": apv})
            self.assertEqual(r.json()["error"]["details"]["reason"], "consumed")
            raw_md = render(build_report(env.ctx, inv, include_raw=True), "md")
            blocks = re.findall(r"^(`{3,})text\n(.*?)\n\1$", raw_md, re.M | re.S)
            self.assertTrue(blocks)
            for fence, body in blocks:
                self.assertNotIn(fence, body)  # a fence is always longer than any backtick run inside
            self.assertTrue(any(len(f) > 3 for f, _ in blocks))
            exports = env.ctx.db.query("SELECT include_raw, approval_id FROM hist_export WHERE include_raw = 1")
            self.assertEqual(len(exports), 1)

    def test_unknown_investigation(self):
        with history_env() as env:
            self.assertEqual(env.client.post("/investigations/inv_missing/export", {"format": "md"}).status, 404)
            self.assertEqual(env.client.post("/investigations/inv_missing/export", {"format": "pdf"}).status, 422)


if __name__ == "__main__":
    unittest.main()
