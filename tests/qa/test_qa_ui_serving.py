"""QA (Agent 10, phase 2): how server.py serves the React UI (the page that carries the session token and renders
untrusted intel, sample, decompiler and model text). Real server.py on a temp dir (``LegacyServer``); loops never
started, no v1 attached, no network beyond loopback.
"""
import os
import re
import shutil
import tempfile
import unittest
from unittest import mock

from tests.support.legacy_server import LegacyServer


class DashboardPageTests(unittest.TestCase):
    def setUp(self):
        self.legacy = LegacyServer().__enter__()

    def tearDown(self):
        self.legacy.__exit__(None, None, None)

    def page(self, **kw):
        return self.legacy.request("GET", "/", token=False, **kw)

    def test_ok_page_is_html_uncached_and_refused_for_foreign_hosts(self):
        r = self.page()
        self.assertEqual(r.status, 200)
        self.assertTrue(r.header("Content-Type").startswith("text/html"))
        self.assertEqual(r.header("Cache-Control"), "no-store")
        self.assertIn(self.legacy.server.TOKEN.encode(), r.body)  # the token is in the page: its framing matters
        for host in ("evil.example", "evil.example:8765", "127.0.0.1.evil.example"):
            with self.subTest(host=host):
                self.assertEqual(self.page(host=host).status, 403)

    def test_ok_assets_route_refuses_traversal(self):
        for path in ("/assets/../server.py", "/assets/..%2f..%2fserver.py", "/assets/%2e%2e/%2e%2e/server.py", "/assets/..\\..\\server.py"):
            with self.subTest(path=path):
                r = self.legacy.request("GET", path, token=False)
                self.assertEqual(r.status, 404, r.body[:200])
                self.assertNotIn(b"def do_GET", r.body)

    def test_finding_dashboard_page_can_be_framed_and_has_no_csp(self):
        """QA-38: ``GET /`` (server.py ``H.do_GET`` → ``_send``) sends the token-bearing dashboard with no
        ``Content-Security-Policy`` and no ``X-Frame-Options``. Expected: the page refuses framing
        (``frame-ancestors 'none'`` and/or ``X-Frame-Options: DENY``) and carries a CSP that forbids inline/remote script
        and plugins (``script-src 'self'``, ``object-src 'none'``, ``base-uri 'none'``). Actual: neither header, so any
        website the user visits can load the dashboard in an invisible frame (its Host is 127.0.0.1) and clickjack the
        approval dialogs; and an injection bug in rendering untrusted text would have no second line of defence."""
        r = self.page()
        csp = (r.header("Content-Security-Policy") or "").lower()
        xfo = (r.header("X-Frame-Options") or "").upper()
        self.assertTrue("frame-ancestors 'none'" in csp or xfo == "DENY", r.headers)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("base-uri 'none'", csp)

    def test_ok_built_page_gets_strict_script_policy_and_legacy_page_keeps_framing_protection(self):
        """Phase 3 (QA-38 fix, ``server.py`` ``page_headers``): a built React page (no inline script) gets
        ``script-src 'self'`` with no ``'unsafe-inline'``; the legacy single-file fallback (inline script) gets
        ``'unsafe-inline'`` for scripts but the same anti-framing, plugin and base-uri rules. Assets carry nosniff."""
        tmp = tempfile.mkdtemp(prefix="sentinel-qa-dist-")
        try:
            os.makedirs(os.path.join(tmp, "ui", "dist", "assets"))
            with open(os.path.join(tmp, "ui", "dist", "index.html"), "w", encoding="utf-8") as f:
                f.write('<!doctype html><meta name="sentinel-token" content="__TOKEN__">'
                        '<script type="module" crossorigin src="/assets/index-qa.js"></script><div id="root"></div>')
            with open(os.path.join(tmp, "ui", "dist", "assets", "index-qa.js"), "w", encoding="utf-8") as f:
                f.write("export {}\n")
            with mock.patch.object(self.legacy.server, "ROOT", tmp):
                built = self.page()
                asset = self.legacy.request("GET", "/assets/index-qa.js", token=False)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        # Lead isolation fix: the legacy fallback is served from a root without ui/dist, whatever this tree contains.
        legacy_root = tempfile.mkdtemp(prefix="sentinel-qa-legacy-")
        self.addCleanup(shutil.rmtree, legacy_root, True)
        shutil.copy(os.path.join(self.legacy.server.ROOT, "index.html"), legacy_root)
        with mock.patch.object(self.legacy.server, "ROOT", legacy_root):
            legacy = self.page()
        self.assertIn(b"<script>", legacy.body)
        self.assertFalse(re.search(rb"<script(?![^>]*\ssrc=)[^>]*>", built.body))
        built_csp, legacy_csp = built.header("Content-Security-Policy"), legacy.header("Content-Security-Policy")
        self.assertIn("script-src 'self';", built_csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", built_csp)
        self.assertIn("script-src 'self' 'unsafe-inline'", legacy_csp)
        for r, csp in ((built, built_csp), (legacy, legacy_csp)):
            for directive in ("frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "connect-src 'self'", "form-action 'none'"):
                self.assertIn(directive, csp)
            self.assertEqual(r.header("X-Frame-Options"), "DENY")
            self.assertEqual(r.header("X-Content-Type-Options"), "nosniff")
        self.assertEqual(asset.status, 200)
        self.assertEqual(asset.header("X-Content-Type-Options"), "nosniff")


if __name__ == "__main__":
    unittest.main()
