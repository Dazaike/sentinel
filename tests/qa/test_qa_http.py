"""QA (Agent 10): /api/v1 HTTP boundary audit on the full production package set.

Every request goes to an in-process 127.0.0.1 test server (``AppEnv``) with fake outbound seams. ``test_ok_*`` tests
document verified behaviour; ``test_finding_*`` tests assert the secure/contract behaviour and fail while the finding
is open (see SENTINEL_QA_SECURITY_REPORT.md).
"""
import json
import re
import socket
import threading
import time
import unittest
from urllib.parse import quote

from sentinel.app import DEFAULT_PACKAGES
from sentinel.foundation.jobs import JobType
from tests.support import AppEnv, FakeResolver, FakeTransport
from tests.support.http import raw_request

RID = re.compile(r"^req_[0-9a-f]{16}$")


def _wait_cancel(job):
    while True:
        job.check()
        time.sleep(0.02)


def fill(path):
    return path.replace("/api/v1", "", 1) and re.sub(r":[A-Za-z_]+", "qa_missing_0001", path[len("/api/v1"):])


class _Env(unittest.TestCase):
    """One full production app for the whole class (fast); outbound seams are fakes that fail if used."""

    config = {}

    @classmethod
    def setUpClass(cls):
        cls.transport = FakeTransport([])
        cls.env = AppEnv(packages=DEFAULT_PACKAGES, resolver=FakeResolver({}), transport=cls.transport, **cls.config)
        cls.env.__enter__()
        cls.c = cls.env.client
        cls.port = cls.c.port
        cls.token = cls.env.token
        bad = [p for p in cls.env.ctx.packages if not p["ok"]]
        assert not bad, bad

    @classmethod
    def tearDownClass(cls):
        cls.env.__exit__(None, None, None)

    def assertEnvelope(self, r, code=None, status=None):
        self.assertTrue(RID.match(r.header("X-Request-Id") or ""), f"missing/odd X-Request-Id: {r.headers}")
        body = r.json()
        self.assertIsInstance(body, dict, r.body)
        err = body.get("error")
        self.assertIsInstance(err, dict, f"not an error envelope: {r.body[:300]!r}")
        self.assertTrue(re.fullmatch(r"[a-z][a-z0-9_]*", err.get("code") or ""), err)
        self.assertIsInstance(err.get("message"), str)
        self.assertEqual(err.get("request_id"), r.header("X-Request-Id"))
        if code:
            self.assertEqual(err["code"], code, r.body)
        if status:
            self.assertEqual(r.status, status, r.body)


class HostOriginTests(_Env):
    def test_ok_dns_rebinding_style_hosts_rejected(self):
        p = self.port
        hosts = ["127.0.0.1", "localhost", f"127.0.0.1:{p}.", f"localhost.:{p}", f"evil.example:{p}",
                 f"127.0.0.1:{p}@evil.example", f"evil.example@127.0.0.1:{p}", f"127.1:{p}", f"0x7f000001:{p}",
                 f"2130706433:{p}", f"[::1]:{p}", f"127.0.0.1:{p + 1}", "", f"127.0.0.1.nip.io:{p}",
                 f"localhost:{p}/evil", f"127.0.0.1:0{p}"]
        for h in hosts:
            with self.subTest(host=h):
                r = self.c.get("/health", host=h)
                self.assertEnvelope(r, "bad_host", 403)

    def test_ok_loopback_hosts_accepted_case_insensitive(self):
        for h in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"LOCALHOST:{self.port}"):
            self.assertEqual(self.c.get("/health", host=h).status, 200, h)

    def test_ok_foreign_origins_and_cross_site_rejected(self):
        p = self.port
        for origin in ("null", "http://evil.example", f"http://127.0.0.1:{p}.evil.example", f"https://127.0.0.1:{p}",
                       f"http://127.0.0.1:{p + 1}", "file://", f"http://[::1]:{p}", f"http://127.0.0.1:{p}@evil.example"):
            with self.subTest(origin=origin):
                self.assertEnvelope(self.c.get("/health", headers={"Origin": origin}), "forbidden_origin", 403)
                self.assertEnvelope(self.c.post("/settings", {"key": "network.outbound_enabled", "value": True},
                                                headers={"Origin": origin}), "forbidden_origin", 403)
        r = self.c.get("/health", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEnvelope(r, "forbidden_origin", 403)
        self.assertEqual(self.c.get("/health", headers={"Origin": f"http://localhost:{p}", "Sec-Fetch-Site": "same-origin"}).status, 200)
        self.assertFalse(self.env.ctx.settings.get("network.outbound_enabled"))

    def test_ok_simple_request_csrf_content_types_rejected(self):
        for ctype in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x",
                      "application/json-patch+json", "application/jsonx", ""):
            with self.subTest(ctype=ctype):
                r = self.c.request("POST", "/settings", raw_body=b'{"key":"network.outbound_enabled","value":true}',
                                   headers={"Content-Type": ctype})
                self.assertEnvelope(r, "unsupported_media_type", 415)
        self.assertFalse(self.env.ctx.settings.get("network.outbound_enabled"))


class AuthTests(_Env):
    def test_ok_header_auth_variants(self):
        t = self.token
        self.assertEqual(self.c.get("/health", auth=False, headers={"Authorization": f"Bearer {t}"}).status, 200)
        self.assertEqual(self.c.get("/health", auth=False, headers={"Authorization": f"bearer {t}"}).status, 200)
        for h in ({"X-Token": t[:-1]}, {"X-Token": t + "0"}, {"X-Token": t.upper()}, {"Authorization": f"Basic {t}"},
                  {"Authorization": t}, {"Authorization": "Bearer "}, {"X-Token": ""}, {"X-Token": "é" * 32},
                  {"Cookie": f"token={t}"}, {"X-Token": f" {t}x"}):
            with self.subTest(h=h):
                self.assertEnvelope(self.c.get("/health", auth=False, headers=h), "unauthorized", 401)

    def test_ok_unknown_routes_require_auth_before_404(self):
        self.assertEnvelope(self.c.get("/nope/nothing", auth=False), "unauthorized", 401)
        self.assertEnvelope(self.c.get("/nope/nothing"), "not_found", 404)

    def test_ok_token_in_url_rejected(self):
        t = self.token
        for q in (f"?token={t}", f"?Access_Token={t}", f"?x-token={t}", f"?X_TOKEN={t}", f"?authorization=Bearer%20{t}",
                  f"?auth_token=x", f"?q={t}", f"?bearer={t}", "?token"):
            with self.subTest(q=q):
                self.assertEnvelope(self.c.get("/jobs" + q), "token_in_url", 401)
        self.assertEnvelope(self.c.get(f"/jobs/{t}"), "token_in_url", 401)

    def test_finding_percent_encoded_token_in_url_not_detected(self):
        """QA-HTTP: the token-in-URL guard compares the raw (undecoded) URL only.
        Expected: a URL carrying the session token in percent-encoded form is rejected with 401 token_in_url (the
        guard exists so the token never lands in history/logs/Referer). Actual: 200 (the request succeeds via the
        header and the encoded token is accepted in the URL)."""
        enc = "".join(f"%{b:02x}" for b in self.token.encode())
        r = self.c.get(f"/jobs?q={enc}")
        self.assertEnvelope(r, "token_in_url", 401)


class BodyTests(_Env):
    def test_ok_body_limits_and_framing(self):
        p = "/investigations"
        r = self.c.request("POST", p, raw_body=b"{}", headers={"Transfer-Encoding": "chunked"})
        self.assertEqual(r.status, 411)
        for cl in ("-1", "+2", "1e3", "0x10", "2 2"):
            with self.subTest(cl=cl):
                # send the header ourselves (raw_request would add a correct one)
                r = _raw_cl(self.port, self.token, p, cl, b"{}")
                self.assertIn(r[0], (400, 411), r)
        r = self.c.request("POST", p, raw_body=b"x" * (64 * 1024 + 1))
        self.assertEnvelope(r, "payload_too_large", 413)
        for raw, code in ((b"[]", "validation_failed"), (b'"x"', "validation_failed"), (b"{\"a\": NaN}", "invalid_json"),
                          (b"\xff\xfe{}", "invalid_json"), (b"{", "invalid_json"), (b"\xef\xbb\xbf{}", "invalid_json")):
            with self.subTest(raw=raw):
                self.assertEnvelope(self.c.request("POST", p, raw_body=raw), code)

    def test_finding_deeply_nested_json_is_500(self):
        """QA-HTTP: nesting ~20k levels deep fits in 64 KiB; CPython's json raises RecursionError (not ValueError).
        Expected: 400 invalid_json (or 422). Actual: generic 500 internal (logged as an unhandled exception)."""
        for raw in (b"[" * 20000 + b"]" * 20000, b'{"a":' * 10000 + b"1" + b"}" * 10000):
            r = self.c.request("POST", "/investigations", raw_body=raw)
            self.assertIn(r.status, (400, 422), r.body)
            self.assertEnvelope(r)

    def test_ok_path_params_and_pagination_bounds(self):
        for path in ("/jobs/" + "a" * 161, "/jobs/..%2f..%2fx", "/jobs/%00", "/jobs/a%20b", "/jobs/ü"):
            with self.subTest(path=path):
                r = self.c.get(quote(path, safe="/%"))
                self.assertIn(r.status, (404,), r.body)
                self.assertEnvelope(r)
        for q in ("limit=0", "limit=201", "limit=-1", "limit=abc", "limit=1.5", "limit=%205", "offset=-1",
                  "limit=9999999999", "offset=99999999999"):
            with self.subTest(q=q):
                self.assertEnvelope(self.c.get("/jobs?" + q), "validation_failed", 422)
        r = self.c.get("/jobs?limit=200&offset=999999999")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json()["page"]["limit"], 200)
        self.assertEnvelope(self.c.get("/jobs?offset=1000000000"), "validation_failed", 422)  # 10 digits refused


def _raw_cl(port, token, path, cl, body):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        head = (f"POST /api/v1{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Token: {token}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n").encode()
        s.sendall(head + body)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    status = int(data.split(b" ", 2)[1])
    return status, data


class RouteFuzzTests(_Env):
    """Every registered route, with nonexistent ids and hostile query/body values: never a 500, always an envelope."""

    QUERIES = ["limit=abc", "offset=-5", "limit=500", "after=abc", "after=-1", "q=" + "A" * 4000, "kind=..%2f..",
               "depth=99999999", "format=html", "state=bogus", "sha256=ZZ", "status=%00", "type=%3Cscript%3E"]
    BODIES = [{}, {"x": "\u0000"}, {"approval_id": "apv_" + "0" * 28}, {"id": ["a"], "limit": -1},
              {"path": "C:\\Windows\\System32\\notepad.exe\u0000.txt"}, {"approval_id": 5, "confirm": "true"}]

    def test_ok_get_routes_never_500(self):
        problems = []
        for r in self.env.app.router.routes():
            if r["method"] != "GET":
                continue
            path = fill(r["path"])
            for q in [""] + self.QUERIES:
                rep = self.c.get(path + ("?" + q if q else ""), headers={"Accept": "application/json"})
                if rep.status >= 500 and rep.status != 503:
                    problems.append((r["path"], q, rep.status, rep.body[:200]))
                if not RID.match(rep.header("X-Request-Id") or ""):
                    problems.append((r["path"], q, "no request id"))
                if rep.status >= 400:
                    err = (rep.json() or {}).get("error") or {}
                    if err.get("request_id") != rep.header("X-Request-Id") or not err.get("code"):
                        problems.append((r["path"], q, "bad envelope", rep.body[:200]))
                elif "page" in (rep.json() or {}):
                    pg = rep.json()["page"]
                    if not isinstance(pg.get("limit"), int) or pg["limit"] > 500:
                        problems.append((r["path"], q, "page limit", pg))
        self.assertEqual(problems, [])

    def test_ok_post_routes_never_500(self):
        problems = []
        for r in self.env.app.router.routes():
            if r["method"] != "POST":
                continue
            path = fill(r["path"])
            for b in self.BODIES:
                rep = self.c.post(path, b)
                if rep.status >= 500 and rep.status != 503:
                    problems.append((r["path"], b, rep.status, rep.body[:200]))
                if rep.status >= 400:
                    err = (rep.json() or {}).get("error") or {}
                    if err.get("request_id") != rep.header("X-Request-Id") or not err.get("code"):
                        problems.append((r["path"], b, "bad envelope", rep.body[:200]))
        self.assertEqual(problems, [])
        self.assertEqual(self.transport.sent, [])
        self.assertFalse(self.env.ctx.settings.get("network.outbound_enabled"))

    def test_ok_request_ids_unique(self):
        ids = {self.c.get("/health").header("X-Request-Id") for _ in range(50)}
        self.assertEqual(len(ids), 50)


class SSETests(_Env):
    config = {"sse_max_streams": 2, "sse_max_lifetime_s": 1.5, "sse_heartbeat_s": 0.2}

    def _job(self):
        jobs = self.env.ctx.jobs
        try:
            jobs.register(JobType("qa.wait", run=_wait_cancel, pool="light", timeout_s=60))
        except Exception:  # noqa: BLE001 - already registered by another test in this class
            pass
        return jobs.submit("qa.wait")[0]["id"]

    def _open(self, jid, headers):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        hdr = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        s.sendall((f"GET /api/v1/jobs/{jid}/events HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                   f"Accept: text/event-stream\r\n{hdr}\r\n").encode())
        return s

    @staticmethod
    def _read_until(s, marker, timeout=5):
        s.settimeout(timeout)
        data = b""
        end = time.monotonic() + timeout
        while marker not in data and time.monotonic() < end:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        return data

    def test_ok_sse_auth_limits_lifetime(self):
        jid = self._job()
        try:
            r = self.c.get(f"/jobs/{jid}/events", auth=False, headers={"Accept": "text/event-stream"})
            self.assertEnvelope(r, "unauthorized", 401)
            r = self.c.get(f"/jobs/{jid}/events?token={self.token}", auth=False, headers={"Accept": "text/event-stream"})
            self.assertEnvelope(r, "token_in_url", 401)
            r = self.c.get(f"/jobs/{jid}/events", headers={"Accept": "text/event-stream", "Origin": "http://evil.example"})
            self.assertEnvelope(r, "forbidden_origin", 403)
            a = self._open(jid, {"X-Token": self.token})
            b = self._open(jid, {"Authorization": f"Bearer {self.token}"})
            try:
                ha, hb = self._read_until(a, b"retry:"), self._read_until(b, b"retry:")
                self.assertIn(b"200", ha.split(b"\r\n")[0])
                self.assertIn(b"text/event-stream", ha)
                self.assertRegex(ha.decode("latin-1"), r"X-Request-Id: req_[0-9a-f]{16}")
                self.assertIn(b"200", hb.split(b"\r\n")[0])
                r = self.c.get(f"/jobs/{jid}/events", headers={"Accept": "text/event-stream"})
                self.assertEnvelope(r, "rate_limited", 429)
                rest = self._read_until(a, b"event: reconnect", timeout=6)
                self.assertIn(b"event: reconnect", rest)  # max lifetime enforced
            finally:
                a.close()
                b.close()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:  # slots are released after the streams end
                c = self._open(jid, {"X-Token": self.token})
                head = self._read_until(c, b"\r\n\r\n", timeout=2)
                c.close()
                if b" 200 " in head.split(b"\r\n")[0]:
                    break
                time.sleep(0.2)
            else:
                self.fail("SSE slots were not released")
        finally:
            self.env.ctx.jobs.cancel(jid)


if __name__ == "__main__":
    unittest.main()
