"""QA (Agent 10, phase 3): re-verification of the foundation + server.py fixes for QA-02, QA-03, QA-04 (redaction part),
QA-10, QA-11, QA-12, QA-13, QA-14, QA-16, QA-17, QA-19, QA-20, QA-21 (outbound/jobs part), QA-22, QA-23, QA-28
(investigations part) and QA-38.

The phase-1 ``test_finding_*`` tests for these ids (tests/qa/test_qa_*.py) now pass; this file adds regression probes
around the fixes: redaction over-matching (ordinary evidence destroyed) and under-matching (variants of the fixed forms),
the job lock retry/reaper, token-in-URL encodings, deep nesting, redirect origin comparison, site-local IPv6, header
hygiene, backup pruning and the dashboard CSP against the pages it is sent with.

``test_ok_*``: verified behaviour (must pass). ``test_finding_*``: assert the correct behaviour of a NEW problem and fail
while it is open. All fixtures are synthetic; outbound seams are fakes; nothing touches the network.
"""
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

import sentinel.ai as ai
from sentinel.app import DEFAULT_PACKAGES
from sentinel.foundation import jobs as jobs_mod
from sentinel.foundation.db import Database
from sentinel.foundation.errors import ApiError
from sentinel.foundation.jobs import JobType
from sentinel.foundation.outbound import address_problem
from sentinel.foundation.redaction import Redactor
from tests.qa.test_qa_outbound import PUBLIC, PUBLIC2, FakeProtector
from tests.support import AppEnv, FakeResolver, FakeTransport
from tests.support.legacy_server import LegacyServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RID = re.compile(r"^req_[0-9a-f]{16}$")


def red(s):
    return Redactor().text(s)[0]


# ---------------------------------------------------------------- redaction (QA-03, QA-04, QA-22, QA-23)

class RedactionFixTests(unittest.TestCase):
    def assertGone(self, text, secret):
        out = red(text)
        self.assertNotIn(secret, out, f"{text!r} -> {out!r}")

    def test_ok_qa03_fixed_cli_forms_and_their_variants_redacted(self):
        cases = [("curl -u bob:QAPASS1 https://x.test/", "QAPASS1"), ("curl --user=bob:QAPASS2 x", "QAPASS2"),
                 ("curl -u 'bob:QA PASS3' x", "QA PASS3"), ("curl --proxy-user bob:QAPASS4 x", "QAPASS4"),
                 ("gpg --passphrase=QAPASS5 -d f", "QAPASS5"), ('gpg --passphrase "QA PASS 6" -d f', "PASS 6"),
                 ("tool --password 'QA PASS7'", "PASS7"), ("TOOL --PASSWORD=QAPASS8", "QAPASS8"),
                 ("PASSWORD = 'QA PASS9'", "PASS9"), ("aws_secret_access_key=QAKEY10/abc+def", "QAKEY10"),
                 ("AWS_SECRET_ACCESS_KEY: QAKEY11", "QAKEY11"), ('aws_secret_access_key = "QA KEY12"', "KEY12"),
                 ("export AWS_SECRET_ACCESS_KEY=QAKEY13", "QAKEY13"), ("sshpass -p QAPASS14 ssh h", "QAPASS14"),
                 ("sshpass -p 'QA PASS15' ssh h", "PASS15"), ("SSHPASS.EXE -p QAPASS16 ssh h", "QAPASS16"),
                 ("psexec \\\\h -u bob -p QAPASS17 cmd", "QAPASS17"), ("PsExec64.exe -u a -p 'QA PASS18' cmd", "PASS18"),
                 ("mysql -u root -pQAPASS19 db", "QAPASS19"), ("7z x -pQAPASS20 a.7z", "QAPASS20"),
                 ('"password": "QAPASS21"', "QAPASS21"), ("Pwd=QAPASS22;Server=x", "QAPASS22"),
                 ("$env:API_KEY = \"QAKEY23\"", "QAKEY23"), ("Authorization: Bearer QATOKEN24abcdef", "QATOKEN24"),
                 ("X-Auth-Token: QATOKEN25", "QATOKEN25"), ("x-api-key: QAKEY26", "QAKEY26")]
        for text, secret in cases:
            with self.subTest(text=text):
                self.assertGone(text, secret)

    def test_ok_qa22_well_known_token_formats_redacted(self):
        for tok in ("xoxb-1234567890-QAabcdefgh", "AIzaSyQA34567890123456789012345678901", "sk_live_QAabcdefghij12",
                    "rk_test_QAabcdefghij12", "whsec_QAabcdefghijklmnopqrstu"):
            with self.subTest(tok=tok):
                self.assertGone(f"config: {tok} end", tok)

    def test_ok_qa23_account_arguments_and_private_ipv6_redacted(self):
        for text, secret in (("net use x: /user:qacarol pw", "qacarol"), ("runas /USER:CORP\\qacarol cmd", "qacarol"),
                             ('cmd /User:"qa carol" x', "qa carol"), ("tool -u:qacarol", "qacarol"), ("login=qacarol&x=1", "qacarol"),
                             ("USERNAME=qacarol", "qacarol"), ("--username qacarol", "qacarol")):
            with self.subTest(text=text):
                self.assertGone(text, secret)
        for ip in ("fd00::1", "FD12:3456::1", "fc00::5", "fd00:0:0:0:0:0:0:1", "fec0::1", "fe80::1%eth0", "::1",
                   "::ffff:192.168.1.5", "fd00::192.168.1.1"):
            for text in (f"peer {ip} ok", f"http://[{ip}]/x", f"[{ip}]:443", f"addr={ip},", f"{ip}/64"):
                with self.subTest(text=text):
                    out = red(text)
                    self.assertIn("<private-ip>", out, out)

    def test_ok_qa04_secret_query_params_redacted(self):
        for q in ("?token=QAV", "?Token=QAV", "?TOKEN=QAV", "&auth=QAV", "?refresh_token=QAV#f", "?session_token=QAV",
                  "&X-Amz-Signature=QAV", "&X-Amz-Credential=QAV", "?sig=QAV", "?code=QAV&state=1", "?api-key=QAV",
                  "?apiKey=QAV", "?client_secret=QAV", "?pass=QAV", "?jwt=QAV", "?otp=QAV"):
            with self.subTest(q=q):
                self.assertGone("https://h.test/p" + q, "QAV")

    def test_ok_redaction_keeps_ordinary_evidence(self):
        """No over-matching on the evidence forms named in the phase-3 brief (and other common analysis text)."""
        keep = ["C:\\Windows\\password_policy.exe", "password_policy.exe --help",
                "section .text .rdata .pdata .reloc UPX0 UPX1 .tls",
                "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "md5 d41d8cd98f00b204e9800998ecf8427e", "C:\\Users\\Public\\Documents\\x.exe",
                "C:\\Users\\Default\\NTUSER.DAT", "connect 2606:4700::1111", "dns 2001:4860:4860::8888", "mcast ff02::1",
                "public 8.8.8.8", "user: please check", "max_tokens: 2048", "input_tokens=5", "token count: 12",
                "netsh wlan show profile name=Home key=clear", "reg add HKLM\\Software /v Key /d 1",
                "registry key: HKCU\\Run", "svchost.exe -k netsvcs -p", "time 12:34:56", "mac 00:1A:2B:3C:4D:5E",
                "std::string::npos", "mimikatz sekurlsa::logonpasswords", "author: Microsoft", "authority=x", "monkey=1",
                "Session Manager", "keyboard layout", "MSVCRT.dll!_initterm KERNEL32.CreateFileW",
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", "curl -u bob https://x.test/"]
        for s in keep:
            with self.subTest(s=s):
                self.assertEqual(red(s), s)

    # -- new findings

    def test_finding_secret_flag_pattern_swallows_next_switch_and_url_authority(self):
        """NEW (low, Agent 1). sentinel/foundation/redaction.py:25 (flag pattern of ``_SECRETS``): any token that starts
        with ``-``/``/`` and *contains* pass/key/auth/token/secret is treated as a secret-taking flag, and with the
        ``\\s+`` separator the NEXT token is replaced, even when it is another switch. ``/`` is also accepted after ``:/``,
        so the authority of a dot-less URL is read as ``/<flag>:``. Expected: value-less switches and URLs keep the
        following evidence (``-WindowStyle Hidden``, ``/norestart``, ``:8080/realms/x``). Actual:
        ``Start-Process cmd -PassThru <redacted> Hidden``, ``msiexec /i a.msi /passive <redacted>``,
        ``http://keycloak:<redacted>`` (port and path gone), ``--authentication-method <redacted>`` ...
        This destroys IOC/behaviour evidence in cloud AI payloads, job logs and audit details (no secret involved).
        Fix: in the space-separated form do not take a value that itself starts with ``-``/``/``; require
        ``(?<![\\w:/-])`` before ``/``; match the flag word as a whole segment as the code comment says (``_FLAG_WORD``
        bounded by ``[-_]``/start/end) instead of anywhere in the flag name."""
        cases = {"Start-Process cmd -PassThru -WindowStyle Hidden": "-WindowStyle Hidden",
                 "msiexec /i pkg.msi /passive /norestart": "/norestart",
                 "beacon http://keycloak:8080/realms/x": "http://keycloak:8080/realms/x",
                 "beacon http://authserver:9000/login": "http://authserver:9000/login",
                 "tool --hotkey F12": "F12", "tool /keyword:invoice": "invoice"}
        lost = {s: red(s) for s, keep in cases.items() if keep not in red(s)}
        self.assertEqual(lost, {}, "ordinary evidence destroyed by the secret-flag pattern")

    def test_finding_curl_attached_user_password_not_redacted(self):
        """NEW (low, Agent 1; variant of QA-03). sentinel/foundation/redaction.py:35 (curl ``-u`` pattern) requires
        whitespace or ``=`` after ``-u``/``-U``. curl also accepts the attached short-option form ``-uuser:pass``
        (getopt style). Expected: ``curl -ubob:QAPASS`` -> password redacted. Actual: sent verbatim.
        Fix: allow an empty separator for ``-u``/``-U`` (``(?:\\s+|=)?``) when the value contains ``:``."""
        for text in ("curl -ubob:QAPASS1 https://x.test/", "curl.exe -Uproxyuser:QAPASS2 https://x.test/"):
            with self.subTest(text=text):
                self.assertNotIn("QAPASS", red(text))

    def test_finding_camelcase_secret_names_not_redacted_in_text_and_query(self):
        """NEW (low, Agent 1; variant of QA-03/QA-04). sentinel/foundation/redaction.py:18-21 (``_KV_WORD``,
        ``_QUERY_WORD``) only match secret words as ``_``/``.``/``-``-separated segments, so the camelCase spelling used
        by JSON/JS configs and many APIs passes (the dict-key check ``SECRET_KEY`` does catch ``accessToken``).
        Expected: ``accessToken=``, ``"refreshToken": "..."``, ``clientSecret=``, ``authToken:``, ``?sessionToken=``
        values redacted. Actual: all five values reach the cloud payload verbatim.
        Fix: add a case-sensitive camelCase boundary (``(?<=[a-z0-9])(?=[A-Z])``) as a segment separator, or match the
        words with ``(?i)[A-Za-z0-9]*?(token|secret|password|...)`` as SECRET_KEY effectively does."""
        for text in ("accessToken=QAV1abc", '{"refreshToken": "QAV2abc"}', "clientSecret=QAV3abc", "authToken: QAV4abc",
                     "https://h.test/cb?sessionToken=QAV5abc", "https://h.test/cb?accessToken=QAV6abc"):
            with self.subTest(text=text):
                self.assertNotRegex(red(text), r"QAV\d")

    def test_finding_windows_plaintext_credential_forms_not_redacted(self):
        """NEW (low, Agent 1). sentinel/foundation/redaction.py:23-41: common Windows command lines that carry a
        plaintext password positionally or under a short switch are not covered: PowerShell
        ``ConvertTo-SecureString "<pw>" -AsPlainText`` (also when it follows ``-Password``: only ``(ConvertTo-SecureString``
        is replaced and ``'<pw>'`` stays), ``net user <name> <pw> /add``, ``schtasks ... /rp <pw>``,
        ``sqlcmd -U sa -P <pw>``. Expected: the password redacted (contract: CLI secrets). Actual: verbatim.
        Fix: add patterns for ``ConvertTo-SecureString\\s+(-String\\s+)?<value>``, ``net user <name> <value>`` (value not
        starting with ``/``), ``/rp\\s+<value>``, and ``-P\\s+<value>`` for sqlcmd/osql/bcp."""
        for text in ('$p = ConvertTo-SecureString "QAPASS1" -AsPlainText -Force',
                     "New-LocalUser x -Password (ConvertTo-SecureString 'QAPASS2' -AsPlainText -Force)",
                     "net user qabob QAPASS3 /add", "schtasks /create /tn t /tr x /ru qabob /rp QAPASS4",
                     "sqlcmd -S db -U sa -P QAPASS5"):
            with self.subTest(text=text):
                self.assertNotIn("QAPASS", red(text))

    def test_finding_private_ip_before_sentence_period_not_redacted(self):
        """NEW (low, Agent 1). sentinel/foundation/redaction.py:65-66: ``_IPV4`` ends with ``(?![\\d.])`` and ``_IPV6``
        with ``(?![\\w:.])``, so an address followed by a full stop (end of a sentence in chat text, notes, model or
        intel prose) is not matched at all. Expected: ``beacon to 192.168.1.10.`` -> ``beacon to <private-ip>.``.
        Actual: unchanged (IPv4 pre-existing since the baseline; IPv6 new with the QA-23 fix).
        Fix: allow a trailing ``.`` that is not followed by a digit/hex (``(?!\\.?[\\d])`` / ``(?![\\w:]|\\.[0-9A-Fa-f])``)."""
        for text in ("beacon to 192.168.1.10.", "host 10.0.0.5. Next", "peer fd00::1. Next", "at fe80::1."):
            with self.subTest(text=text):
                self.assertIn("<private-ip>", red(text))


# ---------------------------------------------------------------- jobs (QA-02, QA-21 job part)

class JobLockFixTests(unittest.TestCase):
    def test_ok_qa02_reaper_persists_outcome_after_lock_outlasts_retry_budget(self):
        """The database stays locked longer than the retry budget: the worker hands the outcome to a reaper, cancel
        during the lock is a typed 503 ``db_busy`` with Retry-After, and after the lock is released the job lands
        ``completed`` with its result, with exactly one terminal state event (no double finish, no live job failed)."""
        with AppEnv() as env, mock.patch.object(jobs_mod, "REAP_INTERVAL_S", 0.2):
            db = env.ctx.db
            db.busy_timeout_ms = 100
            orig = db.retry_locked
            db.retry_locked = lambda fn, *a, budget_s=None, **kw: orig(fn, *a, budget_s=0.3, **kw)
            gate = threading.Event()
            env.ctx.jobs.register(JobType("qa.fix.gate", run=lambda job: gate.wait(10) and {"ok": 1}, pool="light", timeout_s=30))
            time.sleep(0.2)
            jid = env.ctx.jobs.submit("qa.fix.gate")[0]["id"]
            deadline = time.monotonic() + 5
            while env.ctx.jobs.get(jid)["state"] != "running" and time.monotonic() < deadline:
                time.sleep(0.02)
            ext = sqlite3.connect(db.path, isolation_level=None, timeout=5)
            try:
                ext.execute("BEGIN IMMEDIATE")
                gate.set()
                time.sleep(1.2)  # > retry budget: the reaper owns the outcome now
                self.assertEqual(env.ctx.jobs.get(jid)["state"], "running")
                during = env.client.post(f"/jobs/{jid}/cancel", {})
            finally:
                ext.execute("COMMIT")
                ext.close()
            self.assertEqual(during.status, 503, during.body)
            self.assertEqual(during.json()["error"]["code"], "db_busy")
            self.assertEqual(during.header("Retry-After"), "1")
            self.assertTrue(RID.match(during.header("X-Request-Id") or ""))
            deadline = time.monotonic() + 5
            while env.ctx.jobs.get(jid)["state"] == "running" and time.monotonic() < deadline:
                time.sleep(0.05)
            job = env.ctx.jobs.get(jid)
            self.assertEqual(job["state"], "completed", job)
            self.assertEqual(job.get("result"), {"ok": 1})
            terminal = [e for e in db.query("SELECT data FROM job_events WHERE job_id = ? AND type = 'state'", (jid,))
                        if json.loads(e["data"])["state"] in jobs_mod.TERMINAL]
            self.assertEqual(len(terminal), 1, terminal)

    def test_ok_qa21_job_error_and_log_never_carry_bearer_values(self):
        def boom(job):
            job.log("calling with Authorization: Bearer QA-LOG-SECRET-abcdef")
            raise RuntimeError("upstream said: Authorization: Bearer QA-ERR-SECRET-abcdef")
        with AppEnv() as env:
            env.ctx.jobs.register(JobType("qa.fix.boom", run=boom, pool="light", timeout_s=30))
            jid = env.ctx.jobs.submit("qa.fix.boom")[0]["id"]
            job = env.ctx.jobs.wait(jid, timeout=10)
            self.assertEqual(job["state"], "failed")
            stored = json.dumps(env.client.get(f"/jobs/{jid}").json()) + json.dumps(
                env.ctx.db.query("SELECT data FROM job_events WHERE job_id = ?", (jid,)))
            self.assertNotIn("QA-ERR-SECRET", stored)
            self.assertNotIn("QA-LOG-SECRET", stored)


# ---------------------------------------------------------------- outbound (QA-19, QA-20, QA-21 outbound part)

class OutboundFixTests(unittest.TestCase):
    def setUp(self):
        self.resolver = FakeResolver({"api.example.com": [PUBLIC], "other.example.com": [PUBLIC2]})
        self.transport = FakeTransport()
        self.env = AppEnv(packages=[ai], resolver=self.resolver, transport=self.transport, protector=FakeProtector()).__enter__()
        self.out = self.env.ctx.outbound
        self.env.ctx.settings.set("network.outbound_enabled", True)

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def test_ok_qa19_origin_is_scheme_host_port_with_default_port_equivalence(self):
        """Explicit ``:443`` and a differently-cased host are the same origin (auth + body follow a 307); another port
        is a different origin (auth dropped, body never re-sent)."""
        hdrs = {"Authorization": "Bearer QA-SAME-ORIGIN", "X-Api-Key": "QA-K"}
        for loc in ("https://API.example.com:443/v2", "https://api.example.com/v2", "/v2"):
            with self.subTest(location=loc):
                self.transport.sent.clear()
                self.transport.responses = [(307, {"location": loc}, b""), (200, {}, b"ok")]
                r = self.out.request("POST", "https://api.example.com/v1", purpose="qa.fix", body=b"{}", headers=dict(hdrs))
                self.assertEqual(r.status, 200)
                hop = self.transport.sent[1]
                self.assertEqual((hop.port, hop.body), (443, b"{}"))
                self.assertIn("Authorization", hop.headers)
        for loc in ("https://api.example.com:8443/c", "https://api.example.com:0443x/c"):
            with self.subTest(location=loc):
                self.transport.sent.clear()
                self.transport.responses = [(307, {"location": loc}, b""), (200, {}, b"ok")]
                with self.assertRaises(ApiError):
                    self.out.request("POST", "https://api.example.com/v1", purpose="qa.fix", body=b"{}", headers=dict(hdrs))
                self.assertTrue(all("Authorization" not in s.headers and not s.body for s in self.transport.sent[1:]))
        self.transport.sent.clear()
        self.transport.responses = [(302, {"location": "https://api.example.com:8443/c"}, b""), (200, {}, b"ok")]
        self.out.request("GET", "https://api.example.com/v1", purpose="qa.fix", headers=dict(hdrs))
        self.assertEqual(self.transport.sent[1].port, 8443)
        self.assertNotIn("Authorization", self.transport.sent[1].headers)
        self.assertNotIn("X-Api-Key", self.transport.sent[1].headers)

    def test_ok_qa20_whole_fec0_10_blocked_literal_dns_and_redirect(self):
        for ip in ("fec0::1", "FEC0::abcd", "fed0::5", "feff:ffff::1"):
            with self.subTest(ip=ip):
                self.assertEqual(address_problem(ip), "private_address")
        self.resolver.table["sl.example.com"] = ["fef0::9"]
        for url in ("https://[fec0::1]/", "https://[FEFF::1]/", "https://sl.example.com/"):
            with self.subTest(url=url), self.assertRaises(ApiError) as cm:
                self.out.request("GET", url, purpose="qa.fix")
            self.assertEqual(cm.exception.code, "outbound_blocked")
        self.transport.responses = [(302, {"location": "https://[fec0::1]/meta"}, b"")]
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="qa.fix")
        self.assertEqual(cm.exception.code, "outbound_blocked")
        self.assertEqual([s.ip for s in self.transport.sent], [PUBLIC])

    def test_ok_qa21_header_values_never_echoed_and_never_sent(self):
        secret = "QA-HDR-SECRET-7f3a"
        for hdrs in ({"Authorization": f"Bearer {secret}\r\nX-Evil: 1"}, {"X-Api-Key": f"{secret}\n"},
                     {"Bad Name": secret}, {"X-Api-Key": f"{secret}\x00"}):
            with self.subTest(headers=list(hdrs)), self.assertRaises(ApiError) as cm:
                self.out.request("GET", "https://api.example.com/", purpose="qa.fix", headers=hdrs)
            e = cm.exception
            self.assertEqual(e.code, "upstream_error")
            self.assertNotIn(secret, json.dumps(e.to_dict()))
        self.assertEqual(self.transport.sent, [])
        self.transport.responses = [ValueError(f"Invalid header value b'Bearer {secret}'")]
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="qa.fix", headers={"Authorization": f"Bearer {secret}"})
        self.assertEqual(cm.exception.code, "upstream_error")
        self.assertNotIn(secret, json.dumps(cm.exception.to_dict()))


# ---------------------------------------------------------------- HTTP (QA-12, QA-13)

class HttpFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = AppEnv(packages=DEFAULT_PACKAGES, resolver=FakeResolver({}), transport=FakeTransport([])).__enter__()
        cls.c = cls.env.client

    @classmethod
    def tearDownClass(cls):
        cls.env.__exit__(None, None, None)

    def test_ok_qa12_token_in_url_detected_in_encoded_forms(self):
        tok = self.env.token
        enc1 = "".join(f"%{b:02x}" for b in tok.encode())
        enc1u = "".join(f"%{b:02X}" for b in tok.encode())
        enc2 = enc1.replace("%", "%25")
        enc3 = enc2.replace("%", "%25")
        mixed = tok[:8] + "".join(f"%{b:02x}" for b in tok[8:].encode())
        for q in (f"/jobs?q={tok}", f"/jobs?q={enc1}", f"/jobs?q={enc1u}", f"/jobs?q={enc2}", f"/jobs?q={enc3}",
                  f"/jobs?q={mixed}", f"/jobs?x=1&y={enc1}#{tok}", f"/jobs/{enc1}"):
            with self.subTest(q=q[:40]):
                r = self.c.get(q)
                self.assertEqual((r.status, r.json()["error"]["code"]), (401, "token_in_url"), r.body[:200])
        self.assertEqual(self.c.get("/jobs?q=abc%2Bdef+x").status, 200)

    def test_ok_qa13_deep_nesting_is_400_or_validated_never_500(self):
        deep = b'{"a":' + b"[" * 20000 + b"]" * 20000 + b"}"
        r = self.c.request("POST", "/investigations", raw_body=deep)
        self.assertEqual((r.status, r.json()["error"]["code"]), (400, "invalid_json"))

        def nest(n):
            v = "x"
            for _ in range(n):
                v = {"a": v}
            return v
        for n in (300, 900, 960):
            for path, body in (("/rule-proposals", {"proposal": nest(n), "source": {}}),
                               ("/rule-proposals", {"proposal": {"name": "x"}, "source": nest(n)}),
                               ("/approvals", {"action": "intel.lookup", "target": nest(n), "params": nest(n), "confirm": True})):
                with self.subTest(n=n, path=path):
                    r = self.c.post(path, body)
                    self.assertIn(r.status, (400, 403, 404, 409, 422), r.body[:200])


# ---------------------------------------------------------------- backups (QA-11)

class BackupFixTests(unittest.TestCase):
    MIGS = [(1, "a", "CREATE TABLE qa_a(x);")]
    MORE = [(1, "a", "CREATE TABLE qa_a(x);"), (2, "b", "CREATE TABLE qa_b(x);")]

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="sentinel-qa-bk-")
        self.bdir = os.path.join(self.dir, "backups")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _db(self):
        db = Database(os.path.join(self.dir, "sentinel.db"))
        self.addCleanup(db.close_all)
        return db

    def test_ok_qa11_one_backup_only_when_upgrading_and_prune_spares_foreign_files(self):
        db = self._db()
        self.assertIsNone(db.backup_before_upgrade([self.MIGS]))  # fresh database: nothing to back up
        db.migrate(self.MIGS, backup=False)
        self.assertIsNone(db.backup_before_upgrade([self.MIGS]))  # nothing pending
        os.makedirs(self.bdir)
        foreign = ["notes.txt", "sentinel-manual.db", "sentinel-20200101T000000Z-v1.db.bak", "sentinel-20200101T000000Z-v1.DB",
                   "other-20200101T000000Z-v1.db"]
        old = [f"sentinel-2020010{i}T000000Z-v1.db" for i in range(1, 6)]
        for n in foreign + old:
            with open(os.path.join(self.bdir, n), "wb") as f:
                f.write(b"x")
        dest = db.backup_before_upgrade([self.MIGS, self.MORE])
        self.assertTrue(os.path.isfile(dest))
        left = set(os.listdir(self.bdir))
        self.assertTrue(set(foreign) <= left, left)
        self.assertEqual(sorted(left - set(foreign)), sorted(old[-2:] + [os.path.basename(dest)]))
        with sqlite3.connect(dest) as b:
            self.assertEqual(b.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0], 1)

    def test_finding_prune_deletes_the_backup_it_just_wrote_when_older_backups_have_later_stamps(self):
        """NEW (low, Agent 1). sentinel/foundation/db.py ``_upgrade_backup`` (``old[:-keep]`` over names sorted by their
        UTC stamp): when existing backups carry a later stamp than now (clock corrected backwards after a CMOS/NTP
        error, or a data directory copied from another machine) the copy just written sorts oldest and is deleted at
        once; ``backup_before_upgrade`` still returns its path and the upgrade proceeds with no pre-upgrade backup.
        Expected: the backup for this upgrade always survives pruning. Actual: returned path does not exist.
        Fix: exclude ``dest`` from the prune candidates (keep it plus the newest ``keep-1`` others), or prune by mtime."""
        db = self._db()
        db.migrate(self.MIGS, backup=False)
        os.makedirs(self.bdir)
        for i in range(3):
            with open(os.path.join(self.bdir, f"sentinel-2099123{i}T000000Z-v1.db"), "wb") as f:
                f.write(b"x")
        dest = db.backup_before_upgrade([self.MORE])
        self.assertTrue(os.path.isfile(dest), f"pre-upgrade backup {os.path.basename(dest)} was pruned right after "
                                              f"being written; left: {sorted(os.listdir(self.bdir))}")


# ---------------------------------------------------------------- server.py (QA-14, QA-38)

class ServerFixTests(unittest.TestCase):
    def setUp(self):
        self.legacy = LegacyServer().__enter__()
        self.server = self.legacy.server

    def tearDown(self):
        self.legacy.__exit__(None, None, None)

    @staticmethod
    def _directives(csp):
        out = {}
        for part in csp.split(";"):
            bits = part.split()
            if bits:
                out[bits[0].lower()] = bits[1:]
        return out

    def test_ok_qa38_csp_compatible_with_legacy_fallback_page(self):
        """The served legacy page (the worktree has no ui/dist) only needs what its CSP allows: inline script/handlers
        ('unsafe-inline'), inline style, same-origin fetches; no external script/style/font/image, no form, frame,
        plugin, base or eval (which the policy lacks)."""
        # Lead isolation fix: serve the legacy fallback deterministically, whether or not this tree has a built ui/dist.
        legacy_root = tempfile.mkdtemp(prefix="sentinel-qa-legacy-")
        self.addCleanup(shutil.rmtree, legacy_root, True)
        shutil.copy(os.path.join(self.server.ROOT, "index.html"), legacy_root)
        with mock.patch.object(self.server, "ROOT", legacy_root):
            r = self.legacy.request("GET", "/", token=False)
        self.assertEqual(r.status, 200)
        d = self._directives(r.header("Content-Security-Policy"))
        self.assertEqual(d["frame-ancestors"], ["'none'"])
        self.assertIn("'unsafe-inline'", d["script-src"])
        self.assertIn("'unsafe-inline'", d["style-src"])
        self.assertNotIn("'unsafe-eval'", d["script-src"])
        self.assertEqual(r.header("X-Frame-Options"), "DENY")
        page = r.body.decode("utf-8")
        self.assertRegex(page, r"<script>")
        self.assertIsNone(re.search(r"<script[^>]*\ssrc\s*=", page))
        self.assertIsNone(re.search(r"<link[^>]*\shref\s*=\s*[\"']?(?:https?:)?//", page))
        self.assertIsNone(re.search(r"<(?:form|iframe|frame|object|embed|base)\b", page, re.I))
        self.assertIsNone(re.search(r"@import|url\(\s*[\"']?(?:https?:)?//", page))
        self.assertIsNone(re.search(r"\beval\(|new Function\(|set(?:Timeout|Interval)\(\s*[\"'`]", page))
        self.assertIsNone(re.search(r"<img[^>]*\ssrc\s*=\s*[\"']?(?:https?:)?//", page))
        self.assertEqual(re.findall(r"\bfetch\(\s*([^,)]+)", page), ["path"])  # one helper: api(path, body)
        calls = re.findall(r"\bapi\(\s*([^,)]+)", page)
        self.assertTrue(calls)
        for call in calls:
            if call.strip() != "path":  # the helper's own signature
                self.assertRegex(call.strip(), r"^[\"'`]/api/", call)  # same-origin only

    def test_ok_qa38_built_page_policy_matches_ui_index_template(self):
        """ui/index.html (the Vite template; a production build of this tree was checked to emit only
        ``<script type=module src=/assets/..>``, a stylesheet link and the same data: SVG icon): its data: favicon is
        allowed by img-src, it has no inline script, and the built policy has no 'unsafe-inline'/'unsafe-eval' script."""
        with open(os.path.join(ROOT, "ui", "index.html"), encoding="utf-8") as f:
            tpl = f.read()
        d = self._directives(self.server.page_headers(False)["Content-Security-Policy"])
        self.assertEqual(d["script-src"], ["'self'"])
        if re.search(r"<link[^>]*rel=\"icon\"[^>]*href=\"data:", tpl):
            self.assertIn("data:", d["img-src"])
        self.assertIsNone(re.search(r"<script(?![^>]*\ssrc=)[^>]*>", tpl))
        for k in ("object-src", "base-uri", "form-action", "frame-ancestors"):
            self.assertEqual(d[k], ["'none'"], k)

    def test_ok_qa14_v1_unavailable_carries_request_id(self):
        with mock.patch.object(self.server, "V1", None):
            r = self.legacy.request("GET", "/api/v1/health", token=False)
        self.assertEqual(r.status, 503)
        rid = r.header("X-Request-Id")
        self.assertTrue(RID.match(rid or ""), r.headers)
        self.assertEqual(r.json()["error"]["request_id"], rid)


if __name__ == "__main__":
    unittest.main()
