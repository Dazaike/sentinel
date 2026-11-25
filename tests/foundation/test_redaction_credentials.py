import sys
import unittest

from sentinel.foundation.credentials import default_protector
from sentinel.foundation.redaction import Redactor
from tests.support import AppEnv

R = Redactor(usernames=["alice"], computer_names=["DESKTOP-ABC123"])


class RedactionTests(unittest.TestCase):
    def t(self, s):
        return R.text(s)[0]

    def test_identities(self):
        self.assertEqual(self.t(r"C:\Users\alice\AppData\Local\Temp\x.exe"), r"C:\Users\<user>\AppData\Local\Temp\x.exe")
        self.assertEqual(self.t(r"c:/users/Bob/Downloads/y.exe"), r"c:/users/<user>/Downloads/y.exe")
        self.assertEqual(self.t(r"C:\Users\Public\z.exe"), r"C:\Users\Public\z.exe")
        self.assertEqual(self.t("logged on as alice at DESKTOP-ABC123"), "logged on as <user> at <computer>")
        self.assertEqual(self.t("malice is not alice"), "malice is not <user>")
        self.assertEqual(self.t("mail bob.smith@example.org now"), "mail <email> now")
        self.assertEqual(self.t("owner S-1-5-21-1004336348-1177238915-682003330-512"), "owner <sid>")
        self.assertEqual(self.t("peer 192.168.1.20 and 10.0.0.1 via 8.8.8.8"), "peer <private-ip> and <private-ip> via 8.8.8.8")

    def test_command_line_secrets(self):
        cases = {
            "tool.exe --password=hunter2 -v": "tool.exe --password=<redacted> -v",
            "tool.exe --token abcdef123": "tool.exe --token <redacted>",
            "net use /user:x /password:Secr3t": "net use /user:x /password:<redacted>",
            'curl -H "Authorization: Bearer eyJhbGciOi.payload.sig"': 'curl -H "Authorization: Bearer <redacted>"',
            "https://u:pa55@host/x": "https://u:<redacted>@host/x",
            "GET /a?api_key=XYZ123&ok=1": "GET /a?api_key=<redacted>&ok=1",
            "key AKIAABCDEFGHIJKLMNOP end": "key <redacted> end",
            "sk-abcdefghijklmnopqrstuvwxyz": "<redacted>",
            "password: 'p w'": "password: <redacted>",
        }
        for src, want in cases.items():
            with self.subTest(src=src):
                self.assertEqual(self.t(src), want)

    def test_structured_and_deterministic(self):
        obj = {"cmd": "x.exe --password=a", "api_key": "k", "input_tokens": 5, "nested": [{"path": r"C:\Users\alice\a"}], "ok": "fine"}
        out, fields = R.redact(obj)
        self.assertEqual(out["api_key"], "<redacted>")
        self.assertEqual(out["input_tokens"], 5)
        self.assertEqual(out["ok"], "fine")
        self.assertEqual(fields, ["$.api_key", "$.cmd", "$.nested[0].path"])
        self.assertEqual(R.redact(obj), (out, fields))
        self.assertEqual(obj["api_key"], "k")  # input untouched

    def test_private_ips_optional(self):
        self.assertEqual(Redactor(redact_private_ips=False).text("10.0.0.1")[0], "10.0.0.1")


class CredentialTests(unittest.TestCase):
    SECRET = "fixture-secret-value-0123456789"

    def test_unavailable_without_protector(self):
        with AppEnv(serve=False, protector=None) as env:
            store = env.ctx.credentials
            self.assertFalse(store.available)
            with self.assertRaises(Exception) as cm:
                store.set("provider.test", self.SECRET)
            self.assertEqual(cm.exception.code, "feature_unavailable")
            self.assertFalse(env.ctx.features.snapshot()["foundation.credentials"]["available"])

    @unittest.skipUnless(sys.platform == "win32", "DPAPI is Windows-only")
    def test_dpapi_round_trip_never_stores_or_logs_plaintext(self):
        prot, reason = default_protector()
        if prot is None:
            self.skipTest(reason)
        with AppEnv(serve=False, protector=prot) as env:
            store = env.ctx.credentials
            store.set("provider.test", self.SECRET)
            self.assertEqual(store.get("provider.test"), self.SECRET)
            self.assertTrue(store.has("provider.test"))
            self.assertEqual([c["name"] for c in store.list()], ["provider.test"])
            self.assertNotIn("ciphertext", store.list()[0])
            env.ctx.db.execute("PRAGMA wal_checkpoint(FULL)")
            with open(env.ctx.db.path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(self.SECRET.encode(), raw)
            self.assertNotIn(self.SECRET, str(env.ctx.db.query("SELECT * FROM audit")))
            self.assertTrue(store.delete("provider.test"))
            self.assertIsNone(store.get("provider.test"))
            with self.assertRaises(Exception):
                store.set("Bad Name!", "x")


if __name__ == "__main__":
    unittest.main()
