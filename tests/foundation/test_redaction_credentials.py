import sys
import time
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
            "net use /user:x /password:Secr3t": "net use /user:<user> /password:<redacted>",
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

    def test_cli_credentials_token_formats_and_private_ipv6(self):
        cases = {
            "curl -u bob:Hunter2 https://x.example/": "curl -u <redacted> https://x.example/",
            "gpg --passphrase=Hunter2 -d f": "gpg --passphrase=<redacted> -d f",
            "aws_secret_access_key=Hunter2Value": "aws_secret_access_key=<redacted>",
            '"refresh_token": "abc123"': '"refresh_token": <redacted>',
            "sshpass -p Hunter2 ssh host": "sshpass -p <redacted> ssh host",
            "7z x -pHunter2 a.7z": "7z x -p<redacted> a.7z",
            "--slack xoxb-123456789012-123456789012-abcdefghij": "--slack <redacted>",
            "k AIzaSyA0123456789abcdefghijklmnopqrstu": "k <redacted>",
            "k sk_live_abcdef0123456789": "k <redacted>",
            "runas /user:carol cmd": "runas /user:<user> cmd",
            "bind fd00::1234:5678 and fec0::1 and fe80::1%eth0, not 2606:4700::1111":
                "bind <private-ip> and <private-ip> and <private-ip>, not 2606:4700::1111",
            "::ffff:10.0.0.1 std::string 12:30:45": "<private-ip> std::string 12:30:45",
            "python -u script.py --verbose": "python -u script.py --verbose",
            "max_tokens: 100": "max_tokens: 100",
        }
        for src, want in cases.items():
            with self.subTest(src=src):
                self.assertEqual(self.t(src), want)

    def test_sensitive_query_parameters(self):
        for q in ("auth=A", "refresh_token=B", "session_token=C", "X-Amz-Signature=D", "X-Amz-Credential=E", "sig=F",
                  "access_token=G", "code=H"):
            with self.subTest(q=q):
                self.assertEqual(self.t(f"https://e.example/p?x=1&{q}"), f"https://e.example/p?x=1&{q.split('=')[0]}=<redacted>")
        self.assertFalse(R.text("https://e.example/p?keyword=a&page=2")[1])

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

    def test_switches_and_urls_kept_after_value_less_flags(self):
        """QA-40: a secret word must be a whole flag segment; the next -switch, /switch or URL port/path is evidence."""
        for s in ("Start-Process cmd -PassThru -WindowStyle Hidden", "msiexec /i pkg.msi /passive /norestart",
                  "beacon http://keycloak:8080/realms/x", "beacon http://authserver:9000/login", "tool --hotkey F12",
                  "tool /keyword:invoice", "tool --authentication-method basic", "--key /path/key.pem",
                  "the net user command lists accounts", "net user bob /domain", "net user bob *", "schtasks /rp * /tn t",
                  "isTokenValid: true", "maxTokens: 100", "sqlcmd -S db -p"):
            with self.subTest(s=s):
                self.assertEqual(self.t(s), s)

    def test_more_credential_forms(self):
        """QA-41: attached curl -u, camelCase names, Windows plaintext password command lines."""
        cases = {
            "curl -ubob:pw1 -Ualice:pw2 x": "curl -u<redacted> -U<redacted> x",
            "accessToken=abc1": "accessToken=<redacted>",
            '{"refreshToken": "abc2"}': '{"refreshToken": <redacted>}',
            "https://h.example/cb?sessionToken=abc3&x=1": "https://h.example/cb?sessionToken=<redacted>&x=1",
            "Connect-AzAccount -AccessToken abc4 -AccountId x": "Connect-AzAccount -AccessToken <redacted> -AccountId x",
            "$p = ConvertTo-SecureString \"pw5\" -AsPlainText -Force": "$p = ConvertTo-SecureString <redacted> -AsPlainText -Force",
            "New-LocalUser x -Password (ConvertTo-SecureString 'pw6' -AsPlainText -Force)":
                "New-LocalUser x -Password (ConvertTo-SecureString <redacted> -AsPlainText -Force)",
            "ConvertTo-SecureString -AsPlainText -Force -String pw7": "ConvertTo-SecureString -AsPlainText -Force -String <redacted>",
            "'pw8' | ConvertTo-SecureString -AsPlainText -Force": "<redacted> | ConvertTo-SecureString -AsPlainText -Force",
            "net user bob pw9 /add": "net user bob <redacted> /add",
            "net use Z: \\\\srv\\share pw10 /persistent:no": "net use Z: \\\\srv\\share <redacted> /persistent:no",
            "schtasks /create /s h /u x /p pw11 /ru y /rp pw12 /tn t": "schtasks /create /s h /u x /p <redacted> /ru y /rp <redacted> /tn t",
            "sqlcmd -S db -U sa -P pw13": "sqlcmd -S db -U sa -P <redacted>",
            "mysql -u root -pA1 -pB2 db": "mysql -u root -p<redacted> -p<redacted> db",
        }
        for src, want in cases.items():
            with self.subTest(src=src):
                self.assertEqual(self.t(src), want)

    def test_private_ip_before_sentence_period(self):
        """QA-42: a sentence-ending "." after an address; an address followed by another octet is not one."""
        for src, want in {"beacon to 192.168.1.10.": "beacon to <private-ip>.", "peer fd00::1. Next": "peer <private-ip>. Next",
                          "at fe80::1%eth0.": "at <private-ip>.", "oid 10.0.0.1.5": "oid 10.0.0.1.5"}.items():
            with self.subTest(src=src):
                self.assertEqual(self.t(src), want)

    def test_adversarial_long_strings_redact_in_linear_time(self):
        """QA-53: a 64k-char sample-controlled string (Windows command lines reach 32,767) redacts in well under 1 s."""
        n = 64000
        shapes = {"a_": "a_", "1.": "1.", "a=": "a=", "-a ": "-a ", "dotted ipv4": "1.2.3.", "camelCase": "aBc",
                  "token_": "token_", "a:": "a:", "--a": "--a", "?a=": "?a=", "-eyJ": "-eyJaaaaaaaaaa", "a.a@": "a.a@",
                  "pem header": "-----BEGIN RSA PRIVATE KEY-----", "ipv6 zone": "::1%a", "userinfo": "://a:",
                  "net user": "net user ", "curl": "curl -u", "ip list": "10.0.0.1 "}
        for name, unit in shapes.items():
            s = unit * (n // len(unit) + 1)
            with self.subTest(shape=name):
                start = time.perf_counter()
                R.text(s)
                self.assertLess(time.perf_counter() - start, 1.0)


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
