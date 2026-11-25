"""Authenticode observation: fixed argv, status mapping, failure handling, and one real (read-only) PowerShell check."""
import base64
import os
import shutil
import tempfile
import unittest

from sentinel.foundation.util import Clock
from sentinel.staticanalysis import signature
from sentinel.staticanalysis.runner import RunResult
from sentinel.staticanalysis.signature import SignatureObserver, build_argv
from tests.staticanalysis import pegen
from tests.staticanalysis.helpers import PopenSpy, fake_sig_runner, sig_doc

CERT = {"subject": 'CN="Fixture Signer, Inc.", O=Fixture', "issuer": "CN=Fixture CA", "thumbprint": "AB" * 20,
        "not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"}


class SignatureTests(unittest.TestCase):
    def obs(self, doc=None, runner=None):
        o = SignatureObserver(Clock())
        o.runner = runner or fake_sig_runner(doc)
        return o

    def test_argv_is_fixed_and_path_is_data(self):
        path = "C:\\x\\a $(Get-Process); calc & 'q' -Command evil.exe"
        argv = build_argv(path, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        self.assertEqual(argv[:7], ["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-NoProfile",
                                    "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", signature.SCRIPT])
        self.assertEqual(argv[7], "-PathB64")
        self.assertEqual(base64.b64decode(argv[8]).decode("utf-8"), path)
        self.assertEqual(len(argv), 9)
        self.assertFalse(any(path in a or "Get-Process" in a for a in argv))
        with open(signature.SCRIPT, encoding="utf-8") as fh:
            script = fh.read()
        self.assertIn("-LiteralPath $p", script)
        self.assertNotIn("Invoke-Expression", script)

    def test_status_mapping(self):
        cases = {"Valid": "valid", "NotSigned": "unsigned", "HashMismatch": "invalid", "NotTrusted": "invalid",
                 "UnknownError": "unverified", "NotSupportedFileFormat": "unverified", "Incompatible": "unverified",
                 "SomethingNew": "unverified"}
        for raw, want in cases.items():
            with self.subTest(raw=raw):
                r = self.obs(sig_doc(raw)).observe("C:\\f\\x.exe")
                self.assertEqual(r["status"], want)
                self.assertEqual(r["raw_status"], raw)
                self.assertTrue(any("not evidence that the file is safe" in l for l in r["limitations"]))
                self.assertTrue(any("revocation" in l.lower() for l in r["limitations"]))

    def test_valid_catalog_signed_details(self):
        r = self.obs(sig_doc("Valid", "Catalog", CERT, None)).observe("C:\\f\\x.exe")
        self.assertEqual((r["status"], r["signature_type"], r["signer"]), ("valid", "catalog", "Fixture Signer, Inc."))
        self.assertEqual(r["signer_certificate"]["thumbprint"], "AB" * 20)
        self.assertFalse(r["timestamped"])
        self.assertTrue(any("Catalog-signed" in l for l in r["limitations"]))
        self.assertTrue(any("not timestamped" in l for l in r["limitations"]))

    def test_hostile_cert_fields_are_sanitized(self):
        bad = dict(CERT, subject="CN=Evil\u202egpj.exe\x1b[2J", thumbprint="not-a-thumbprint", not_after="tomorrow")
        r = self.obs(sig_doc("Valid", "Authenticode", bad, CERT)).observe("C:\\f\\x.exe")
        self.assertNotIn("\u202e", r["signer"])
        self.assertNotIn("\x1b", r["signer"])
        self.assertIsNone(r["signer_certificate"]["thumbprint"])
        self.assertIsNone(r["signer_certificate"]["not_after"])
        self.assertTrue(r["timestamped"])

    def test_failures_are_errors_not_clean(self):
        for res in (RunResult(None, b"", b"", timed_out=True), RunResult(1, b"garbage", b""),
                    RunResult(0, b'{"ok":false,"error":"IOException"}', b"")):
            r = self.obs(runner=lambda argv, t, res=res: res).observe("C:\\f\\x.exe")
            self.assertEqual(r["status"], "error")
            self.assertTrue(any("unknown, not clean" in l for l in r["limitations"]))

        def boom(argv, t):
            raise OSError("no powershell")
        self.assertEqual(self.obs(runner=boom).observe("C:\\f\\x.exe")["status"], "error")

    @unittest.skipUnless(signature.IS_WINDOWS and signature.powershell_path() and os.path.isfile(signature.powershell_path()),
                         "Windows PowerShell required")
    def test_real_powershell_on_unsigned_fixture(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-sig-"))
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "unsigned $(fixture) & 'x'.exe")
        with open(path, "wb") as fh:
            fh.write(pegen.build_pe())
        with PopenSpy() as spy:
            r = SignatureObserver(Clock()).observe(path)
        self.assertEqual(r["status"], "unsigned", r)
        self.assertEqual(len(spy.calls), 1)
        argv = spy.calls[0]["argv"]
        self.assertTrue(argv[0].lower().endswith("powershell.exe"))
        self.assertFalse(spy.calls[0]["shell"])
        self.assertNotIn(path, argv)
        self.assertNotIn(path, r["status_message"] or "")


if __name__ == "__main__":
    unittest.main()
