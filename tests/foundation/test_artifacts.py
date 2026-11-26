import hashlib
import os
import shutil
import tempfile
import unittest

from sentinel.foundation.artifacts import check_path, sniff
from sentinel.foundation.errors import ApiError, ArtifactChanged, ValidationFailed
from tests.support import AppEnv

PE_HEAD = b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little") + b"PE\x00\x00" + b"\x00" * 64


class PathTests(unittest.TestCase):
    def reason(self, p, roots=None):
        with self.assertRaises(ValidationFailed) as cm:
            check_path(p, roots)
        return cm.exception.details["errors"][0]["code"]

    def test_rejections(self):
        cases = {
            r"\\server\share\x.exe": "unc_path",
            "//server/share/x.exe": "unc_path",
            r"\\?\C:\x.exe": "device_path",
            r"\\.\PhysicalDrive0": "device_path",
            r"\??\C:\x.exe": "device_path",
            r"C:\dir\NUL": "device_path",
            r"C:\dir\com1.txt": "device_path",
            r"C:\x.exe:Zone.Identifier": "alternate_data_stream",
            r"C:\x.exe::$DATA": "alternate_data_stream",
            "x.exe": "not_absolute",
            r"dir\x.exe": "not_absolute",
            r"\x.exe": "not_absolute",
            "C:x.exe": "not_absolute",
            r"C:\a\..\x.exe": "ambiguous_path",
            r"C:\a\.\x.exe": "ambiguous_path",
            r"C:\a\\x.exe": "ambiguous_path",
            r"C:\a\x.exe.": "ambiguous_path",
            r"C:\a\x.exe ": "ambiguous_path",
            r"C:\a\x*.exe": "invalid_path",
            "C:\\a\\x\x00.exe": "invalid_path",
            "": "invalid_path",
        }
        for p, want in cases.items():
            with self.subTest(p=p):
                self.assertEqual(self.reason(p), want)
        self.assertEqual(self.reason(r"C:\other\x.exe", roots=[r"C:\allowed"]), "out_of_scope")
        self.assertEqual(self.reason(r"C:\allowedx\x.exe", roots=[r"C:\allowed"]), "out_of_scope")
        self.assertEqual(check_path(r"c:/allowed/x.exe", roots=[r"C:\Allowed"]), r"C:\allowed\x.exe")

    def test_sniff(self):
        self.assertEqual(sniff(PE_HEAD, "a.bin"), "pe")
        self.assertEqual(sniff(b"MZ" + b"\x00" * 10, "a.exe"), "unknown")
        self.assertEqual(sniff(b"\x7fELF\x02", "a"), "elf")
        self.assertEqual(sniff(b"PK\x03\x04", "a.docx"), "archive")
        self.assertEqual(sniff(b"#!/bin/sh\n", "a"), "script")
        self.assertEqual(sniff(b"Write-Host hi", "a.PS1"), "script")
        self.assertEqual(sniff(b"hello", "a.txt"), "unknown")


class ArtifactServiceTests(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-artifacts-"))
        self.env = AppEnv(artifact_max_bytes=4096).__enter__()
        self.svc, self.c = self.env.ctx.artifacts, self.env.client

    def tearDown(self):
        self.env.__exit__(None, None, None)
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, data):
        p = os.path.join(self.dir, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def test_register_identity_and_dedupe(self):
        p = self.write("tool.exe", PE_HEAD)
        r = self.c.post("/artifacts", {"path": p})
        self.assertEqual(r.status, 201)
        a = r.json()
        self.assertRegex(a["id"], r"^art_[0-9a-f]{28}$")
        self.assertEqual(a["sha256"], hashlib.sha256(PE_HEAD).hexdigest())
        self.assertEqual((a["size"], a["format"], a["display_name"], a["status"]), (len(PE_HEAD), "pe", "tool.exe", "valid"))
        self.assertIsNone(a["signature"])
        self.assertEqual(self.c.post("/artifacts", {"path": p}).json()["id"], a["id"])
        self.assertEqual(self.c.get(f"/artifacts/{a['id']}").json()["sha256"], a["sha256"])
        self.assertEqual(self.c.get(f"/artifacts?sha256={a['sha256']}").json()["page"]["total"], 1)
        self.assertEqual(self.c.get("/artifacts?sha256=XYZ").status, 422)
        # no persistent copy of the bytes anywhere in the data dir
        for root, _, files in os.walk(self.env.data_dir):
            for f in files:
                with open(os.path.join(root, f), "rb") as fh:
                    self.assertNotIn(PE_HEAD, fh.read())

    def test_http_rejections(self):
        for p, code in ((self.dir, "directory"), (r"\\server\share\x.exe", "unc_path"), ("relative.exe", "not_absolute"),
                        (self.write("ads.txt", b"x") + ":stream", "alternate_data_stream")):
            with self.subTest(p=p):
                r = self.c.post("/artifacts", {"path": p})
                self.assertEqual(r.status, 422)
                self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], code)
        r = self.c.post("/artifacts", {"path": os.path.join(self.dir, "missing.exe")})
        self.assertEqual(r.status, 404)
        r = self.c.post("/artifacts", {"path": self.write("big.bin", b"x" * 5000)})
        self.assertEqual((r.status, r.json()["error"]["code"]), (413, "payload_too_large"))

    def test_link_rejected_when_supported(self):
        target = self.write("real.bin", b"data")
        link = os.path.join(self.dir, "link.bin")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation not permitted for this user")
        r = self.c.post("/artifacts", {"path": link})
        self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], "link")

    def test_change_invalidates_read_verified_and_revalidate(self):
        p = self.write("s.bin", b"original")
        a = self.svc.register(p)
        self.assertEqual(self.svc.read_verified(a["id"], 100), b"original")
        with self.assertRaises(ApiError) as cm:
            self.svc.read_verified(a["id"], 3)
        self.assertEqual(cm.exception.code, "payload_too_large")
        with open(p, "wb") as fh:
            fh.write(b"tampered")
        with self.assertRaises(ArtifactChanged) as cm:
            self.svc.read_verified(a["id"], 100)
        self.assertEqual(cm.exception.details["reason"], "content_changed")
        r = self.c.post(f"/artifacts/{a['id']}/revalidate")
        self.assertEqual((r.status, r.json()["error"]["code"]), (409, "artifact_changed"))
        self.assertEqual(self.c.get(f"/artifacts/{a['id']}").json()["status"], "changed")
        os.remove(p)
        with self.assertRaises(ArtifactChanged) as cm:
            self.svc.revalidate(a["id"])
        self.assertEqual(cm.exception.details["reason"], "missing")
        self.assertEqual(self.svc.get(a["id"])["status"], "missing")

    def test_replaced_file_with_same_bytes_is_detected(self):
        p = self.write("r.bin", b"same")
        a = self.svc.register(p)
        os.remove(p)
        self.write("r.bin", b"same")  # new file object, identical content
        with self.assertRaises(ArtifactChanged) as cm:
            self.svc.revalidate(a["id"])
        self.assertEqual(cm.exception.details["reason"], "file_replaced")

    def test_upload_streams_to_data_dir_and_registers(self):
        data = PE_HEAD + b"payload"
        r = self.c.request("POST", "/artifacts/upload?name=..%5Cevil%5CSample.exe", raw_body=data, headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(r.status, 201, r.body)
        a = r.json()
        self.assertEqual((a["sha256"], a["size"], a["format"], a["display_name"]), (hashlib.sha256(data).hexdigest(), len(data), "pe", "Sample.exe"))
        self.assertEqual(os.path.dirname(os.path.dirname(a["path"])), os.path.join(self.env.data_dir, "uploads"))
        again = self.c.request("POST", "/artifacts/upload?name=Sample.exe", raw_body=data, headers={"Content-Type": "application/octet-stream"})
        self.assertEqual(again.json()["id"], a["id"])  # same bytes and name: same artifact, one file on disk
        self.assertEqual(self.c.request("POST", "/artifacts/upload", raw_body=data).status, 415)  # JSON content type refused
        self.assertEqual(self.c.request("POST", "/artifacts/upload", raw_body=b"", headers={"Content-Type": "application/octet-stream"}).status, 400)


if __name__ == "__main__":
    unittest.main()
