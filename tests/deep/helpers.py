"""Shared fixtures for deep-analysis tests: synthetic PE builds, a fake Ghidra install, a mocked Ghidra runner that
writes canned export output, and an AppEnv with the static and deep packages. Nothing executes a fixture."""
import hashlib
import json
import os
import random
import threading
import unittest

import sentinel.deep as deep
import sentinel.staticanalysis as sa
from sentinel.foundation.util import canonical_json
from sentinel.staticanalysis.runner import RunResult
from tests.staticanalysis import pegen
from tests.staticanalysis.helpers import PopenSpy, TempDir, sig_doc  # noqa: F401  (re-exported for tests)
from tests.support import AppEnv, FakeResolver, FakeTransport

SECRET = "SENTINEL_PSEUDOCODE_MARKER_7f3a"  # appears only inside canned pseudocode

BASE_IMPORTS = {
    "KERNEL32.dll": ["GetModuleHandleW", "ExitProcess", "CreateFileW", "ReadFile", "CloseHandle"],
    "USER32.dll": ["MessageBoxW"],
    "ADVAPI32.dll": ["RegOpenKeyExW"],
}
VERSION = {"CompanyName": "Fixture Corp", "ProductName": "Fixture App", "FileVersion": "1.2.3.4", "ProductVersion": "1.2.3.4"}
BASE_STRINGS = ["fixture application string", "Software\\FixtureCorp\\Settings", "https://www.example.com/help"]


def high_entropy_bytes(n=4096, seed=7):
    rnd = random.Random(seed)
    return bytes(rnd.getrandbits(8) for _ in range(n))


def reference_pe(**over):
    kw = dict(pe64=True, imports=BASE_IMPORTS, strings=BASE_STRINGS, version=VERSION)
    kw.update(over)
    return pegen.build_pe(**kw)


def artifact_pe(**over):
    """Reference plus controlled changes: injection/credential/network imports, a high-entropy section, a new URL."""
    imports = {k: list(v) for k, v in BASE_IMPORTS.items()}
    imports["KERNEL32.dll"] += ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
    imports["ADVAPI32.dll"] += ["CredEnumerateW", "CredReadW"]
    imports["WININET.dll"] = ["InternetOpenW", "InternetOpenUrlW", "InternetReadFile"]
    kw = dict(pe64=True, imports=imports, strings=BASE_STRINGS + ["http://update.example.invalid/stage2.bin"],
              version=VERSION, extra_sections=[(".xdat", high_entropy_bytes(), pegen.RDATA)])
    kw.update(over)
    return pegen.build_pe(**kw)


# -- canned Ghidra export (the format SentinelExport.java writes)

def fn(addr, name, size=64, *, thunk=False, calls=(), called_by=(), imports=(), strings=(), xrefs_in=1):
    return {"type": "function", "address": addr, "name": name, "size": size, "is_thunk": thunk,
            "signature": f"undefined {name}(void)", "xrefs_in": xrefs_in, "calls": list(calls), "called_by": list(called_by),
            "imports": [{"dll": d, "name": n} for d, n in imports], "strings": list(strings)}


REF_FUNCTIONS = [
    fn("140001000", "entry", 32, calls=["140001100", "140001200"]),
    fn("140001100", "FUN_140001100", 120, called_by=["140001000"], imports=[("KERNEL32.DLL", "CreateFileW")],
       strings=["fixture application string"]),
    fn("140001200", "FUN_140001200", 80, called_by=["140001000"], imports=[("USER32.DLL", "MessageBoxW")]),
    fn("140001300", "ReadSettings", 200, imports=[("ADVAPI32.DLL", "RegOpenKeyExW")]),
    fn("140002000", "CreateFileW", 6, thunk=True, imports=[("KERNEL32.DLL", "CreateFileW")]),
]
ART_FUNCTIONS = [
    fn("140001000", "entry", 32, calls=["140001100", "140001200", "140001400"]),
    fn("140001100", "FUN_140001100", 120, called_by=["140001000"], imports=[("KERNEL32.DLL", "CreateFileW")],
       strings=["fixture application string"]),
    fn("140001200", "FUN_140001200", 80, called_by=["140001000"], imports=[("USER32.DLL", "MessageBoxW")]),
    fn("140001300", "ReadSettings", 260, imports=[("ADVAPI32.DLL", "RegOpenKeyExW"), ("ADVAPI32.DLL", "CredEnumerateW")]),
    fn("140001400", "FUN_140001400", 300, called_by=["140001000"],
       imports=[("KERNEL32.DLL", "VirtualAllocEx"), ("KERNEL32.DLL", "WriteProcessMemory"),
                ("KERNEL32.DLL", "CreateRemoteThread")], strings=["http://update.example.invalid/stage2.bin"]),
    fn("140001500", "FUN_140001500", 90, imports=[("WININET.DLL", "InternetOpenW")]),
    fn("140002000", "CreateFileW", 6, thunk=True, imports=[("KERNEL32.DLL", "CreateFileW")]),
]


def export_lines(functions, *, pseudocode=None, end=True, header=None):
    lines = [header or {"type": "header", "format": "sentinel-ghidra-export", "version": 1, "ghidra_version": "11.1.2",
                        "program": {"name": "sample.bin", "language": "x86:LE:64:default", "compiler": "windows",
                                    "executable_format": "Portable Executable (PE)", "image_base": "140000000"}}]
    lines += functions
    for addr, text in (pseudocode or {}).items():
        lines.append({"type": "pseudocode", "address": addr, "text": text, "truncated": False})
    if end:
        lines.append({"type": "end", "functions": len(functions), "pseudocode": len(pseudocode or {}), "truncated": False})
    return "".join(json.dumps(x) + "\n" for x in lines).encode()


def pseudo_for(functions):
    return {f["address"]: f"void {f['name']}(void)\n{{\n  /* {SECRET} */\n  return;\n}}\n"
            for f in functions if not f["is_thunk"]}


class FakeGhidra:
    """Stands in for ``run_bounded``: records every call, never starts a process, writes the canned export."""

    def __init__(self):
        self.calls = []
        self.outputs = {}  # sample sha256 -> bytes, or callable(argv, kw, out_path) -> RunResult
        self.result = lambda: RunResult(0, b"INFO  ANALYZING all memory and code\n", b"", duration_s=0.5, contained=True)

    def __call__(self, argv, **kw):
        self.calls.append({"argv": list(argv), **kw})
        out = argv[argv.index("-postScript") + 2]
        sample = argv[argv.index("-import") + 1]
        with open(sample, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        spec = self.outputs.get(sha)
        if callable(spec):
            return spec(argv, kw, out)
        if spec is not None:
            with open(out, "wb") as fh:
                fh.write(spec)
        return self.result()


def make_ghidra(root, name="ghidra_11.1.2_PUBLIC", version="11.1.2", app_name="Ghidra"):
    inst = os.path.join(root, name)
    os.makedirs(os.path.join(inst, "support"))
    os.makedirs(os.path.join(inst, "Ghidra"))
    with open(os.path.join(inst, "support", "analyzeHeadless.bat"), "w") as fh:
        fh.write("@echo off\r\nrem fixture launcher (never run by tests)\r\n")
    with open(os.path.join(inst, "support", "launch.bat"), "w") as fh:
        fh.write("@echo off\r\nrem fixture\r\n")
    with open(os.path.join(inst, "Ghidra", "application.properties"), "w") as fh:
        fh.write(f"application.name={app_name}\napplication.version={version}\napplication.release.name=PUBLIC\n")
    return inst


class DeepTestCase(unittest.TestCase):
    packages = (sa, deep)

    def setUp(self):
        self.transport, self.resolver = FakeTransport(), FakeResolver({})
        self.env = AppEnv(packages=list(self.packages), transport=self.transport, resolver=self.resolver).__enter__()
        self.addCleanup(self.env.__exit__, None, None, None)
        self.ctx, self.c = self.env.ctx, self.env.client
        self.static = self.ctx.services["staticanalysis"]
        self.deep = self.ctx.services["deep"]
        self.sig_docs = {}
        self.sig_calls = []
        self.static.signature.runner = self._sig_runner
        self.tmp = TempDir()
        self.addCleanup(self.tmp.cleanup)
        self.ghidra = FakeGhidra()
        self.deep["tool"].runner = self.ghidra

    def _sig_runner(self, argv, timeout_s):
        import base64
        path = base64.b64decode(argv[argv.index("-PathB64") + 1]).decode()
        self.sig_calls.append(path)
        doc = self.sig_docs.get(os.path.basename(path), sig_doc())
        return RunResult(0, json.dumps(doc).encode(), b"")

    # -- helpers

    def write(self, name, data):
        return self.tmp.write(name, data)

    def register(self, name, data):
        r = self.c.post("/artifacts", {"path": self.write(name, data)})
        self.assertEqual(r.status, 201, r.body)
        return r.json()

    def wait(self, job_id, timeout=60):
        job = self.ctx.jobs.wait(job_id, timeout)
        self.assertNotIn(job["state"], ("queued", "running", "preflight", "cancel_requested"), job)
        return job

    def analyze(self, art_id):
        r = self.c.post("/analysis/static", {"artifact_id": art_id, "level": "basic"})
        self.assertEqual(r.status, 202, r.body)
        job = self.wait(r.json()["job"]["id"])
        self.assertIn(job["state"], ("completed", "partial"), job)
        return job

    def configure_ghidra(self):
        inst = make_ghidra(self.tmp.path)
        r = self.c.post("/deep/tools/ghidra/config", {"path": inst})
        self.assertEqual(r.status, 200, r.body)
        return inst, r.json()

    def decompile(self, art_id, investigation_id=None, expect=202, **extra):
        body = {"artifact_id": art_id, **extra}
        if investigation_id:
            body["investigation_id"] = investigation_id
        r = self.c.post("/analysis/decompile", body)
        self.assertEqual(r.status, expect, r.body)
        return r.json() if expect != 202 else self.wait(r.json()["job"]["id"])

    def investigate(self, art_id):
        r = self.c.post("/investigations", {"target": {"type": "artifact", "artifact_id": art_id}})
        self.assertEqual(r.status, 201, r.body)
        return r.json()

    def ready_artifact(self, name, data, functions=None, pseudocode=True):
        art = self.register(name, data)
        self.analyze(art["id"])
        if functions is not None:
            self.ghidra.outputs[art["sha256"]] = export_lines(functions, pseudocode=pseudo_for(functions) if pseudocode else None)
        return art

    def register_reference(self, name, data, expect=201, **prov):
        body = {"path": self.write(name, data), "vendor": "Fixture Corp", "product": "Fixture App", "version": "1.2.3.4",
                "arch": "x64", "channel": "stable", "source_note": "copied from the vendor's installer by the user"}
        body.update(prov)
        r = self.c.post("/references/register", body)
        self.assertEqual(r.status, expect, r.body)
        return r.json()

    def compare(self, art_id, ref_id, investigation_id=None, expect=202):
        body = {"artifact_id": art_id, "reference_id": ref_id}
        if investigation_id:
            body["investigation_id"] = investigation_id
        r = self.c.post("/analysis/compare", body)
        self.assertEqual(r.status, expect, r.body)
        return r.json() if expect != 202 else self.wait(r.json()["job"]["id"])

    def comparison(self, job):
        ref = next(x for x in job["result_refs"] if x["kind"] == "comparison")
        r = self.c.get(f"/comparisons/{ref['id']}")
        self.assertEqual(r.status, 200, r.body)
        return r.json()

    def all_evidence_json(self):
        rows = self.ctx.db.query("SELECT data FROM evidence")
        return "\n".join(r["data"] for r in rows)

    def assert_no_network(self):
        self.assertEqual(self.transport.sent, [])
        self.assertEqual(self.resolver.calls, [])
        self.assertEqual(self.ctx.audit.list(category="outbound")[1], 0)

    def deep_tmp_entries(self):
        base = os.path.join(self.ctx.config.data_dir, "deep_tmp")
        return os.listdir(base) if os.path.isdir(base) else []


class Gate:
    """A threading.Event pair to coordinate a runner with the test thread."""

    def __init__(self):
        self.started, self.release = threading.Event(), threading.Event()


def canon(obj):
    return canonical_json(obj).decode()
