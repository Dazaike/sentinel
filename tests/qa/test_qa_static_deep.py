"""QA audit (Agent 10 sub-audit): static analysis (peparse, worker, runner, tools, signature), deep analysis (Ghidra
adapter, decompile cache) and foundation artifact identity.

Harmless synthetic fixtures only. No sample is ever executed: the only real child processes are the parser worker
(``python -I -S -B worker.py``, fed bytes on stdin) and ``python -c`` helpers that exercise the runner's limits. Tool
runners are mocked; where the real ``run_bounded`` is used for a batch file, ``subprocess.Popen`` is patched to record
the argv and refuse to start anything. Outbound seams are fakes (``FakeTransport``/``FakeResolver``).

``test_finding_*`` tests assert the secure/contract behaviour and fail while the finding is open.
``test_ok_*`` tests document verified-secure behaviour.
"""
import ast
import base64
import ctypes
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from unittest import mock

import sentinel
import sentinel.deep as deep
import sentinel.staticanalysis as sa
from sentinel.deep import ghidra
from sentinel.staticanalysis import peparse
from sentinel.staticanalysis.peparse import ERROR_CODES, LIMITS, analyze, parse_pe
from sentinel.staticanalysis.runner import ENV_KEYS, WORKER_PATH, RunResult, run_bounded
from sentinel.staticanalysis.signature import build_argv as sig_argv
from sentinel.staticanalysis.tools import SPECS
from sentinel.staticanalysis.workerio import MAX_OUTPUT, WorkerError, run_worker, validate_output
from tests.deep.helpers import (ART_FUNCTIONS, DeepTestCase, PopenSpy, export_lines, make_ghidra, pseudo_for,
                                reference_pe, sig_doc)
from tests.staticanalysis import pegen
from tests.support import AppEnv, FakeResolver, FakeTransport

MANIFEST = '<assembly><trustInfo><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/>' \
           '</requestedPrivileges></trustInfo></assembly>'
CMD_META = set('"&|%^<>!()\r\n\'`;,=')
BATCH_SAFE_ARG = __import__("re").compile(r"^[A-Za-z0-9 _.\-\\:]+$")
SENTINEL_DIR = os.path.dirname(os.path.abspath(sentinel.__file__))


# -- helpers -------------------------------------------------------------------------------------------------------

def bounded(fn, timeout_s):
    """Run ``fn`` in a daemon thread; return (finished, result, exception)."""
    box = {}

    def go():
        try:
            box["result"] = fn()
        except BaseException as e:  # noqa: BLE001 - reported to the test
            box["exc"] = e
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(timeout_s)
    return not t.is_alive(), box.get("result"), box.get("exc")


def seed_a():
    return pegen.build_pe(imports=pegen.HARMLESS_IMPORTS, exports=["ExportA", "ExportB"], manifest=MANIFEST,
                          version={"ProductName": "Fixture", "CompanyName": "Fixture Corp"},
                          strings=["http://malware.example.invalid/p", "fixture string one"],
                          delay_imports={"DELAY.dll": ["DelayedFn"]})


def seed_b():
    return pegen.build_pe(pe64=True, dll=True, imports={"K.dll": ["A", 5]}, exports=["X"], version={"ProductName": "P"},
                          delay_imports={"D.dll": ["B"]}, certificate=b"\x01" * 16, overlay=b"OVERLAY" * 8)


def rva2off(data, rva):
    for s in parse_pe(data)[0]["sections"]:
        if s["virtual_address"] <= rva < s["virtual_address"] + max(s["virtual_size"], s["raw_size"]):
            return s["raw_offset"] + rva - s["virtual_address"]
    raise AssertionError(f"rva {rva:#x} not mapped")


def ddir(data, i, pe64=False):
    return struct.unpack_from("<II", data, pegen.data_dir_offset(i, pe64))


def p32(data, off, v):
    return pegen.patch(data, off, struct.pack("<I", v))


def p16(data, off, v):
    return pegen.patch(data, off, struct.pack("<H", v))


def overlapped_sections(n_bytes, nsec=96):
    """``nsec`` section headers that all map the whole file (raw ptr 0, raw size = file size)."""
    buf = bytearray(pegen.build_pe())
    buf += bytearray(n_bytes - len(buf))
    st = pegen.section_table_offset()
    struct.pack_into("<H", buf, pegen.NSEC_OFF, nsec)
    for i in range(nsec):
        struct.pack_into("<8sIIIIIIHHI", buf, st + 40 * i, b".s%02d" % i, n_bytes, 0x1000 * (i + 1), n_bytes, 0, 0, 0,
                         0, 0, 0x60000020)
    return bytes(buf)


def check_doc(tc, data, doc, label):
    tc.assertTrue(doc["ok"], label)
    tc.assertTrue(doc["pe"] is not None or doc["pe_error"] is not None or not doc["is_mz"], label)
    if doc["pe_error"] is not None:
        tc.assertIn(doc["pe_error"]["code"], ERROR_CODES, label)
    # the parent's schema must accept whatever the worker would emit; otherwise a crafted file turns into
    # worker_invalid_output (a failed analysis) instead of a malformed/parsed result
    validate_output(json.loads(json.dumps(doc)), size=len(data), max_strings=LIMITS["max_strings"],
                    max_string_len=LIMITS["max_string_len"])


def rewrite_same_size(path, mutate):
    """In-place same-size rewrite that keeps the file id and restores atime/mtime. Returns the original bytes."""
    st = os.stat(path)
    with open(path, "rb") as fh:
        orig = fh.read()
    new = mutate(orig)
    assert len(new) == len(orig) and new != orig
    with open(path, "r+b") as fh:
        fh.write(new)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    return orig


def flip_last_byte(b):
    return b[:-1] + bytes([b[-1] ^ 0x01])


def sha(b):
    return hashlib.sha256(b).hexdigest()


# -- 1. malformed PE fuzzing ---------------------------------------------------------------------------------------

class PeFuzzTests(unittest.TestCase):
    def test_ok_truncation_at_every_offset(self):
        seeds = [seed_a(), seed_b()]

        def go():
            worst = 0.0
            for s in seeds:
                for i in range(len(s) + 1):
                    t = time.monotonic()
                    doc = analyze(s[:i])
                    worst = max(worst, time.monotonic() - t)
                    check_doc(self, s[:i], doc, f"truncated at {i}")
            return worst
        done, worst, exc = bounded(go, 120)
        self.assertTrue(done, "truncation sweep did not finish in 120 s")
        self.assertIsNone(exc, repr(exc))
        self.assertLess(worst, 2.0)

    def structural_cases(self):
        a, b = seed_a(), seed_b()
        cases = {"empty": (b"", None), "mz_only": (b"MZ", "truncated"), "mz_header_only": (a[:0x40], "bad_dos_header")}
        for name, v, code in (("past_eof", len(a) + 100, "bad_dos_header"), ("negative", 0xFFFFFFFF, "bad_dos_header"),
                              ("huge", 0x7FFFFFFF, "bad_dos_header"), ("zero", 0, "bad_dos_header"),
                              ("near_eof", len(a) - 2, "truncated"), ("self", 0x3C, None)):
            cases["e_lfanew_" + name] = (p32(a, 0x3C, v), code)
        cases["nsec_ffff"] = (p16(a, pegen.NSEC_OFF, 0xFFFF), None)
        cases["nsec_zero"] = (p16(a, pegen.NSEC_OFF, 0), None)
        cases["opt_size_ffff"] = (p16(a, pegen.COFF_OFF + 16, 0xFFFF), None)
        cases["opt_size_small"] = (p16(a, pegen.COFF_OFF + 16, 8), "bad_optional_header")
        st = pegen.section_table_offset()
        cases["sec_raw_overflow"] = (p32(p32(a, st + 20, 0xFFFFFFFF), st + 16, 0xFFFFFFFF), None)
        cases["sec_virtual_cover_all"] = (p32(p32(a, st + 12, 0), st + 8, 0xFFFFFFFF), None)
        cases["sec_all_same_raw"] = (p32(p32(p32(a, st + 20, 0x400), st + 40 + 20, 0x400), st + 80 + 20, 0x400), None)
        # import directory loops: descriptor whose thunk table and name point at the descriptor itself
        irva = ddir(a, 1)[0]
        ioff = rva2off(a, irva)
        cases["import_self_loop"] = (pegen.patch(a, ioff, struct.pack("<IIIII", irva, 0, 0, irva, irva)), None)
        cases["import_thunk_ffffffff"] = (pegen.patch(a, ioff, struct.pack("<IIIII", 0xFFFFFFF0, 0, 0, 0xFFFFFFF0, 0)), None)
        # unterminated, self-referencing descriptor table (2000 descriptors) appended inside an enlarged .rdata
        rd = parse_pe(a)[0]["sections"][1]
        extra_off = len(a)
        table_rva = rd["virtual_address"] + (extra_off - rd["raw_offset"])
        desc = struct.pack("<IIIII", table_rva, 0, 0, table_rva, table_rva) * 2000
        big = bytearray(a + desc)
        new_size = len(big) - rd["raw_offset"]
        struct.pack_into("<II", big, st + 40 + 8, new_size, rd["virtual_address"])  # .rdata VirtualSize, VA
        struct.pack_into("<I", big, st + 40 + 16, new_size)  # .rdata SizeOfRawData
        struct.pack_into("<II", big, pegen.data_dir_offset(1), table_rva, len(desc))
        cases["import_unterminated_2000"] = (bytes(big), None)
        drva = ddir(a, 13)[0]
        doff = rva2off(a, drva)
        cases["delay_import_self_loop"] = (pegen.patch(a, doff, struct.pack("<IIIIIIII", 1, drva, 0, drva, drva, 0, 0, 0)), None)
        # resource directory loops / nesting / width
        rrva = ddir(a, 2)[0]
        root = rva2off(a, rrva)
        name_rel = struct.unpack_from("<I", a, root + 20)[0] & 0x7FFFFFFF
        lang_rel = struct.unpack_from("<I", a, root + name_rel + 20)[0] & 0x7FFFFFFF
        cases["res_root_self_loop"] = (p32(a, root + 20, 0x80000000), None)
        cases["res_two_node_cycle"] = (p32(a, root + name_rel + 20, 0x80000000), None)
        cases["res_deeper_than_three"] = (p32(a, root + lang_rel + 20, 0x80000000 | name_rel), None)
        cases["res_wide_ffff"] = (p16(p16(a, root + 12, 0xFFFF), root + 14, 0xFFFF), None)
        cases["res_name_out_of_file"] = (p32(a, root + 16, 0xFFFFFFFF), None)
        cases["res_child_out_of_file"] = (p32(a, root + 20, 0xFFFFFFFF), None)
        # exports
        erva = ddir(a, 0)[0]
        eoff = rva2off(a, erva)
        cases["exports_counts_ffffffff"] = (pegen.patch(a, eoff + 20, struct.pack("<II", 0xFFFFFFFF, 0xFFFFFFFF)), None)
        cases["exports_tables_ffffffff"] = (pegen.patch(a, eoff + 28, struct.pack("<III", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)), None)
        cases["exports_tables_self"] = (pegen.patch(a, eoff + 20, struct.pack("<IIIII", 0xFFFF, 0xFFFF, erva, erva, erva)), None)
        # misc directories
        cases["debug_size_ffffffff"] = (pegen.patch(a, pegen.data_dir_offset(6), struct.pack("<II", erva, 0xFFFFFFFF)), None)
        cases["tls_into_rdata"] = (pegen.patch(a, pegen.data_dir_offset(9), struct.pack("<II", erva, 0x18)), None)
        cases["cert_ffffffff"] = (pegen.patch(a, pegen.data_dir_offset(4), struct.pack("<II", 0xFFFFFFF0, 0xFFFFFFF0)), None)
        cases["nrva_ffffffff"] = (p32(a, pegen.OPT_OFF + 92, 0xFFFFFFFF), None)
        cases["pe64_nsec_ffff"] = (p16(b, pegen.NSEC_OFF, 0xFFFF), None)
        return cases

    def test_ok_structural_cases_bounded_typed_and_schema_valid(self):
        cases = self.structural_cases()
        tracemalloc.start()
        try:
            for name, (data, code) in cases.items():
                with self.subTest(case=name):
                    t = time.monotonic()
                    done, doc, exc = bounded(lambda d=data: analyze(d), 20)
                    self.assertTrue(done, f"{name}: parser did not return within 20 s")
                    self.assertIsNone(exc, f"{name}: {exc!r}")
                    self.assertLess(time.monotonic() - t, 5.0, name)
                    check_doc(self, data, doc, name)
                    if code:
                        self.assertEqual((doc["pe_error"] or {}).get("code"), code, name)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 64 * 1024 * 1024, "parser memory not bounded for small hostile inputs")
        pe = analyze(cases["res_root_self_loop"][0])["pe"]
        self.assertTrue(any("loop" in x for x in pe["anomalies"]))
        pe = analyze(cases["nsec_ffff"][0])["pe"]
        self.assertLessEqual(len(pe["sections"]), LIMITS["max_sections"])
        pe = analyze(cases["import_unterminated_2000"][0])["pe"]
        self.assertLessEqual(pe["import_dll_count"], LIMITS["max_import_dlls"] + 1)

    def test_ok_seeded_bit_flip_fuzz_300(self):
        rng = random.Random(1234)
        seeds = [seed_a(), seed_b()]

        def go():
            bad = []
            for i in range(300):
                buf = bytearray(rng.choice(seeds))
                for _ in range(rng.randint(1, 32)):
                    pos = rng.randrange(0x400) if rng.random() < 0.7 else rng.randrange(len(buf))
                    buf[pos] ^= 1 << rng.randrange(8)
                if rng.random() < 0.1:
                    buf = buf[:rng.randrange(len(buf))]
                try:
                    check_doc(self, bytes(buf), analyze(bytes(buf)), f"flip case {i}")
                except Exception as e:  # noqa: BLE001
                    bad.append((i, repr(e)[:200]))
            return bad
        done, bad, exc = bounded(go, 120)
        self.assertTrue(done, "fuzz loop hung")
        self.assertIsNone(exc, repr(exc))
        self.assertEqual(bad, [])

    def test_finding_overlapping_sections_amplify_parser_work(self):
        """Expected: parser work is linear in the file size (each byte hashed for entropy a bounded number of times).
        Actual: every section's entropy is computed over its raw range, so 96 section headers that all map the whole
        file make peparse scan the file ~97 times. Measured in-process on this host: 16 MiB file, 96 overlapping
        sections = 29.3 s vs 0.9 s for 1 section (~1.8 s/MiB). Extrapolated [INFERENCE]: a 64 MiB file
        (default static.max_file_bytes) needs ~117 s in-process, i.e. at/over the default 120 s worker timeout, so
        a crafted sample can force static analysis to fail with worker_timeout (analysis evasion / CPU DoS)."""
        data = overlapped_sections(256 * 1024)
        scanned = [0]
        real = peparse.entropy

        def counting(buf, ranges=None):
            for a, b in (ranges or [(0, len(buf))]):
                scanned[0] += max(0, b - a)
            return real(buf, ranges)
        with mock.patch.object(peparse, "entropy", counting):
            doc = analyze(data)
        check_doc(self, data, doc, "overlapped")
        self.assertEqual(len(doc["pe"]["sections"]), 96)
        ratio = scanned[0] / len(data)
        self.assertLessEqual(ratio, 4.0, f"entropy scanned {ratio:.1f}x the file size")


# -- 2. worker isolation and limits --------------------------------------------------------------------------------

class WorkerIsolationTests(unittest.TestCase):
    def test_ok_worker_argv_env_and_limits(self):
        calls = []

        def rec(argv, **kw):
            calls.append((list(argv), kw))
            return run_bounded(argv, **kw)
        data = seed_a()
        secrets = {"OPENAI_API_KEY": "sk-qa-not-real", "HTTPS_PROXY": "http://proxy.invalid:1", "SENTINEL_TOKEN": "t0k"}
        with mock.patch.dict(os.environ, secrets):
            doc, lims = run_worker(data, min_string_len=5, max_strings=20000, timeout_s=60, memory_mb=1024, runner=rec)
        self.assertIsNotNone(doc["pe"])
        argv, kw = calls[0]
        self.assertEqual(argv, [sys.executable, "-I", "-S", "-B", WORKER_PATH])
        self.assertFalse(any(isinstance(a, str) and ("sentinel-static" in a or a.endswith(".exe") and a != sys.executable)
                             for a in argv[1:]))
        self.assertEqual((kw["single_process"], kw["ui_restricted"], kw["memory_mb"], kw["timeout_s"], kw["max_stdout"]),
                         (True, True, 1024, 60, MAX_OUTPUT))
        self.assertLessEqual(set(kw["env"]), {k for k in os.environ if k.upper() in ENV_KEYS} | {"PATH"})
        for k in secrets:
            self.assertNotIn(k, kw["env"])
        self.assertEqual(kw["env"]["PATH"].split(os.pathsep)[0].lower(),
                         os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32").lower())
        header, body = kw["input_bytes"]
        self.assertEqual(json.loads(header)["size"], len(data))
        self.assertIs(body, data)  # the verified buffer itself, never a path
        self.assertEqual(lims, [])  # contained in a job object on this host

    def test_ok_runner_output_cap_kills_and_truncates(self):
        t = time.monotonic()
        res = run_bounded([sys.executable, "-I", "-S", "-c", "import sys\nwhile True: sys.stdout.write('A' * 65536)"],
                          timeout_s=20, max_stdout=1 << 20)
        self.assertTrue(res.output_exceeded)
        self.assertFalse(res.timed_out)
        self.assertLessEqual(len(res.stdout), 1 << 20)
        self.assertLess(time.monotonic() - t, 15)
        self.assertTrue(res.contained)

    def test_ok_runner_timeout_kills(self):
        t = time.monotonic()
        res = run_bounded([sys.executable, "-I", "-S", "-c", "import time; time.sleep(60)"], timeout_s=1)
        self.assertTrue(res.timed_out)
        self.assertIsNotNone(res.returncode)  # process was killed and reaped
        self.assertLess(time.monotonic() - t, 10)

    def test_ok_worker_timeout_on_large_valid_input_is_typed(self):
        """Real worker on a valid 32 MiB PE (seed PE + 32 MiB pseudo-random overlay; about 2.0 s end to end on this
        machine, measured with a 60 s limit) with a 0.25 s limit: killed and typed ``worker_timeout``. Independent of
        the QA-31 amplification, which the fix removed."""
        rng = random.Random(7)
        data = seed_a() + bytes(rng.getrandbits(8) for _ in range(1 << 20)) * 32
        t = time.monotonic()
        with self.assertRaises(WorkerError) as cm:
            run_worker(data, min_string_len=5, max_strings=20000, timeout_s=0.25, memory_mb=1024)
        self.assertEqual(cm.exception.code, "worker_timeout")
        self.assertLess(time.monotonic() - t, 15)

    def test_ok_real_worker_on_hostile_cases(self):
        a = seed_a()
        cases = [a[:pegen.OPT_OFF + 10], p32(a, 0x3C, 0xFFFFFFFF), p16(a, pegen.NSEC_OFF, 0xFFFF),
                 bytes(x ^ 0x5A if i >= 0x40 and i % 97 == 0 else x for i, x in enumerate(a))]
        for i, data in enumerate(cases):
            with self.subTest(case=i):
                doc, _ = run_worker(data, min_string_len=5, max_strings=20000, timeout_s=30, memory_mb=1024)
                self.assertTrue(doc["pe"] is not None or doc["pe_error"] is not None)

    def test_ok_worker_failures_are_typed(self):
        def fake(res):
            return lambda argv, **kw: res
        for res, code in ((RunResult(None, b"", b"", timed_out=True), "worker_timeout"),
                          (RunResult(None, b"{" * 10, b"", output_exceeded=True), "worker_output_limit"),
                          (RunResult(1, b"", b"Traceback ... MemoryError"), "worker_memory"),
                          (RunResult(3, b"garbage", b""), "worker_failed"),
                          (RunResult(0, b'{"v":1,"ok":true}', b""), "worker_invalid_output"),
                          (RunResult(0, b'{"v":1,"ok":false,"error":{"code":"rm -rf","message":"x"}}', b""), "worker_failed")):
            with self.subTest(code=code):
                with self.assertRaises(WorkerError) as cm:
                    run_worker(b"MZ", min_string_len=5, max_strings=10, timeout_s=5, memory_mb=128, runner=fake(res))
                self.assertEqual(cm.exception.code, code)

    def test_ok_uncontained_worker_is_disclosed(self):
        real = run_bounded

        def uncontained(argv, **kw):
            r = real(argv, **kw)
            r.contained, r.containment_error = False, "job object unavailable: test"
            return r
        _, lims = run_worker(seed_a(), min_string_len=5, max_strings=100, timeout_s=30, memory_mb=1024, runner=uncontained)
        self.assertTrue(any("without job-object containment" in x for x in lims))


class SubprocessSourceScanTests(unittest.TestCase):
    """Every process-creation API under sentinel/: only staticanalysis/runner.py, sandbox/host.py (allow-listed tools) and agent/service.py (the user-enabled autonomous agent, runs omp) may start processes, shell=False."""

    EXEC_ATTRS = {"system", "popen", "startfile", "spawnl", "spawnle", "spawnlp", "spawnv", "spawnve", "spawnvp",
                  "execv", "execve", "execl", "execlp", "execvp", "posix_spawn", "ShellExecuteW", "ShellExecuteA",
                  "ShellExecuteExW", "CreateProcessW", "CreateProcessA", "WinExec", "CreateProcessAsUserW"}

    def scan(self):
        found = []
        for root, _, files in os.walk(SENTINEL_DIR):
            for f in files:
                if not f.endswith(".py"):
                    continue
                path = os.path.join(root, f)
                rel = os.path.relpath(path, SENTINEL_DIR).replace("\\", "/")
                with open(path, encoding="utf-8") as fh:
                    tree = ast.parse(fh.read(), path)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for n in node.names:
                            if n.name.split(".")[0] in ("subprocess", "pty"):
                                found.append((rel, node.lineno, "import " + n.name, None))
                    elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in ("subprocess", "pty"):
                        found.append((rel, node.lineno, "from " + node.module, None))
                    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                        fn = node.func
                        base = fn.value.id if isinstance(fn.value, ast.Name) else None
                        if base == "subprocess" or fn.attr in self.EXEC_ATTRS:
                            shell = next((k.value for k in node.keywords if k.arg == "shell"), None)
                            shell = shell.value if isinstance(shell, ast.Constant) else ("dynamic" if shell else None)
                            found.append((rel, node.lineno, f"{base}.{fn.attr}", shell))
        return found

    def test_ok_only_sanctioned_modules_create_processes_with_shell_false(self):
        found = self.scan()
        calls = sorted((f for f in found if not f[2].startswith(("import", "from"))), key=lambda f: (f[0], f[1]))
        self.assertEqual([(f[0], f[2]) for f in calls], [("agent/service.py", "subprocess.Popen"), ("agent/service.py", "subprocess.run"),
                                                          ("sandbox/host.py", "subprocess.run"), ("staticanalysis/runner.py", "subprocess.Popen")], found)
        self.assertEqual([f[3] for f in calls], [False, False, False, False])
        self.assertEqual({f[0] for f in found if f[2].startswith(("import", "from"))}, {"staticanalysis/runner.py", "sandbox/host.py", "agent/service.py"})


# -- app-level: tool pinning, BatBadBut, cache, TOCTOU, never-executes ----------------------------------------------

class QaAppTests(DeepTestCase):
    def setUp(self):
        super().setUp()
        self.tooldir = os.path.join(self.tmp.path, "tools")
        os.makedirs(self.tooldir)
        self.tool_calls = []
        self.tool_hook = None
        self.static.tools.runner = self._tool_runner

    def _tool_runner(self, argv, **kw):
        self.tool_calls.append({"argv": list(argv), **kw})
        if "--version" in argv:
            return RunResult(0, b"capa v7.0.1\n", b"")
        if self.tool_hook:
            self.tool_hook(argv)
        return RunResult(0, json.dumps({"meta": {}, "rules": {}}).encode(), b"", contained=True)

    def make_capa(self):
        p = os.path.join(self.tooldir, "capa.exe")
        with open(p, "wb") as fh:
            fh.write(pegen.build_pe(strings=["fake capa tool"]))
        r = self.c.post("/tools/capa/config", {"path": p})
        self.assertEqual(r.status, 200, r.body)
        r = self.c.post("/tools/capa/test", {})
        self.assertEqual(r.status, 202, r.body)
        job = self.wait(r.json()["job"]["id"])
        self.assertEqual(job["state"], "completed", job)
        return p

    def submit_static(self, aid, level="basic"):
        r = self.c.post("/analysis/static", {"artifact_id": aid, "level": level})
        self.assertEqual(r.status, 202, r.body)
        return self.wait(r.json()["job"]["id"])

    def code(self, r):
        return r.json()["error"]["details"]["errors"][0]["code"]

    # 3. tool path pinning -----------------------------------------------------------------------------------------

    def test_ok_static_tool_config_rejects_unsafe_paths(self):
        def put(name, data):
            p = os.path.join(self.tooldir, name)
            with open(p, "wb") as fh:
                fh.write(data)
            return p
        good = put("capa.exe", pegen.build_pe())
        system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        cases = {
            r"\\attacker.invalid\share\capa.exe": "unc_path",
            "tools\\capa.exe": "not_absolute",
            self.tooldir + "\\..\\tools\\capa.exe": "ambiguous_path",
            self.tooldir + "\\..\\..\\..\\Windows\\System32\\cmd.exe": "ambiguous_path",
            put("capa.bat", b"@echo off\r\ncalc.exe\r\n"): "not_exe",
            put("capa.cmd", b"@echo off\r\ncalc.exe\r\n"): "not_exe",
            put("capa.exe.bat", b"@echo off\r\n"): "not_exe",
            put("capa-script.exe", b"@echo off\r\ncalc.exe\r\n"): "not_pe",
            put("evil.exe", pegen.build_pe()): "unexpected_tool_name",
            os.path.join(system32, "cmd.exe"): "unexpected_tool_name",
            os.path.join(system32, "WindowsPowerShell", "v1.0", "powershell.exe"): "unexpected_tool_name",
            good + ":ads": "alternate_data_stream",
            os.path.join(self.tooldir, "nope", "capa.exe"): "missing",
        }
        for path, code in cases.items():
            with self.subTest(path=path):
                r = self.c.post("/tools/capa/config", {"path": path})
                self.assertEqual(r.status, 422, r.body)
                self.assertEqual(self.code(r), code)
        self.assertEqual(self.tool_calls, [])

    def test_ok_static_tool_rehashed_before_run_even_if_size_and_mtime_unchanged(self):
        capa = self.make_capa()
        art = self.register("sample.exe", reference_pe())
        rewrite_same_size(capa, flip_last_byte)
        self.assertEqual(self.c.get("/tools/capa").json()["status"], "ok")  # listing is stat-based only
        job = self.submit_static(art["id"], "advanced")
        self.assertIn(job["state"], ("partial", "completed"), job)
        tools = {t["id"]: t for t in self.c.get(f"/artifacts/{art['id']}/static").json()["tools"]}
        self.assertEqual(tools["capa"]["status"], "unavailable")
        self.assertFalse([c for c in self.tool_calls if art["path"] in c["argv"]], "changed tool was executed")
        self.assertEqual(self.c.get("/tools/capa").json()["status"], "changed")
        self.assertEqual(self.ctx.audit.list(category="execution", action="static.tool.changed")[1], 1)

    def test_ok_ghidra_config_rejects_unsafe_paths(self):
        cases = {}
        for name in ("gh&idra", "gh%PATH%idra", "gh^idra", "gh!idra", "gh(1)idra", "gh'idra", "gh,idra;x", "gh=idra",
                     "gh`idra"):
            cases[make_ghidra(self.tmp.path, name=name)] = "unsafe_path_characters"
        good = make_ghidra(self.tmp.path, name="ghidra_ok")
        evil = os.path.join(self.tmp.path, "evil.bat")
        with open(evil, "w") as fh:
            fh.write("@echo off\r\n")
        stray = os.path.join(self.tmp.path, "stray")
        os.makedirs(stray)
        with open(os.path.join(stray, "analyzeHeadless.bat"), "w") as fh:
            fh.write("@echo off\r\n")
        empty = os.path.join(self.tmp.path, "empty_install")
        os.makedirs(os.path.join(empty, "support"))
        os.makedirs(os.path.join(empty, "Ghidra"))
        cases.update({
            r"\\attacker.invalid\share\ghidra": "unc_path",
            "ghidra_ok": "not_absolute",
            good + "\\..\\ghidra_ok": "ambiguous_path",
            evil: "not_directory",
            os.path.join(stray, "analyzeHeadless.bat"): "unexpected_layout",
            empty: "missing",
            good + "\\support\\analyzeHeadless.bat:x": "alternate_data_stream",
        })
        for path, code in cases.items():
            with self.subTest(path=path):
                r = self.c.post("/deep/tools/ghidra/config", {"path": path})
                self.assertEqual(r.status, 422, r.body)
                self.assertEqual(self.code(r), code)
        self.assertFalse(self.c.get("/deep/tools/ghidra").json()["configured"])
        self.assertEqual(self.ghidra.calls, [])

    def test_ok_ghidra_pins_rechecked_even_if_size_and_mtime_unchanged(self):
        inst, _ = self.configure_ghidra()
        art = self.ready_artifact("sample.exe", reference_pe(), ART_FUNCTIONS)
        rewrite_same_size(os.path.join(inst, "support", "analyzeHeadless.bat"), lambda b: b.replace(b"fixture", b"FIXTURE"))
        job = self.decompile(art["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("blocked", "feature_unavailable"), job)
        self.assertEqual(self.ghidra.calls, [])
        self.assertEqual(self.c.get("/deep/tools/ghidra").json()["status"], "changed")
        self.assertEqual(self.ctx.audit.list(category="execution", action="deep.tool.changed")[1], 1)

    # 4. BatBadBut --------------------------------------------------------------------------------------------------

    def test_ok_batbadbut_ghidra_argv_has_no_cmd_metacharacters(self):
        """Artifacts with cmd metacharacters in their names; the real run_bounded is used and Popen is patched to
        record the argv and refuse to start: nothing sample-derived reaches the batch-file command line."""
        inst, item = self.configure_ghidra()
        names = ["a&calc.exe", "a%PATH%.exe", "a^b.exe", "a!x!.exe", "a(1);b,c=d.exe", "a'b`c.exe"]
        arts = [self.ready_artifact(n, reference_pe(strings=[f"fixture {i}"])) for i, n in enumerate(names)]
        self.deep["tool"].runner = run_bounded
        seen = []

        def refuse(args, *a, **kw):
            seen.append({"argv": list(args), "shell": kw.get("shell")})
            raise OSError("process creation refused by QA test")
        with mock.patch.object(subprocess, "Popen", side_effect=refuse):
            jobs = [self.decompile(x["id"]) for x in arts]
        for art, job in zip(arts, jobs):
            self.assertEqual((job["state"], job["error"]["code"]), ("failed", "tool_start_failed"), job)
        self.assertEqual(len(seen), len(arts))
        for art, call in zip(arts, seen):
            argv = call["argv"]
            self.assertIs(call["shell"], False)
            self.assertEqual(argv[0], item["headless_path"])
            self.assertTrue(argv[0].lower().endswith(".bat"))
            for a in argv:
                self.assertRegex(a, BATCH_SAFE_ARG)
                self.assertFalse(CMD_META & set(a), a)
            self.assertNotIn(art["path"], argv)
            self.assertNotIn(art["display_name"], " ".join(argv))
            self.assertEqual(os.path.basename(argv[argv.index("-import") + 1]), "sample.bin")
            cmdline = subprocess.list2cmdline(argv)
            self.assertFalse(CMD_META - {'"'} & set(cmdline), cmdline)

    def test_ok_batbadbut_unsafe_data_dir_refuses_to_run(self):
        dd = os.path.realpath(tempfile.mkdtemp(prefix="sentinel&qa%x^"))
        self.addCleanup(shutil.rmtree, dd, True)
        env = AppEnv(packages=[sa, deep], data_dir=dd, transport=FakeTransport(), resolver=FakeResolver({})).__enter__()
        self.addCleanup(env.__exit__, None, None, None)
        ctx, c = env.ctx, env.client
        ctx.services["staticanalysis"].signature.runner = lambda argv, timeout_s: RunResult(0, json.dumps(sig_doc()).encode(), b"")
        calls = []
        ctx.services["deep"]["tool"].runner = lambda argv, **kw: calls.append(argv) or RunResult(0, b"", b"")
        r = c.post("/artifacts", {"path": self.write("x.exe", reference_pe())})
        self.assertEqual(r.status, 201, r.body)
        aid = r.json()["id"]
        r = c.post("/analysis/static", {"artifact_id": aid})
        self.assertIn(ctx.jobs.wait(r.json()["job"]["id"], 60)["state"], ("completed", "partial"))
        self.assertEqual(c.post("/deep/tools/ghidra/config", {"path": make_ghidra(self.tmp.path)}).status, 200)
        r = c.post("/analysis/decompile", {"artifact_id": aid})
        self.assertEqual(r.status, 202, r.body)
        job = ctx.jobs.wait(r.json()["job"]["id"], 60)
        self.assertEqual((job["state"], job["error"]["code"]), ("blocked", "feature_unavailable"), job)
        self.assertEqual(calls, [])

    def test_ok_static_tools_and_signature_never_go_through_cmd(self):
        self.make_capa()
        art = self.register("a&calc^%PATH%.exe", reference_pe())
        sig = []
        orig = self.static.signature.runner
        self.static.signature.runner = lambda argv, timeout_s: sig.append(list(argv)) or orig(argv, timeout_s)
        job = self.submit_static(art["id"], "advanced")
        self.assertEqual(job["state"], "completed", job)
        runs = [c["argv"] for c in self.tool_calls if "--version" not in c["argv"]]
        self.assertEqual(len(runs), 1)
        self.assertTrue(runs[0][0].lower().endswith(".exe"))  # CreateProcess on a PE: no cmd.exe re-parsing
        self.assertEqual(runs[0][-1], art["path"])  # one argv element, data position
        for spec in SPECS.values():
            self.assertNotEqual(spec.run_args("C:\\s.exe", [])[0], "C:\\s.exe")
        argv = sig[0]
        self.assertTrue(argv[0].lower().endswith("powershell.exe"))
        self.assertNotIn(art["path"], argv)
        self.assertEqual(base64.b64decode(argv[argv.index("-PathB64") + 1]).decode(), art["path"])
        self.assertRegex(sig_argv("C:\\x\\a&b\".exe", "powershell.exe")[-1], r"^[A-Za-z0-9+/=]+$")

    # 5. cache invalidation -----------------------------------------------------------------------------------------

    def test_ok_static_cache_detects_same_size_same_mtime_change(self):
        art = self.register("sample.exe", reference_pe())
        first = self.submit_static(art["id"])
        self.assertEqual(first["state"], "completed", first)
        rewrite_same_size(art["path"], flip_last_byte)
        job = self.submit_static(art["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("blocked", "artifact_changed"), job)
        st = self.c.get(f"/artifacts/{art['id']}/static").json()
        self.assertEqual(st["status"], "failed")
        self.assertEqual(self.c.get(f"/artifacts/{art['id']}").json()["status"], "changed")
        r = self.c.post("/analysis/static", {"artifact_id": art["id"]})
        self.assertEqual(r.status, 409, r.body)

    def test_ok_decompile_cache_detects_same_size_same_mtime_change(self):
        self.configure_ghidra()
        art = self.ready_artifact("sample.exe", reference_pe(), ART_FUNCTIONS)
        self.assertEqual(self.decompile(art["id"])["state"], "completed")
        rewrite_same_size(art["path"], flip_last_byte)
        job = self.decompile(art["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("blocked", "artifact_changed"), job)
        self.assertEqual(len(self.ghidra.calls), 1)

    def test_finding_deep_functions_of_changed_artifact_served_unmarked(self):
        """Expected (contract: results carry status/limitations; "Unknown is not clean"): once the artifact's bytes
        changed, GET /artifacts/:id/functions and /functions/:fid either refuse or mark the data as describing the
        previously registered bytes (artifact_status / sha256 / limitation), as GET /decompilations/:id does.
        Actual: both return 200 with status "completed" and no artifact_status, sha256 or changed-artifact
        limitation (decompile.py functions()/function(); deep/__init__.py list_functions), so a client sees the old
        functions and pseudocode as current for the changed file."""
        self.configure_ghidra()
        art = self.ready_artifact("sample.exe", reference_pe(), ART_FUNCTIONS)
        self.assertEqual(self.decompile(art["id"])["state"], "completed")
        rewrite_same_size(art["path"], flip_last_byte)
        self.assertEqual(self.decompile(art["id"])["state"], "blocked")
        r = self.c.get(f"/artifacts/{art['id']}/functions")
        fid = r.json()["items"][0]["id"] if r.status == 200 else None
        d = self.c.get(f"/artifacts/{art['id']}/functions/{fid}") if fid else None

        def marked(resp):
            if resp is None or resp.status != 200:
                return True
            body = resp.json()
            return body.get("artifact_status") not in (None, "valid") or any(
                "artifact is now" in x.lower() for x in body.get("limitations") or [])
        unmarked = [(name, resp.json().get("status"), sorted(resp.json())) for name, resp in (("list", r), ("detail", d))
                    if not marked(resp)]
        self.assertEqual(unmarked, [])

    def test_finding_static_sub_resources_of_changed_artifact_served_unmarked(self):
        """Expected: after the artifact changed, /artifacts/:id/strings, /imports and /capabilities mark the data as
        describing the previously registered bytes (artifact_status / limitation), as GET /artifacts/:id/static does.
        Actual: 200 pages carrying only items/page/static_id/result_id (staticanalysis service.strings/imports/
        capabilities use _latest(with_result=True) and add no artifact status), so stale data looks current."""
        art = self.register("sample.exe", reference_pe())
        self.assertEqual(self.submit_static(art["id"])["state"], "completed")
        rewrite_same_size(art["path"], flip_last_byte)
        self.assertEqual(self.submit_static(art["id"])["state"], "blocked")
        self.assertNotEqual(self.c.get(f"/artifacts/{art['id']}/static").json()["artifact_status"], "valid")
        unmarked = []
        for sub in ("strings", "imports", "capabilities"):
            r = self.c.get(f"/artifacts/{art['id']}/{sub}")
            if r.status == 200:
                body = r.json()
                if body.get("artifact_status") in (None, "valid") and not any(
                        "artifact is now" in x.lower() for x in body.get("limitations") or []):
                    unmarked.append((sub, sorted(body)))
        self.assertEqual(unmarked, [])

    # 6. TOCTOU -----------------------------------------------------------------------------------------------------

    def test_ok_parser_receives_the_verified_bytes_not_a_path(self):
        art = self.register("sample.exe", reference_pe())
        got = []

        def rec(argv, **kw):
            got.append((list(argv), b"".join(kw["input_bytes"][1:])))
            return run_bounded(argv, **kw)
        self.static.worker_runner = rec
        self.assertEqual(self.submit_static(art["id"])["state"], "completed")
        argv, body = got[0]
        self.assertEqual(sha(body), art["sha256"])
        self.assertNotIn(art["path"], argv)

    def test_finding_static_tools_read_mutable_registered_path(self):
        """Expected (contract: "Bind identity to verified bytes; recheck on use"): optional tools analyse bytes bound to
        the registered identity (a verified private copy, or the path locked against writes), or the run is blocked.
        Actual: ToolManager.run passes art["path"] (service.py _analyze -> tools.run(snap, art["path"], ...)); the
        only check is ctx.artifacts.revalidate() after all tools. A swap-and-restore during the tool run (same file
        id, size and mtime) is invisible: the tool analysed different bytes and the job completes with tool status ok
        attributed to the registered SHA-256."""
        self.make_capa()
        art = self.register("sample.exe", reference_pe())
        seen = []

        def swap(argv):
            path = argv[-1]
            try:
                orig = rewrite_same_size(path, lambda b: b[:-16] + b"EVIL-SWAPPED-IN!")
            except OSError:  # a write-locked path is the secure outcome
                with open(path, "rb") as fh:
                    seen.append(sha(fh.read()))
                return
            with open(path, "rb") as fh:
                seen.append(sha(fh.read()))  # what the tool would have read
            st = os.stat(path)
            with open(path, "r+b") as fh:
                fh.write(orig)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.tool_hook = swap
        job = self.submit_static(art["id"], "advanced")
        tools = {t["id"]: t["status"] for t in self.c.get(f"/artifacts/{art['id']}/static").json()["tools"]}
        self.assertEqual(len(seen), 1)
        secure = job["state"] == "blocked" or seen[0] == art["sha256"]
        self.assertTrue(secure, f"tool analysed bytes {seen[0][:12]}… != registered {art['sha256'][:12]}…; "
                                f"job {job['state']}, tool status {tools.get('capa')}")

    def test_finding_signature_observed_on_mutable_registered_path(self):
        """Expected: the Authenticode observation describes the registered bytes (checked on a verified copy or with
        the file locked against writes during the check), or the job is blocked.
        Actual: SignatureObserver.observe(art["path"]) runs Get-AuthenticodeSignature on the live path and the only
        guard is revalidate() afterwards (service.py: sig = self.signature.observe(art["path"]); revalidate). A
        same-size swap-and-restore during the check is not detected, so e.g. a 'valid' signature observed on
        swapped-in bytes is recorded for the registered SHA-256. docs/api/static.md §5 mentions the re-verification
        but not this window."""
        art = self.register("sample.exe", reference_pe())
        seen = []

        def runner(argv, timeout_s):
            path = base64.b64decode(argv[argv.index("-PathB64") + 1]).decode()
            try:
                orig = rewrite_same_size(path, lambda b: b[:-16] + b"SIGNED-LOOKALIKE")
            except OSError:
                with open(path, "rb") as fh:
                    seen.append(sha(fh.read()))
                return RunResult(0, json.dumps(sig_doc()).encode(), b"")
            with open(path, "rb") as fh:
                seen.append(sha(fh.read()))
            st = os.stat(path)
            with open(path, "r+b") as fh:
                fh.write(orig)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
            return RunResult(0, json.dumps(sig_doc("Valid", "Authenticode")).encode(), b"")
        self.static.signature.runner = runner
        job = self.submit_static(art["id"])
        st = self.c.get(f"/artifacts/{art['id']}/static").json()
        secure = job["state"] == "blocked" or seen[0] == art["sha256"]
        self.assertTrue(secure, f"signature checked bytes {seen[0][:12]}… != registered {art['sha256'][:12]}…; job "
                                f"{job['state']}, recorded signature status {(st.get('signature') or {}).get('status')}")

    def test_ok_ghidra_reads_verified_copy_under_swap_and_restore(self):
        self.configure_ghidra()
        art = self.ready_artifact("sample.exe", reference_pe())
        seen = {}

        def swap(argv, kw, out):
            copy = argv[argv.index("-import") + 1]
            orig = rewrite_same_size(art["path"], lambda b: b[:-16] + b"EVIL-SWAPPED-IN!")
            with open(copy, "rb") as fh:
                seen["copy"] = sha(fh.read())
            seen["copy_path"] = copy
            st = os.stat(art["path"])
            with open(art["path"], "r+b") as fh:
                fh.write(orig)
            os.utime(art["path"], ns=(st.st_atime_ns, st.st_mtime_ns))
            with open(out, "wb") as fh:
                fh.write(export_lines(ART_FUNCTIONS, pseudocode=pseudo_for(ART_FUNCTIONS)))
            return RunResult(0, b"", b"", contained=True)
        self.ghidra.outputs[art["sha256"]] = swap
        job = self.decompile(art["id"])
        self.assertEqual(job["state"], "completed", job)
        self.assertEqual(seen["copy"], art["sha256"])
        self.assertTrue(seen["copy_path"].startswith(os.path.join(self.ctx.config.data_dir, "deep_tmp")))
        self.assertEqual(self.deep_tmp_entries(), [])

    # 7. never executes the sample ----------------------------------------------------------------------------------

    def test_ok_never_executes_sample_static_basic_advanced_and_decompile(self):
        self.make_capa()
        self.configure_ghidra()
        art = self.register("sample.exe", reference_pe())
        self.ghidra.outputs[art["sha256"]] = export_lines(ART_FUNCTIONS, pseudocode=pseudo_for(ART_FUNCTIONS))
        sig = []
        orig = self.static.signature.runner
        self.static.signature.runner = lambda argv, timeout_s: sig.append(list(argv)) or orig(argv, timeout_s)
        shell32 = ctypes.windll.shell32
        with PopenSpy() as spy, \
                mock.patch.object(os, "startfile", create=True) as startfile, \
                mock.patch.object(shell32, "ShellExecuteW") as shexec, \
                mock.patch.object(shell32, "ShellExecuteExW") as shexec_ex:
            self.assertEqual(self.submit_static(art["id"], "basic")["state"], "completed")
            self.assertIn(self.submit_static(art["id"], "advanced")["state"], ("completed", "partial"))
            self.assertEqual(self.decompile(art["id"])["state"], "completed")
        startfile.assert_not_called()
        shexec.assert_not_called()
        shexec_ex.assert_not_called()
        norm = os.path.normcase(art["path"])
        self.assertTrue(spy.calls, "the real parser worker should have been started")
        for c in spy.calls:  # real processes: the parser worker only
            self.assertIs(c["shell"], False)
            self.assertEqual(c["argv"][:5], [sys.executable, "-I", "-S", "-B", WORKER_PATH])
            self.assertNotIn(norm, [os.path.normcase(a) for a in c["argv"]])
        for c in self.tool_calls:
            self.assertNotEqual(os.path.normcase(c["argv"][0]), norm)
            self.assertTrue(os.path.basename(c["argv"][0]).lower().startswith("capa"))
        for argv in sig:
            self.assertTrue(argv[0].lower().endswith("powershell.exe"))
            self.assertNotIn(art["path"], argv)
        self.assertEqual(len(self.ghidra.calls), 1)
        gargv = self.ghidra.calls[0]["argv"]
        self.assertTrue(gargv[0].lower().endswith("analyzeheadless.bat"))
        self.assertNotIn(art["path"], gargv)
        self.assert_no_network()


if __name__ == "__main__":
    unittest.main()
