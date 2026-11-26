"""Bounded subprocess runner (timeouts, caps, job-object limits) and the real isolated parser worker."""
import json
import os
import sys
import unittest
from unittest import mock

from sentinel.staticanalysis import runner, workerio
from sentinel.staticanalysis.runner import RunResult, run_bounded, worker_argv
from sentinel.staticanalysis.workerio import WorkerError, run_worker
from tests.staticanalysis import pegen
from tests.staticanalysis.helpers import PopenSpy

PY = [sys.executable, "-I", "-S", "-c"]


class RunnerTests(unittest.TestCase):
    def test_argv_must_be_list_of_strings(self):
        with self.assertRaises(TypeError):
            run_bounded("python -c pass")
        with self.assertRaises(TypeError):
            run_bounded([sys.executable, 1])
        with self.assertRaises(TypeError):
            run_bounded([])

    def test_timeout_kills(self):
        r = run_bounded(PY + ["import time; time.sleep(30)"], timeout_s=1)
        self.assertTrue(r.timed_out)
        self.assertLess(r.duration_s, 10)
        self.assertNotEqual(r.returncode, 0)

    def test_stdout_cap_and_stderr_tail(self):
        r = run_bounded(PY + ["import sys; sys.stdout.write('x' * 2000000)"], timeout_s=20, max_stdout=1000)
        self.assertTrue(r.output_exceeded)
        self.assertEqual(len(r.stdout), 1000)
        r = run_bounded(PY + ["import sys; sys.stderr.write('a' * 100000 + 'END')"], timeout_s=20, max_stderr=100)
        self.assertFalse(r.output_exceeded)
        self.assertEqual(len(r.stderr), 100)
        self.assertTrue(r.stderr.endswith(b"END"))

    def test_stdin_chunks(self):
        r = run_bounded(PY + ["import sys; d = sys.stdin.buffer.read(); sys.stdout.write(str(len(d)))"],
                        input_bytes=[b"ab", b"c" * 3_000_000], timeout_s=20)
        self.assertEqual(r.stdout, b"3000002")

    def test_cancel_check_propagates_and_kills(self):
        class Stop(Exception):
            pass
        calls = []

        def check():
            calls.append(1)
            if len(calls) > 2:
                raise Stop()
        with self.assertRaises(Stop):
            run_bounded(PY + ["import time; time.sleep(30)"], timeout_s=30, cancel_check=check)

    @unittest.skipUnless(runner.IS_WINDOWS, "job objects are Windows-only")
    def test_job_object_memory_limit(self):
        r = run_bounded(PY + ["b = bytearray(400 * 1024 * 1024)"], timeout_s=30, memory_mb=64)
        self.assertTrue(r.contained)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"MemoryError", r.stderr)

    @unittest.skipUnless(runner.IS_WINDOWS, "job objects are Windows-only")
    def test_job_object_single_process(self):
        code = "import subprocess, sys; subprocess.run([sys.executable, '-c', 'pass'])"
        r = run_bounded(PY + [code], timeout_s=30, single_process=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"quota", r.stderr.lower())
        self.assertEqual(run_bounded(PY + [code], timeout_s=30, single_process=False).returncode, 0)

    def test_containment_feature(self):
        f = runner.containment_feature()
        self.assertEqual(f["available"], runner.IS_WINDOWS)


class WorkerTests(unittest.TestCase):
    def test_worker_argv_is_fixed_and_isolated(self):
        argv = worker_argv()
        self.assertEqual(argv[:4], [sys.executable, "-I", "-S", "-B"])
        self.assertTrue(os.path.isabs(argv[4]) and argv[4].endswith("worker.py"))
        self.assertEqual(len(argv), 5)

    def test_real_worker_parses_pe32_and_pe32plus(self):
        for pe64 in (False, True):
            data = pegen.build_pe(pe64=pe64, imports={"KERNEL32.dll": ["ExitProcess"]}, strings=["http://fixture.invalid/x"])
            with PopenSpy() as spy:
                doc, lims = run_worker(data, min_string_len=5, max_strings=1000, timeout_s=60, memory_mb=512)
            self.assertEqual(doc["pe"]["pe_type"], "PE32+" if pe64 else "PE32")
            self.assertEqual(doc["imports"], [["KERNEL32.dll", "ExitProcess", None, False]])
            self.assertIn("http://fixture.invalid/x", [s[2] for s in doc["strings"]])
            self.assertEqual([c["argv"] for c in spy.calls], [worker_argv()])  # the bytes go via stdin, never a path
            self.assertFalse(any(c["shell"] for c in spy.calls))
            if runner.IS_WINDOWS:
                self.assertEqual(lims, [])

    def test_real_worker_reports_malformed_and_unsupported(self):
        doc, _ = run_worker(b"MZ" + b"\0" * 100, min_string_len=5, max_strings=100, timeout_s=60, memory_mb=512)
        self.assertEqual(doc["pe_error"]["code"], "bad_dos_header")
        doc, _ = run_worker(b"\x7fELF\x02\x01\x01 plain elf bytes", min_string_len=5, max_strings=100, timeout_s=60, memory_mb=512)
        self.assertFalse(doc["is_mz"])
        self.assertIsNone(doc["pe"])

    def test_real_worker_output_limit(self):
        data = b"\0".join(b"fixture-string-%06d" % i for i in range(5000))
        with mock.patch.object(workerio, "MAX_OUTPUT", 200):
            with self.assertRaises(WorkerError) as cm:
                run_worker(data, min_string_len=5, max_strings=5000, timeout_s=60, memory_mb=512)
        self.assertEqual(cm.exception.code, "worker_output_limit")

    def test_worker_protocol_errors(self):
        r = run_bounded(worker_argv(), input_bytes=b"not json\n", timeout_s=30)
        self.assertEqual(json.loads(r.stdout)["error"]["code"], "bad_request")
        r = run_bounded(worker_argv(), input_bytes=b'{"v":1,"size":100}\nshort', timeout_s=30)
        self.assertEqual(json.loads(r.stdout)["error"]["code"], "short_input")
        r = run_bounded(worker_argv(), input_bytes=b'{"v":2,"size":0}\n', timeout_s=30)
        self.assertEqual(json.loads(r.stdout)["error"]["code"], "bad_request")

    def fake(self, stdout=b"", returncode=0, **kw):
        return lambda argv, **k: RunResult(returncode, stdout, kw.pop("stderr", b""), **kw)

    def run_fake(self, runner_fn, data=b"MZ"):
        with self.assertRaises(WorkerError) as cm:
            run_worker(data, min_string_len=5, max_strings=100, timeout_s=5, memory_mb=128, runner=runner_fn)
        return cm.exception.code

    def test_parent_rejects_untrusted_worker_output(self):
        good = json.loads(json.dumps({"v": 1, "ok": True, "parser_version": workerio.PARSER_VERSION,
                                      "file": {"size": 2, "entropy": 1.0}, "is_mz": True, "pe": None,
                                      "pe_error": {"code": "truncated", "message": "x"}, "imports": [], "strings": [],
                                      "strings_seen": 0, "strings_truncated": False}))
        run_worker(b"MZ", min_string_len=5, max_strings=100, timeout_s=5, memory_mb=128,
                   runner=self.fake(json.dumps(good).encode()))  # baseline accepted

        def variant(**changes):
            d = json.loads(json.dumps(good))
            d.update(changes)
            return self.fake(json.dumps(d).encode())
        self.assertEqual(self.run_fake(variant(strings=[[0, "ascii", "bad\x1bvalue", 9]])), "worker_invalid_output")
        self.assertEqual(self.run_fake(variant(strings=[[0, "ebcdic", "value", 5]])), "worker_invalid_output")
        self.assertEqual(self.run_fake(variant(imports=[["k.dll", "f", 1, False]])), "worker_invalid_output")
        self.assertEqual(self.run_fake(variant(file={"size": 99, "entropy": 1.0})), "worker_invalid_output")
        self.assertEqual(self.run_fake(variant(pe_error={"code": "rm -rf", "message": "x"})), "worker_invalid_output")
        self.assertEqual(self.run_fake(variant(parser_version="0")), "worker_invalid_output")
        self.assertEqual(self.run_fake(variant(extra=True)), "worker_invalid_output")
        self.assertEqual(self.run_fake(self.fake(b'{"v":1,"ok":true,"file":{"size":2,"entropy":NaN}}')), "worker_invalid_output")
        self.assertEqual(self.run_fake(self.fake(b"\xff\xfe garbage", returncode=1)), "worker_failed")
        self.assertEqual(self.run_fake(self.fake(b"", returncode=1, stderr=b"MemoryError")), "worker_memory")
        self.assertEqual(self.run_fake(self.fake(b"", returncode=None, timed_out=True)), "worker_timeout")
        self.assertEqual(self.run_fake(self.fake(b"x" * 10, output_exceeded=True)), "worker_output_limit")
        self.assertEqual(self.run_fake(self.fake(b'{"v":1,"ok":false,"error":{"code":"worker_memory","message":"m"}}', 2)),
                         "worker_memory")
        self.assertEqual(self.run_fake(self.fake(b'{"v":1,"ok":false,"error":{"code":"evil","message":"m"}}', 2)),
                         "worker_failed")


if __name__ == "__main__":
    unittest.main()
