"""Read-only detection of Sandboxie-Plus and Windows Sandbox with patched filesystem/registry readers."""
import os
import shutil
import struct
import tempfile
import types
import unittest
from unittest import mock

from sentinel.sandbox import probe as probe_mod
from sentinel.sandbox.backends import WindowsSandboxBackend
from sentinel.sandbox.host import RunResult
from sentinel.sandbox.sandboxie import SBIE_DRIVER, SBIE_SERVICE, SBIE_UNINSTALL, SandboxiePlusBackend
from sentinel.sandbox.probe import HostProbe, parse_file_version

SBIE_DIR = "C:\\Program Files\\Sandboxie-Plus"


def pe_with_version(major, minor, build, rev):
    fixed = struct.pack("<IIII", 0xFEEF04BD, 0x00010000, (major << 16) | minor, (build << 16) | rev) + b"\0" * 36
    return b"MZ" + b"\0" * 200 + b"VS_VERSION_INFO\0" + fixed + b"\0" * 64


class FakeProbe:
    """In-memory read-only probe; records every lookup."""

    def __init__(self, files=None, reg=None, env=None):
        self.files, self.reg, self.envs = dict(files or {}), dict(reg or {}), dict(env or {})
        self.calls = []

    def env(self, name):
        self.calls.append(("env", name))
        return self.envs.get(name)

    def is_file(self, path):
        self.calls.append(("is_file", path))
        return path in self.files

    def read_bytes(self, path, max_bytes):
        self.calls.append(("read_bytes", path))
        data = self.files.get(path)
        return None if data is None or len(data) > max_bytes else data

    def reg_value(self, subkey, name):
        self.calls.append(("reg", subkey, name))
        return self.reg.get((subkey, name))


def sbie_files(version=(1, 15, 2, 3)):
    return {os.path.join(SBIE_DIR, "SbieSvc.exe"): pe_with_version(*version),
            os.path.join(SBIE_DIR, "SbieDrv.sys"): b"MZ driver fixture",
            os.path.join(SBIE_DIR, "Start.exe"): b"MZ", os.path.join(SBIE_DIR, "SbieIni.exe"): b"MZ"}


def checks(info):
    return {c["id"]: c["status"] for c in info["checks"]}


class VersionParserTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_file_version(pe_with_version(10, 0, 22621, 1)), "10.0.22621.1")
        self.assertIsNone(parse_file_version(b"MZ no resource"))
        self.assertIsNone(parse_file_version(b""))
        bogus = struct.pack("<IIII", 0xFEEF04BD, 0x12345678, 1, 1)
        self.assertEqual(parse_file_version(bogus + pe_with_version(1, 2, 3, 4)), "1.2.3.4")  # skips bad struct version


class InertRunner:
    """Answers every command with a failure and records it: detection tests need no running engine."""

    def __init__(self):
        self.calls = []

    def run(self, argv, timeout=30, cwd=None, env=None):
        self.calls.append(list(argv))
        return RunResult(1, "", "")


class InertProcs:
    """Host process/service seam of a PC where Sandboxie's engine is stopped."""
    available = True

    def service_state(self, name):
        return "stopped"

    def info(self, pid):
        return None

    def is_elevated(self):
        return False


def sbie(probe, runner=None):
    return SandboxiePlusBackend(probe, runner=runner or InertRunner(), procs=InertProcs())


class SandboxieDetectionTests(unittest.TestCase):
    def test_installed_via_uninstall_key(self):
        p = FakeProbe(files=sbie_files(), reg={(SBIE_UNINSTALL, "InstallLocation"): SBIE_DIR + "\\",
                                               (SBIE_SERVICE, "ImagePath"): f'"{SBIE_DIR}\\SbieSvc.exe"',
                                               (SBIE_DRIVER, "ImagePath"): "\\??\\" + SBIE_DIR + "\\SbieDrv.sys"})
        info = sbie(p).inspect()
        self.assertTrue(info["installed"])
        self.assertEqual(info["version"], "1.15.2.3")
        self.assertEqual(info["details"]["version_source"], "file_version:SbieSvc.exe")
        st = checks(info)
        self.assertEqual((st["installed"], st["service_registered"], st["driver_registered"]), ("pass",) * 3)
        self.assertEqual(st["engine_running"], "fail")  # the inert runner reports no running engine
        self.assertEqual(st["box_ready"], "unknown")  # a box can only be read while the engine runs
        self.assertTrue(any("not a virtual machine" in lim for lim in info["limitations"]))
        self.assertTrue(any("kernel" in lim for lim in info["limitations"]))
        self.assertTrue(all(c[0] in ("env", "is_file", "read_bytes", "reg") for c in p.calls))  # probe stays read-only

    def test_installed_via_service_image_path(self):
        p = FakeProbe(files=sbie_files(), reg={(SBIE_SERVICE, "ImagePath"): f'"{SBIE_DIR}\\SbieSvc.exe"'})
        info = sbie(p).inspect()
        self.assertTrue(info["installed"])
        self.assertEqual(info["details"]["install_dir_source"], "registry:service")
        self.assertEqual(checks(info)["driver_registered"], "fail")

    def test_default_location_and_registry_version_fallback(self):
        files = sbie_files()
        files[os.path.join(SBIE_DIR, "SbieSvc.exe")] = b"MZ no version resource"
        p = FakeProbe(files=files, env={"ProgramFiles": "C:\\Program Files"},
                      reg={(SBIE_UNINSTALL, "DisplayVersion"): "1.14.0"})
        info = sbie(p).inspect()
        self.assertTrue(info["installed"])
        self.assertEqual(info["version"], "1.14.0")
        self.assertEqual(info["details"]["version_source"], "registry:DisplayVersion")

    def test_not_installed(self):
        runner = InertRunner()
        info = sbie(FakeProbe(env={"ProgramFiles": "C:\\Program Files"}), runner).inspect()
        self.assertEqual(runner.calls, [])  # nothing is queried when Sandboxie is not installed
        self.assertFalse(info["installed"])
        self.assertIsNone(info["version"])
        self.assertEqual(checks(info)["installed"], "fail")

    def test_missing_driver_means_not_installed(self):
        files = sbie_files()
        del files[os.path.join(SBIE_DIR, "SbieDrv.sys")]
        p = FakeProbe(files=files, reg={(SBIE_UNINSTALL, "InstallLocation"): SBIE_DIR})
        self.assertFalse(sbie(p).inspect()["installed"])

    def test_preflight_checks_block_without_a_running_engine(self):
        p = FakeProbe(files=sbie_files(), reg={(SBIE_UNINSTALL, "InstallLocation"): SBIE_DIR})
        cc = sbie(p).containment_checks({"sha256": "0" * 64})
        self.assertEqual(cc["backend_health"][0], "fail")
        self.assertEqual(cc["backend_health"][2]["action"], "start_services")
        self.assertTrue(all(cc[k][0] == "unknown" for k in ("dedicated_session", "network_denial", "host_secrets_isolation",
                                                              "least_privilege", "host_mappings", "resource_limits")))
        self.assertEqual(cc["collector_readiness"][0], "pass")


class WindowsSandboxDetectionTests(unittest.TestCase):
    EXE = "C:\\Windows\\System32\\WindowsSandbox.exe"

    def test_present(self):
        p = FakeProbe(files={self.EXE: pe_with_version(10, 0, 22621, 4541)}, env={"SystemRoot": "C:\\Windows"},
                      reg={("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "EditionID"): "Professional",
                           ("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild"): "22631"})
        info = WindowsSandboxBackend(p).inspect()
        self.assertTrue(info["installed"])
        self.assertEqual(info["version"], "10.0.22621.4541")
        self.assertEqual(info["details"], {"edition": "Professional", "build": "22631"})
        st = checks(info)
        self.assertEqual(st["feature_state"], "unknown")
        self.assertEqual(st["execution_supported"], "fail")

    def test_sysnative_for_32bit_interpreters(self):
        p = FakeProbe(files={"C:\\Windows\\Sysnative\\WindowsSandbox.exe": b"MZ"}, env={"SystemRoot": "C:\\Windows"})
        self.assertTrue(WindowsSandboxBackend(p).inspect()["installed"])

    def test_absent_and_unknown_root(self):
        info = WindowsSandboxBackend(FakeProbe(env={"SystemRoot": "C:\\Windows"})).inspect()
        self.assertFalse(info["installed"])
        self.assertEqual(checks(info)["installed"], "fail")
        self.assertEqual(checks(WindowsSandboxBackend(FakeProbe()).inspect())["installed"], "unknown")


class HostProbeTests(unittest.TestCase):
    def test_registry_reads_are_read_only(self):
        opened = []

        class Key:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def open_key(root, subkey, reserved, access):
            opened.append((root, subkey, reserved, access))
            return Key()

        fake = types.SimpleNamespace(HKEY_LOCAL_MACHINE="HKLM", KEY_READ=0x20019, KEY_WOW64_64KEY=0x0100,
                                     OpenKey=open_key, QueryValueEx=lambda k, name: ("1.2.3", 1))
        with mock.patch.object(probe_mod, "winreg", fake):
            self.assertEqual(HostProbe().reg_value("SOFTWARE\\X", "V"), "1.2.3")
        self.assertEqual(opened, [("HKLM", "SOFTWARE\\X", 0, 0x20019 | 0x0100)])
        # the fake module has no CreateKey/SetValueEx/DeleteKey: any write attempt would have raised AttributeError

    def test_registry_unavailable_or_missing(self):
        with mock.patch.object(probe_mod, "winreg", None):
            self.assertIsNone(HostProbe().reg_value("SOFTWARE\\X", "V"))

        def boom(*a):
            raise FileNotFoundError

        fake = types.SimpleNamespace(HKEY_LOCAL_MACHINE=1, KEY_READ=1, KEY_WOW64_64KEY=0, OpenKey=boom)
        with mock.patch.object(probe_mod, "winreg", fake):
            self.assertIsNone(HostProbe().reg_value("SOFTWARE\\X", "V"))

    def test_real_probe_on_temp_layout_never_runs_anything(self):
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-sbx-probe-"))
        try:
            d = os.path.join(tmp, "Sandboxie-Plus")
            os.makedirs(d)
            for name, data in (("SbieSvc.exe", pe_with_version(1, 16, 0, 0)), ("SbieDrv.sys", b"MZ")):
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(data)
            with mock.patch.dict(os.environ, {"ProgramW6432": tmp, "ProgramFiles": tmp}), \
                    mock.patch.object(probe_mod, "winreg", None), \
                    mock.patch("subprocess.Popen") as popen, mock.patch("subprocess.run") as run, \
                    mock.patch("os.startfile", create=True) as startfile:
                info = sbie(HostProbe()).inspect()
            self.assertTrue(info["installed"])
            self.assertEqual(info["version"], "1.16.0.0")
            self.assertFalse(popen.called or run.called or startfile.called)
            self.assertIsNone(HostProbe().read_bytes(os.path.join(d, "SbieSvc.exe"), 10))  # over the cap -> not read
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
