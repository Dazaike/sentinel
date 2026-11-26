"""Sandboxie-Plus backend with fakes only: live readiness read-back, setup steps, launch command lines, scoped stop,
cleanup and the polling collector. No test starts a service, runs Start.exe/SbieIni.exe or executes anything."""
import ntpath
import unittest

from sentinel.sandbox import safety
from sentinel.sandbox.backends import BackendError
from sentinel.sandbox.sandboxie import BOX, NETWORK_DEVICE_PATHS, PERSONAL_PATHS, box_spec, parse_pids
from tests.sandbox.fakes import DATA_DIR, INI, ROOT, START, Env
from tests.sandbox.test_lifecycle import SAMPLE, ProcessGuard

SID = "sbx_" + "a" * 28
STAGING = ntpath.join(DATA_DIR, "sandbox", "staging", SID)
STAGED = ntpath.join(STAGING, "sample.bin")


def steps(env):
    return {s["id"]: s for s in env.backend.readiness()}


def checks(env):
    return env.backend.containment_checks({"sha256": "0" * 64})


def read_verified(max_bytes):
    return SAMPLE


ARTIFACT = {"sha256": "0" * 64, "size": len(SAMPLE), "display_name": "sample.bin"}


class ParsingTests(unittest.TestCase):
    def test_service_state_and_pid_list(self):
        self.assertEqual(parse_pids("1\n5\n"), [5])
        self.assertEqual(parse_pids("2\r\n10\r\n20\r\n"), [10, 20])
        self.assertEqual(parse_pids("0\n"), [])
        self.assertEqual(parse_pids(""), [])
        self.assertIsNone(parse_pids("3\n10\n"))  # count does not match
        self.assertIsNone(parse_pids("error: access denied"))

    def test_spec_is_locked_down_and_deterministic(self):
        spec = box_spec(DATA_DIR)
        self.assertEqual(spec["NetworkAccess"], ["*,Block"])
        self.assertEqual(spec["DropAdminRights"], ["y"])
        self.assertEqual(spec["Enabled"], ["y"])
        closed = spec["ClosedFilePath"]
        self.assertTrue(set(NETWORK_DEVICE_PATHS) <= set(closed) and set(PERSONAL_PATHS) <= set(closed))
        self.assertIn(ntpath.join(DATA_DIR, "sentinel.db*"), closed)
        self.assertFalse([k for k in spec if k.lower().startswith(("open", "read", "write", "normal"))])  # no host mappings
        self.assertEqual(spec, box_spec(DATA_DIR))
        self.assertNotIn(ntpath.join(DATA_DIR, "sentinel.db*"), box_spec(None)["ClosedFilePath"])


class ReadinessTests(unittest.TestCase):
    def test_not_installed_runs_nothing(self):
        env = Env(installed=False, ready=False)
        s = env.backend.readiness()
        self.assertEqual([(x["id"], x["status"]) for x in s], [("installed", "fail")])
        self.assertEqual(s[0]["fix"]["action"], "install_sandboxie")
        self.assertEqual(env.runner.calls, [])

    def test_stopped_engine_offers_start_and_never_reads_the_box(self):
        env = Env(ready=False)
        st = steps(env)
        self.assertEqual((st["installed"]["status"], st["engine_running"]["status"], st["box_ready"]["status"]),
                         ("pass", "fail", "unknown"))
        self.assertEqual(st["engine_running"]["fix"], {"action": "start_services", "label": "Start engine", "needs_admin": True})
        self.assertIn("administrator", st["engine_running"]["detail"])
        self.assertEqual(env.runner.calls, [])  # SbieIni is never run, and the service state comes from the SCM, not a process

    def test_running_engine_without_box_offers_prepare(self):
        env = Env(ready=False)
        env.runner.run_engine()
        st = steps(env)
        self.assertEqual(st["box_ready"]["status"], "fail")
        self.assertEqual(st["box_ready"]["fix"]["action"], "prepare_box")
        self.assertTrue(all(v[0] == "fail" for k, v in checks(env).items() if k not in ("backend_health", "collector_readiness")))

    def test_ready_box_passes_every_check_using_read_only_queries(self):
        with ProcessGuard() as guard:
            env = Env()
            st = steps(env)
            cc = checks(env)
            guard.assert_untouched(self)
        self.assertEqual([s["status"] for s in st.values()], ["pass"] * 3)
        self.assertEqual({k: v[0] for k, v in cc.items()}, {k: "pass" for k in cc})
        self.assertEqual(len(cc), 8)
        ini = [c for c in env.runner.calls if c[0] == INI]
        self.assertTrue(ini and {c[1] for c in ini} <= {"query", "queryex"})  # readiness only ever queries

    def mutate(self, fn):
        env = Env()
        fn(env.runner.config[BOX], env.runner.config)
        return env

    def test_every_drift_is_caught_with_a_fix(self):
        cases = {
            "network rule removed": (lambda b, g: b.pop("NetworkAccess"), "network_denial", True),
            "network gate open": (lambda b, g: b.update(AllowNetworkAccess=["y"]), "network_denial", True),
            "network device not closed": (lambda b, g: b["ClosedFilePath"].remove(r"\Device\tcp"), "network_denial", True),
            "personal folder not closed": (lambda b, g: b["ClosedFilePath"].remove("%Personal%"), "host_secrets_isolation", True),
            "admin rights kept": (lambda b, g: b.update(DropAdminRights=["n"]), "least_privilege", True),
            "host path opened in the box": (lambda b, g: b.update(OpenFilePath=["C:\\Users"]), "host_mappings", True),
            "registry key opened": (lambda b, g: b.update(OpenKeyPath=["HKEY_CURRENT_USER\\Software"]), "host_mappings", True),
            "extra setting": (lambda b, g: b.update(Template=["Anything"]), "host_mappings", True),
            "process limit gone": (lambda b, g: b.pop("ProcessLimit"), "resource_limits", True),
            "memory limit changed": (lambda b, g: b.update(TotalMemoryLimit=["999999999999"]), "resource_limits", True),
            "box disabled": (lambda b, g: b.update(Enabled=["n"]), "dedicated_session", True),
            "wrong storage root": (lambda b, g: b.update(FileRootPath=["D:\\Elsewhere"]), "dedicated_session", True),
            "host path opened globally": (lambda b, g: g["GlobalSettings"].update(OpenFilePath=["C:\\"]), "host_mappings", False),
        }
        for name, (fn, check_id, fixable) in cases.items():
            with self.subTest(name):
                env = self.mutate(fn)
                cc = checks(env)
                self.assertEqual(cc[check_id][0], "fail", cc[check_id])
                self.assertTrue(cc[check_id][1])
                if fixable:
                    self.assertEqual(cc[check_id][2]["action"], "prepare_box")
                else:
                    self.assertIsNone(cc[check_id][2])  # prepare cannot remove a global setting
                self.assertEqual(steps(env)["box_ready"]["status"], "fail")

    def test_extra_closed_paths_are_fine(self):
        env = self.mutate(lambda b, g: b["ClosedFilePath"].append("D:\\Secrets"))
        self.assertEqual(steps(env)["box_ready"]["status"], "pass")

    def test_config_snapshot_tracks_the_box(self):
        env = Env()
        a = env.backend.config_snapshot()
        self.assertTrue(a["box_ready"] and a["engine_running"] and a["box_config"])
        env.runner.config[BOX]["Template"] = ["Added"]
        env.backend.invalidate()
        b = env.backend.config_snapshot()
        self.assertNotEqual(a["box_config"], b["box_config"])
        self.assertFalse(b["box_ready"])

    def test_reads_are_cached_briefly_and_invalidated_on_demand(self):
        env = Env()
        steps(env)
        n = len(env.runner.calls)
        steps(env)
        self.assertEqual(len(env.runner.calls), n)  # second read comes from the cache
        env.backend.invalidate()
        steps(env)
        self.assertGreater(len(env.runner.calls), n)


class SetupTests(unittest.TestCase):
    def test_preview_lists_exact_effects(self):
        env = Env(ready=False)
        p = env.backend.setup_preview("start_services")
        self.assertEqual(p["commands"], ["sc.exe start SbieDrv", "sc.exe start SbieSvc"])
        q = env.backend.setup_preview("prepare_box")
        self.assertEqual(q["box"], BOX)
        self.assertIn(f"[{BOX}]", q["touches"])
        self.assertIn("ClosedFilePath", [s["name"] for s in q["settings"]])
        with self.assertRaises(BackendError):
            env.backend.setup_preview("delete_everything")

    def test_start_services_when_elevated(self):
        env = Env(ready=False, elevated=True)
        r = env.backend.setup("start_services")
        self.assertTrue(r["ok"], r)
        self.assertEqual([c[1:] for c in env.runner.argv_of("sc.exe") if c[1] == "start"], [["start", "SbieDrv"], ["start", "SbieSvc"]])
        self.assertEqual(steps(env)["engine_running"]["status"], "pass")

    def test_start_services_without_admin_says_so_and_changes_nothing(self):
        env = Env(ready=False, elevated=False)
        r = env.backend.setup("start_services")
        self.assertFalse(r["ok"])
        self.assertTrue(r["needs_admin"])
        self.assertIn("administrator", r["message"])
        self.assertEqual(env.runner.states, {"SbieDrv": "stopped", "SbieSvc": "stopped"})

    def test_already_running_engine_is_left_alone(self):
        env = Env()
        self.assertTrue(env.backend.setup("start_services")["ok"])
        self.assertEqual([c for c in env.runner.argv_of("sc.exe") if c[1] == "start"], [])

    def test_prepare_box_creates_only_the_sentinel_box_and_reads_back(self):
        env = Env(ready=False)
        env.runner.run_engine()
        before = {k: dict(v) for k, v in env.runner.config.items() if k != BOX}
        r = env.backend.setup("prepare_box")
        self.assertTrue(r["ok"], r)
        writes = [c for c in env.runner.argv_of("sbieini.exe") if c[1] in ("set", "append", "insert", "delete")]
        self.assertTrue(writes)
        self.assertEqual({c[2] for c in writes}, {BOX})  # never another section, never GlobalSettings
        self.assertNotIn(["set", BOX, "*", ""], [c[1:] for c in writes])  # a new box needs no reset
        self.assertEqual({k: dict(v) for k, v in env.runner.config.items() if k != BOX}, before)
        self.assertEqual(steps(env)["box_ready"]["status"], "pass")
        self.assertTrue(all(v[0] == "pass" for v in checks(env).values()))

    def test_prepare_box_resets_a_drifted_box(self):
        env = Env()
        env.runner.config[BOX].update(OpenFilePath=["C:\\"], NetworkAccess=["*,Allow"])
        env.backend.invalidate()
        self.assertEqual(steps(env)["box_ready"]["status"], "fail")
        r = env.backend.setup("prepare_box")
        self.assertTrue(r["ok"], r)
        writes = [c for c in env.runner.argv_of("sbieini.exe") if c[1] in ("set", "append")]
        self.assertEqual(writes[0][1:], ["set", BOX, "*", ""])
        self.assertEqual({c[2] for c in writes}, {BOX})
        self.assertNotIn("OpenFilePath", env.runner.config[BOX])

    def test_prepare_box_without_admin_fails_honestly_even_though_sbieini_exits_zero(self):
        env = Env(ready=False, elevated=False)
        env.runner.run_engine()
        r = env.backend.setup("prepare_box")
        self.assertFalse(r["ok"])
        self.assertTrue(r["needs_admin"])
        self.assertIn("did not match", r["message"])
        self.assertNotIn(BOX, env.runner.config)

    def test_prepare_box_needs_a_running_engine(self):
        env = Env(ready=False)
        r = env.backend.setup("prepare_box")
        self.assertFalse(r["ok"])
        self.assertIn("engine", r["message"])
        self.assertEqual([c for c in env.runner.calls if c[0] == INI], [])

    def test_configuration_password_is_reported(self):
        env = Env(ready=False)
        env.runner.run_engine()
        real = env.runner._ini
        env.runner._ini = lambda argv: (__import__("sentinel.sandbox.host", fromlist=["RunResult"]).RunResult(2)
                                        if argv[1] in ("set", "append") else real(argv))
        r = env.backend.setup("prepare_box")
        self.assertFalse(r["ok"])
        self.assertIn("password", r["message"])


class LaunchTests(unittest.TestCase):
    def start(self, env, sid=SID):
        return env.backend.start(env.session_ref(sid), ARTIFACT, {}, read_verified)

    def test_launch_command_line_environment_and_staging(self):
        env = Env()
        env.runner.pids = [77]  # a leftover program from an earlier run
        env.procs.add(77, "C:\\left\\over.exe")
        env.files.put(ROOT + "\\drive\\C\\old.txt")
        with ProcessGuard() as guard:
            res = self.start(env)
            guard.assert_untouched(self)
        self.assertEqual(res["staged"], STAGED)
        self.assertEqual(env.files.data(STAGED), SAMPLE)  # a copy of the verified bytes, never the registered original
        launch = env.runner.launches[0]
        self.assertEqual(launch["argv"], [START, f"/box:{BOX}", "/silent", "/hide_window", STAGED])
        self.assertNotIn("/elevate", launch["argv"])
        self.assertEqual(launch["cwd"], STAGING)
        self.assertEqual(launch["env"]["USERNAME"], "tester")
        self.assertNotIn("SENTINEL_TOKEN", launch["env"])  # no secrets from Sentinel's environment reach the sample
        self.assertNotIn("OPENAI_API_KEY", launch["env"])
        # order: terminate leftovers, delete the old contents, then launch
        starts = [c[2:] for c in env.runner.argv_of("start.exe") if c[2:] != ["/listpids"]]
        self.assertEqual(starts[0], ["/terminate"])
        self.assertEqual(starts[1], ["delete_sandbox_silent"])
        self.assertEqual(starts[2][-1], STAGED)
        self.assertFalse(env.files.exists(ROOT + "\\drive\\C\\old.txt"))

    def test_every_start_exe_call_is_scoped_to_the_sentinel_box(self):
        env = Env()
        ref = env.session_ref()
        env.backend.start(ref, ARTIFACT, {}, read_verified)
        env.backend.stop(ref)
        env.backend.cleanup(ref, True)
        calls = env.runner.argv_of("start.exe")
        self.assertTrue(calls and all(c[1] == f"/box:{BOX}" for c in calls))  # FakeRunner also asserts this on every call
        self.assertFalse([c for c in calls if "/terminate_all" in c or "/terminate:*" in c or "/unmount_all" in c])

    def test_refuses_when_the_box_is_not_ready(self):
        env = Env()
        env.runner.config[BOX]["NetworkAccess"] = ["*,Allow"]
        with self.assertRaises(BackendError):
            self.start(env)
        self.assertEqual(env.runner.launches, [])
        self.assertEqual(env.files.written, [])

    def test_refuses_when_the_engine_is_down(self):
        env = Env(ready=False)
        with self.assertRaises(BackendError):
            self.start(env)
        self.assertEqual(env.runner.launches, [])

    def test_failed_launch_is_an_error(self):
        env = Env()
        env.runner.start_exit = 3
        with self.assertRaises(BackendError) as cm:
            self.start(env)
        self.assertIn("exit code 3", str(cm.exception))

    def test_leftover_programs_that_cannot_be_terminated_block_the_launch(self):
        env = Env()
        env.runner.pids = [77]
        env.runner.terminate_works = False
        with self.assertRaises(BackendError):
            self.start(env)
        self.assertEqual(env.runner.launches, [])

    def test_staging_name_is_sanitized(self):
        env = Env()
        art = dict(ARTIFACT, display_name='..\\evil name"&calc.exe')
        res = env.backend.start(env.session_ref(), art, {}, read_verified)
        self.assertEqual(ntpath.dirname(res["staged"]), STAGING)
        self.assertRegex(ntpath.basename(res["staged"]), r"^[A-Za-z0-9._-]+$")
        res = env.backend.start(env.session_ref(), dict(ARTIFACT, display_name="con.exe"), {}, read_verified)
        self.assertEqual(ntpath.basename(res["staged"]), "_con.exe")

    def test_a_reference_to_any_other_box_is_refused_before_anything_runs(self):
        env = Env()
        for ref in ({"box": "DefaultBox", "session_id": SID, "instance": "x"}, {"box": BOX, "session_id": "../../x"}, None, {}):
            for call in (lambda r: env.backend.stop(r), lambda r: env.backend.cleanup(r, True), lambda r: env.backend.status(r),
                         lambda r: env.backend.collect(r, 0), lambda r: env.backend.start(r, ARTIFACT, {}, read_verified)):
                with self.assertRaises(BackendError):
                    call(ref)
        self.assertEqual(env.runner.launches, [])
        self.assertEqual([c for c in env.runner.calls if c[0] == START], [])


class StopCleanupTests(unittest.TestCase):
    def running(self, env):
        ref = env.session_ref()
        env.backend.start(ref, ARTIFACT, {}, read_verified)
        env.procs.add(5001, STAGED)
        return ref

    def test_stop_terminates_only_this_box_and_confirms(self):
        env = Env()
        ref = self.running(env)
        env.procs.add(9999, "C:\\unrelated.exe")  # a host process the stop must never touch
        n = len(env.runner.calls)
        env.backend.stop(ref)
        issued = [c[1:] for c in env.runner.calls[n:]]
        self.assertEqual(issued[0], [f"/box:{BOX}", "/terminate"])
        self.assertTrue(all(c[0] == f"/box:{BOX}" and c[1] in ("/terminate", "/listpids") for c in issued))
        self.assertEqual(env.runner.pids, [])
        self.assertIn(9999, env.procs.table)

    def test_unconfirmed_stop_raises_after_retrying_the_scoped_terminate(self):
        env = Env()
        ref = self.running(env)
        env.runner.terminate_works = False
        n = len(env.runner.calls)
        with self.assertRaises(BackendError):
            env.backend.stop(ref)
        self.assertEqual(sum(1 for c in env.runner.calls[n:] if c[2:] == ["/terminate"]), 3)

    def test_stop_is_unconfirmed_while_a_tracked_process_still_exists_on_the_host(self):
        env = Env()
        ref = self.running(env)
        env.time.t += 1
        env.backend.collect(ref, 0)  # tracks pid 5001
        env.runner.terminate_works = True
        env.runner.pids = []
        env.procs.table[5001] = {"pid": 5001, "parent_pid": 4, "image": STAGED, "created_at": "2026-01-01T00:00:01.000Z"}
        real = env.runner._start

        def sticky(argv, cwd, env_):
            r = real(argv, cwd, env_)
            env.procs.table[5001] = {"pid": 5001, "parent_pid": 4, "image": STAGED, "created_at": "2026-01-01T00:00:01.000Z"}
            return r
        env.runner._start = sticky
        with self.assertRaises(BackendError):
            env.backend.stop(ref)

    def test_stop_with_the_engine_down_is_confirmed_because_nothing_can_run(self):
        env = Env()
        ref = self.running(env)
        env.runner.states = {"SbieDrv": "stopped", "SbieSvc": "stopped"}
        env.runner.listpids_output = None
        real = env.runner._start
        env.runner._start = lambda argv, cwd, e: __import__("sentinel.sandbox.host", fromlist=["RunResult"]).RunResult(1)
        env.backend.stop(ref)
        env.runner._start = real

    def test_cleanup_deletes_box_contents_then_staging(self):
        env = Env()
        ref = self.running(env)
        env.files.put(ROOT + "\\drive\\C\\dropped.bin")
        env.backend.cleanup(ref, True)
        calls = [c[2:] for c in env.runner.argv_of("start.exe") if c[2:] != ["/listpids"]]
        self.assertEqual(calls[-2:], [["/terminate"], ["delete_sandbox_silent"]])
        self.assertFalse(env.files.exists(ROOT))
        self.assertEqual(env.files.removed, [STAGING])
        self.assertFalse(env.files.exists(STAGED))
        self.assertEqual(env.backend.status(ref), "absent")

    def test_cleanup_failure_to_remove_staging_is_an_error(self):
        env = Env()
        ref = self.running(env)
        env.files.fail_remove = True
        with self.assertRaises(BackendError):
            env.backend.cleanup(ref, True)

    def test_cleanup_waits_for_phase_one_of_the_delete(self):
        env = Env()
        ref = self.running(env)
        env.runner.root_files = None  # delete_sandbox does nothing: contents never disappear
        env.files.put(ROOT + "\\drive\\C\\stuck.bin")
        with self.assertRaises(BackendError):
            env.backend.cleanup(ref, True)
        self.assertGreaterEqual(env.time.t, 1000 + 30)  # it polled for 30 s (fake time) before giving up

    def test_status_values(self):
        env = Env()
        ref = env.session_ref()
        self.assertEqual(env.backend.status(ref), "absent")
        env.backend.start(ref, ARTIFACT, {}, read_verified)
        self.assertEqual(env.backend.status(ref), "running")
        env.backend.stop(ref)
        self.assertEqual(env.backend.status(ref), "stopped")
        env.runner.listpids_output = "garbage"
        self.assertEqual(env.backend.status(ref), "unknown")


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.ref = self.env.session_ref()
        self.env.backend.start(self.ref, ARTIFACT, {}, read_verified)
        self.env.procs.add(5001, STAGED, parent=4321)
        self.root = ROOT

    def poll(self, advance=1.0):
        self.env.time.t += advance
        return self.env.backend.collect(self.ref, 0)

    def test_coverage_is_honest(self):
        self.assertEqual(self.env.backend.coverage(), {"process": "partial", "file": "partial", "registry": "none",
                                                       "network": "none", "module": "none", "enforcement": "none"})

    def test_process_start_and_exit(self):
        r = self.poll()
        self.assertTrue(r["healthy"])
        ev = r["events"][0]
        self.assertEqual((ev["kind"], ev["status"], ev["seq"]), ("process.start", "successful", 1))
        self.assertEqual(ev["process"], {"pid": 5001, "parent_pid": 4321, "image": STAGED, "created_at": "2026-01-01T00:00:01.000Z"})
        self.assertEqual(ev["at"], "2026-01-01T00:00:01.000Z")
        self.assertEqual(self.poll()["events"], [])  # nothing new
        self.env.runner.pids = []
        r = self.poll()
        self.assertEqual([(e["kind"], e["seq"]) for e in r["events"]], [("process.exit", 2)])
        self.assertNotIn("at", r["events"][0])  # exit time is not observed; the service marks the quality as 'collected'
        self.assertEqual(r["cursor"], 2)

    def test_unreadable_process_is_reported_as_missing_details(self):
        self.env.runner.pids = [5001, 6000]  # 6000 exited before its details could be read
        r = self.poll()
        by = {e["process"]["pid"]: e for e in r["events"]}
        self.assertEqual(by[6000]["status"], "missing")
        self.assertEqual(by[5001]["status"], "successful")

    def test_sandboxie_helpers_are_not_the_samples_behavior_but_lookalikes_are(self):
        helper = "C:\\Program Files\\Sandboxie-Plus\\SandboxieRpcSs.exe"
        self.env.procs.add(6001, helper)
        self.env.procs.add(6002, "C:\\Users\\tester\\SandboxieRpcSs.exe")  # same name, not the real helper
        self.env.runner.pids = [5001, 6001, 6002]
        images = [e["process"]["image"] for e in self.poll()["events"]]
        self.assertNotIn(helper, images)
        self.assertIn("C:\\Users\\tester\\SandboxieRpcSs.exe", images)
        self.env.runner.pids = []
        self.assertFalse([e for e in self.poll()["events"] if e["process"]["pid"] == 6001])  # no exit event for the helper either

    def test_file_diff_maps_box_paths_back_to_real_paths(self):
        f = self.env.files
        f.put(self.root + "\\drive\\C\\Windows\\Temp\\drop.exe", size=100, birth_ns=1_800_000_001_000_000_000)
        f.put(self.root + "\\user\\current\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.lnk")
        f.put(self.root + "\\user\\all\\Evil\\x.dll")
        f.put(self.root + "\\drive\\D~1234-ABCD\\data.bin")
        f.put(self.root + "\\share\\server\\docs\\a.txt")
        f.put(self.root + "\\RegHive", size=999)  # the registry hive is not parsed and never listed as a file
        r = self.poll()
        paths = {e["target"]["path"] for e in r["events"] if e["kind"] == "file.create"}
        self.assertEqual(paths, {"C:\\Windows\\Temp\\drop.exe",
                                 "C:\\Users\\tester\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.lnk",
                                 "C:\\ProgramData\\Evil\\x.dll", "D:\\data.bin", "\\\\server\\docs\\a.txt"})
        drop = next(e for e in r["events"] if e["kind"] == "file.create" and e["target"]["path"].endswith("drop.exe"))
        self.assertEqual(drop["at"], "2027-01-15T08:00:01.000Z")
        self.assertFalse([e for e in r["events"] if e["kind"].startswith("registry")])
        # write then delete
        f.put(self.root + "\\drive\\C\\Windows\\Temp\\drop.exe", size=200, mtime_ns=1_800_000_005_000_000_000, birth_ns=1_800_000_001_000_000_000)
        r = self.poll()
        self.assertEqual([(e["kind"], e["at"]) for e in r["events"] if e["kind"].startswith("file")],
                         [("file.write", "2027-01-15T08:00:05.000Z")])
        f.delete(self.root + "\\drive\\C\\Windows\\Temp\\drop.exe")
        r = self.poll()
        self.assertEqual([(e["kind"], e["target"]["path"]) for e in r["events"]], [("file.delete", "C:\\Windows\\Temp\\drop.exe")])

    def test_baseline_is_taken_at_start_so_existing_files_are_not_reported(self):
        env = Env()
        env.files.put(ROOT + "\\drive\\C\\old.txt")  # removed by the delete at start, so the baseline is empty
        ref = env.session_ref()
        env.backend.start(ref, ARTIFACT, {}, read_verified)
        env.time.t += 1
        self.assertEqual([e for e in env.backend.collect(ref, 0)["events"] if e["kind"].startswith("file")], [])

    def test_polls_are_throttled_but_the_poll_after_stop_is_not(self):
        self.poll()
        self.env.files.put(self.root + "\\drive\\C\\late.txt")
        self.assertEqual(self.poll(advance=0.1)["events"], [])  # too soon
        self.env.backend.stop(self.ref)
        kinds = [e["kind"] for e in self.env.backend.collect(self.ref, 0)["events"]]
        self.assertIn("file.create", kinds)  # not lost to the throttle
        self.assertIn("process.exit", kinds)

    def test_listpids_failure_is_unhealthy_but_files_are_still_diffed(self):
        self.env.runner.listpids_output = "garbage"
        self.env.files.put(self.root + "\\drive\\C\\a.txt")
        r = self.poll()
        self.assertFalse(r["healthy"])
        self.assertIn("list", r["reason"])
        self.assertEqual([e["kind"] for e in r["events"]], ["file.create"])

    def test_oversized_box_is_reported_as_lost_telemetry(self):
        self.env.files.cap = 2
        for i in range(5):
            self.env.files.put(self.root + f"\\drive\\C\\f{i}.txt")
        r = self.poll()
        self.assertTrue(any(x["category"] == "file" for x in r["lost"]))

    def test_missing_collector_state_is_unhealthy(self):
        other = Env()
        r = other.backend.collect(other.session_ref(), 0)
        self.assertFalse(r["healthy"])
        self.assertEqual(r["events"], [])


class GateCopyTests(unittest.TestCase):
    def test_limitations_never_claim_vm_grade_isolation_or_independent_verification(self):
        text = " ".join(safety.LIMITATIONS).lower()
        self.assertIn("not a virtual machine", text)
        self.assertNotIn("independently verified", text)
        self.assertNotIn("independent verification", text)


if __name__ == "__main__":
    unittest.main()
