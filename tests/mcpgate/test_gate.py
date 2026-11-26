"""MCP gate: settings, authorization matrix, call lifecycle + audit, pending approvals, connection snippets, self-test job.

Everything runs against a real v1 app on a temp data dir through the loopback test client; no MCP SDK, no sockets of
its own and no processes are involved.
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

import sentinel.mcpgate as mcpgate
from sentinel.foundation.util import iso, parse_iso
from sentinel.mcpgate.catalog import AGENT_CLIENT, CATALOG, TIERS
from sentinel.mcpgate.service import APPROVED_TTL_S, MAX_RUNNING_PER_CLIENT, PENDING_TTL_S, McpGate
from tests.ai.helpers import FakeProtector
from tests.support import AppEnv, ManualClock

RUN_ID = "agr_" + "a" * 28
PROFILES = ("read_only", "investigation", "remediation")
READ_TOOL = "get_system_status"
INV_TOOL = "create_investigation"
REM_TOOL = "terminate_process"
VT_TOOL = "lookup_virustotal"
EXT = {"name": "omp", "version": "1.0", "transport": "stdio"}
AGENT = {"name": AGENT_CLIENT, "transport": "stdio", "run_id": RUN_ID}


class AgentStub:
    def __init__(self):
        self.active = set()

    def is_active(self, run_id):
        return run_id in self.active


class GateCase(unittest.TestCase):
    packages = [mcpgate]
    env_kw = {}

    def setUp(self):
        self.env = AppEnv(packages=self.packages, **self.env_kw).__enter__()
        self.ctx, self.c = self.env.ctx, self.env.client
        self.svc = self.ctx.services["mcpgate"]

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def setting(self, key, value):
        r = self.c.post("/settings", {"key": key, "value": value})
        self.assertEqual(r.status, 200, r.body[:400])

    def configure(self, *, enabled=True, profile=None, agent_profile=None, disabled=None, remediation=None):
        self.setting("mcp.enabled", enabled)
        for key, value in (("mcp.profile", profile), ("mcp.agent_profile", agent_profile),
                           ("mcp.disabled_tools", disabled), ("mcp.remediation_tools", remediation)):
            if value is not None:
                self.setting(key, value)

    def authorize(self, tool, client=EXT, args=None):
        body = {"tool": tool, "client": client}
        if args is not None:
            body["args"] = args
        return self.c.post("/mcp/authorize", body)

    def ok(self, r, status=200):
        self.assertEqual(r.status, status, r.body[:500])
        return r.json()

    def err(self, r, status, code):
        self.assertEqual(r.status, status, r.body[:500])
        self.assertEqual(r.json()["error"]["code"], code, r.body[:500])
        return r.json()["error"]

    def audit(self, action, category="execution"):
        return [i for i in self.ctx.audit.list(category=category, limit=200)[0] if i["action"] == action]

    def calls(self, **query):
        qs = "&".join(f"{k}={v}" for k, v in query.items())
        return self.ok(self.c.get("/mcp/calls" + (f"?{qs}" if qs else "")))["items"]


class SettingsTest(GateCase):
    def test_defaults(self):
        s = self.ctx.settings
        self.assertIs(s.get("mcp.enabled"), False)
        self.assertEqual(s.get("mcp.profile"), "read_only")
        self.assertEqual(s.get("mcp.agent_profile"), "investigation")
        self.assertEqual(s.get("mcp.disabled_tools"), [])
        self.assertEqual(s.get("mcp.remediation_tools"), [])
        self.assertIs(s.get("mcp.http_enabled"), False)
        self.assertEqual(s.get("mcp.http_port"), 8766)

    def test_schema_rejects_bad_values(self):
        for key, value in (("mcp.profile", "root"), ("mcp.agent_profile", "all"), ("mcp.http_port", 80),
                           ("mcp.http_port", 70000), ("mcp.enabled", "yes"), ("mcp.disabled_tools", "get_process")):
            r = self.c.post("/settings", {"key": key, "value": value})
            self.assertGreaterEqual(r.status, 400, f"{key}={value!r} was accepted")

    def test_feature_reflects_switch(self):
        feat = self.c.get("/features").json()["features"]
        self.assertFalse(feat["mcp.server"]["enabled"])
        self.assertTrue(feat["mcp.server"]["available"])
        self.setting("mcp.enabled", True)
        self.assertTrue(self.c.get("/features").json()["features"]["mcp.server"]["enabled"])

    def test_catalog_shape(self):
        for name, t in CATALOG.items():
            self.assertEqual(t.name, name)
            self.assertIn(t.tier, TIERS)
            if t.tier == "remediation":
                self.assertEqual(t.needs_approval, "pending")
        self.assertEqual(CATALOG[REM_TOOL].tier, "remediation")
        self.assertEqual(CATALOG[VT_TOOL].needs_approval, "intel.lookup")


class AuthorizeTest(GateCase):
    def test_off_by_default_every_call_is_refused_and_audited(self):
        e = self.err(self.authorize(READ_TOOL, args={"x": 1}), 403, "mcp_disabled")
        self.assertEqual(e["details"]["tool"], READ_TOOL)
        row = self.calls()[0]
        self.assertEqual((row["status"], row["error_code"], row["tool"]), ("denied", "mcp_disabled", READ_TOOL))
        denied = self.audit("mcp.tool.denied")
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["outcome"], "denied")
        self.assertEqual(self.audit("mcp.tool.call"), [])

    def test_unknown_tool_is_not_found(self):
        self.configure()
        self.err(self.authorize("format_disk"), 404, "not_found")

    def test_policy_while_disabled_denies_everything(self):
        pol = self.ok(self.c.get("/mcp/policy?client=omp"))
        self.assertFalse(pol["enabled"])
        self.assertTrue(all(not t["allowed"] and t["reason"] == "mcp_disabled" for t in pol["tools"]))

    def test_profile_by_tier_matrix(self):
        remediation_names = [n for n, t in CATALOG.items() if t.tier == "remediation"]
        for profile in PROFILES:
            with self.subTest(profile=profile):
                self.configure(profile=profile, remediation=remediation_names)
                for tier in PROFILES:
                    name = next(n for n, t in CATALOG.items() if t.tier == tier)
                    r = self.authorize(name)
                    if TIERS[tier] <= TIERS[profile]:
                        self.assertEqual(self.ok(r)["profile"], profile, f"{profile} should allow {tier}")
                    else:
                        e = self.err(r, 403, "tool_denied")
                        self.assertEqual(e["details"], {"reason": "profile", "tool": name, "profile": profile, "tier": tier})

    def test_policy_matches_authorize_for_every_tool(self):
        self.configure(profile="investigation", disabled=["list_processes"], remediation=[REM_TOOL])
        pol = {t["name"]: t for t in self.ok(self.c.get("/mcp/policy?client=omp"))["tools"]}
        self.assertEqual(set(pol), set(CATALOG))
        self.assertEqual(self.ok(self.c.get("/mcp/policy?client=omp"))["profile"], "investigation")
        self.assertTrue(pol[INV_TOOL]["allowed"])
        self.assertEqual(pol["list_processes"]["reason"], "disabled")
        self.assertEqual(pol[REM_TOOL]["reason"], "profile")
        for name, t in pol.items():
            r = self.authorize(name)
            if t["allowed"]:
                self.ok(self.c.post(f"/mcp/calls/{self.ok(r)['call_id']}/complete", {"status": "ok"}))
            else:
                self.assertEqual(self.err(r, 403, "tool_denied")["details"]["reason"], t["reason"])

    def test_disabled_tools_block_regardless_of_profile(self):
        self.configure(profile="remediation", disabled=[READ_TOOL, INV_TOOL])
        for name in (READ_TOOL, INV_TOOL):
            self.assertEqual(self.err(self.authorize(name), 403, "tool_denied")["details"]["reason"], "disabled")
        self.ok(self.authorize("list_processes"))
        self.setting("mcp.disabled_tools", [])
        self.ok(self.authorize(READ_TOOL))

    def test_remediation_needs_its_own_entry(self):
        self.configure(profile="remediation")
        for name in (n for n, t in CATALOG.items() if t.tier == "remediation"):
            self.assertEqual(self.err(self.authorize(name), 403, "tool_denied")["details"]["reason"], "not_enabled")
        self.setting("mcp.remediation_tools", [REM_TOOL])
        self.ok(self.authorize(REM_TOOL))
        self.assertEqual(self.err(self.authorize("add_exclusion"), 403, "tool_denied")["details"]["reason"], "not_enabled")
        self.setting("mcp.disabled_tools", [REM_TOOL])
        self.assertEqual(self.err(self.authorize(REM_TOOL), 403, "tool_denied")["details"]["reason"], "disabled")

    def test_remediation_entry_does_not_lift_the_profile(self):
        self.configure(profile="investigation", remediation=[REM_TOOL])
        self.assertEqual(self.err(self.authorize(REM_TOOL), 403, "tool_denied")["details"]["reason"], "profile")

    def test_switching_off_applies_to_the_next_call(self):
        self.configure()
        self.ok(self.authorize(READ_TOOL))
        self.setting("mcp.enabled", False)
        self.err(self.authorize(READ_TOOL), 403, "mcp_disabled")

    def test_tools_listing_ignores_master_switch(self):
        listing = self.ok(self.c.get("/mcp/tools"))
        self.assertFalse(listing["enabled"])
        items = {i["name"]: i for i in listing["items"]}
        self.assertEqual(set(items), set(CATALOG))
        self.assertTrue(items[READ_TOOL]["effective"]["allowed"])
        self.assertEqual(items[INV_TOOL]["effective"]["reason"], "profile")
        self.assertEqual(items[REM_TOOL]["effective"]["reason"], "profile")
        self.configure(profile="remediation", disabled=[READ_TOOL], remediation=[REM_TOOL])
        items = {i["name"]: i for i in self.ok(self.c.get("/mcp/tools"))["items"]}
        self.assertTrue(items[READ_TOOL]["disabled"])
        self.assertEqual(items[READ_TOOL]["effective"]["reason"], "disabled")
        self.assertTrue(items[REM_TOOL]["remediation_enabled"])
        self.assertTrue(items[REM_TOOL]["effective"]["allowed"])
        self.assertEqual(items["add_exclusion"]["effective"]["reason"], "not_enabled")

    def test_request_schema_is_strict(self):
        self.configure()
        self.err(self.c.post("/mcp/authorize", {"tool": READ_TOOL}), 422, "validation_failed")
        self.err(self.c.post("/mcp/authorize", {"tool": READ_TOOL, "client": {"name": "x", "transport": "pipe"}}), 422, "validation_failed")
        self.err(self.c.post("/mcp/authorize", {"tool": READ_TOOL, "client": EXT, "extra": 1}), 422, "validation_failed")
        self.err(self.c.post("/mcp/authorize", {"tool": READ_TOOL, "client": {**AGENT, "run_id": "agr_bad"}}), 422, "validation_failed")


class LifecycleTest(GateCase):
    def setUp(self):
        super().setUp()
        self.configure()

    def test_call_complete_and_audit_pair(self):
        grant = self.ok(self.authorize(READ_TOOL, args={"limit": 5}))
        self.assertTrue(grant["call_id"].startswith("mcc_"))
        self.assertEqual((grant["profile"], grant["tier"], grant["needs_approval"]), ("read_only", "read_only", None))
        row = self.calls()[0]
        self.assertEqual((row["status"], row["args"]), ("running", {"limit": 5}))
        done = self.ok(self.c.post(f"/mcp/calls/{grant['call_id']}/complete",
                                   {"status": "ok", "summary": "3 procs", "result_preview": '{"ok": true}', "duration_ms": 12}))
        self.assertEqual((done["status"], done["summary"], done["duration_ms"]), ("ok", "3 procs", 12))
        self.assertEqual(done["client_name"], "omp")
        self.assertEqual(done["transport"], "stdio")
        call, finish = self.audit("mcp.tool.call"), self.audit("mcp.tool.finish")
        self.assertEqual((len(call), len(finish)), (1, 1))
        self.assertEqual(call[0]["actor"], "mcp")
        self.assertEqual(call[0]["target"], READ_TOOL)
        self.assertEqual(call[0]["details"]["call_id"], grant["call_id"])
        self.assertEqual(finish[0]["outcome"], "ok")

    def test_complete_is_idempotent_and_never_rewrites(self):
        cid = self.ok(self.authorize(READ_TOOL))["call_id"]
        self.ok(self.c.post(f"/mcp/calls/{cid}/complete", {"status": "ok"}))
        again = self.ok(self.c.post(f"/mcp/calls/{cid}/complete", {"status": "error", "error_code": "late"}))
        self.assertEqual((again["status"], again["error_code"]), ("ok", None))
        self.assertEqual(len(self.audit("mcp.tool.finish")), 1)
        self.err(self.c.post("/mcp/calls/mcc_" + "0" * 28 + "/complete", {"status": "ok"}), 404, "not_found")

    def test_finish_outcomes(self):
        for status, code, outcome in (("error", "boom", "error"), ("timeout", None, "error"), ("cancelled", None, "cancelled"),
                                      ("approval_required", None, "approval_required")):
            cid = self.ok(self.authorize(READ_TOOL))["call_id"]
            body = {"status": status, **({"error_code": code} if code else {})}
            self.assertEqual(self.ok(self.c.post(f"/mcp/calls/{cid}/complete", body))["status"], status)
        outcomes = sorted(i["outcome"] for i in self.audit("mcp.tool.finish"))
        self.assertEqual(outcomes, ["approval_required", "cancelled", "error", "error"])

    def test_duration_defaults_to_elapsed_time(self):
        clock = ManualClock()
        with AppEnv(packages=[mcpgate], clock=clock) as env:
            env.client.post("/settings", {"key": "mcp.enabled", "value": True})
            cid = env.client.post("/mcp/authorize", {"tool": READ_TOOL, "client": EXT}).json()["call_id"]
            clock.advance(2.5)
            done = env.client.post(f"/mcp/calls/{cid}/complete", {"status": "ok"}).json()
            self.assertEqual(done["duration_ms"], 2500)

    def test_secrets_are_redacted_in_row_and_audit(self):
        secret = "hunter2-NOT-A-REAL-SECRET"
        grant = self.ok(self.authorize(READ_TOOL, args={"password": secret, "path": "C:\\x", "note": f"password={secret}"}))
        self.ok(self.c.post(f"/mcp/calls/{grant['call_id']}/complete",
                            {"status": "ok", "result_preview": f"token=abcdef0123456789 and password={secret}",
                             "summary": f"password={secret}"}))
        row = self.calls()[0]
        dump = json.dumps(row) + json.dumps(self.audit("mcp.tool.call")) + json.dumps(self.audit("mcp.tool.finish"))
        self.assertNotIn(secret, dump)
        self.assertNotIn("abcdef0123456789", dump)
        self.assertEqual(row["args"]["password"], "<redacted>")
        self.assertEqual(row["args"]["path"], "C:\\x")
        raw = self.ctx.db.scalar("SELECT args || coalesce(result_preview, '') FROM mcp_calls")
        self.assertNotIn(secret, raw)

    def test_in_flight_cap_per_client(self):
        for _ in range(MAX_RUNNING_PER_CLIENT):
            self.ok(self.authorize(READ_TOOL))
        self.err(self.authorize(READ_TOOL), 429, "queue_full")
        other = {"name": "claude-code", "transport": "http"}
        self.ok(self.authorize(READ_TOOL, client=other))
        first = self.ctx.db.scalar("SELECT id FROM mcp_calls WHERE client_name = 'omp' ORDER BY ts, id LIMIT 1")
        self.ok(self.c.post(f"/mcp/calls/{first}/complete", {"status": "ok"}))
        self.ok(self.authorize(READ_TOOL))
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM mcp_calls WHERE client_name = 'omp' AND status = 'running'"),
                         MAX_RUNNING_PER_CLIENT)

    def test_old_running_rows_do_not_count_toward_the_cap(self):
        clock = ManualClock()
        with AppEnv(packages=[mcpgate], clock=clock) as env:
            c = env.client
            c.post("/settings", {"key": "mcp.enabled", "value": True})
            for _ in range(MAX_RUNNING_PER_CLIENT):
                self.assertEqual(c.post("/mcp/authorize", {"tool": READ_TOOL, "client": EXT}).status, 200)
            clock.advance(3700)
            self.assertEqual(c.post("/mcp/authorize", {"tool": READ_TOOL, "client": EXT}).status, 200)

    def test_listing_filters_and_paging(self):
        for tool in (READ_TOOL, "list_processes", READ_TOOL):
            cid = self.ok(self.authorize(tool))["call_id"]
            self.ok(self.c.post(f"/mcp/calls/{cid}/complete", {"status": "ok"}))
        self.ok(self.authorize(READ_TOOL, client={"name": "codex", "transport": "http"}))
        self.assertEqual(len(self.calls(tool=READ_TOOL)), 3)
        self.assertEqual(len(self.calls(status="running")), 1)
        self.assertEqual(len(self.calls(client="codex")), 1)
        page = self.ok(self.c.get("/mcp/calls?limit=2&offset=0"))
        self.assertEqual((len(page["items"]), page["page"]["total"]), (2, 4))

    def test_clients_and_counts_in_status(self):
        self.ok(self.authorize(READ_TOOL))
        self.ok(self.authorize(READ_TOOL))
        self.ok(self.authorize(READ_TOOL, client={"name": "codex", "version": "2", "transport": "http", "session_id": "s1"}))
        st = self.ok(self.c.get("/mcp/status"))
        names = {(c["name"], c["transport"]): c for c in st["clients"]}
        self.assertEqual(names[("omp", "stdio")]["calls"], 2)
        self.assertEqual(names[("codex", "http")]["session_id"], "s1")
        self.assertEqual(st["counts"]["calls_24h"], 3)
        self.assertTrue(st["enabled"])
        self.assertEqual((st["profile"], st["agent_profile"]), ("read_only", "investigation"))
        self.assertIn("installed", st["sdk"])
        self.assertFalse(st["transports"]["http"]["running"])
        self.assertEqual(st["transports"]["http"]["url"], "http://127.0.0.1:8766/mcp")

    def test_status_counts_denied_and_errors(self):
        self.err(self.authorize(INV_TOOL), 403, "tool_denied")
        cid = self.ok(self.authorize(READ_TOOL))["call_id"]
        self.ok(self.c.post(f"/mcp/calls/{cid}/complete", {"status": "error", "error_code": "x"}))
        counts = self.ok(self.c.get("/mcp/status"))["counts"]
        self.assertEqual((counts["denied_24h"], counts["errors_24h"], counts["calls_24h"]), (1, 1, 2))

    def test_history_is_pruned_to_the_newest_rows(self):
        with mock.patch("sentinel.mcpgate.service.MAX_CALLS_KEPT", 5):
            for i in range(8):
                cid = self.ok(self.authorize(READ_TOOL, args={"i": i}))["call_id"]
                self.ok(self.c.post(f"/mcp/calls/{cid}/complete", {"status": "ok"}))
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM mcp_calls"), 5)
        kept = sorted(r["args"]["i"] for r in self.calls())
        self.assertEqual(kept, [3, 4, 5, 6, 7])

    def test_heartbeat_events_and_transport_state(self):
        self.err(self.c.post("/mcp/heartbeat", {}), 422, "validation_failed")
        self.ok(self.c.post("/mcp/heartbeat", {"transport": "stdio", "pid": 99, "client": {"name": "omp", "version": "1"}}))
        t = self.ok(self.c.get("/mcp/status"))["transports"]["stdio"]
        self.assertTrue(t["seen"])
        self.assertEqual(t["pid"], 99)
        started = iso(self.ctx.clock.now())
        self.ok(self.c.post("/mcp/heartbeat", {"transport": "http", "pid": 7, "port": 8766, "version": "1.28", "started_at": started}))
        http = self.ok(self.c.get("/mcp/status"))["transports"]["http"]
        self.assertTrue(http["running"])
        self.assertEqual((http["pid"], http["started_at"]), (7, started))
        self.assertIsNone(http["reason"])

    def test_events(self):
        self.assertEqual(self.c.post("/mcp/events", {"level": "warn", "source": "http", "message": "password=hunter2-X"}).status, 201)
        self.assertEqual(self.c.post("/mcp/events", {"level": "info", "source": "gate", "message": "hello"}).status, 201)
        self.err(self.c.post("/mcp/events", {"level": "fatal", "source": "x", "message": "m"}), 422, "validation_failed")
        items = self.ok(self.c.get("/mcp/events"))["items"]
        self.assertEqual([i["message"] for i in items][0], "hello")
        warn = self.ok(self.c.get("/mcp/events?level=warn"))["items"]
        self.assertEqual(len(warn), 1)
        self.assertNotIn("hunter2-X", warn[0]["message"])


class RestartTest(unittest.TestCase):
    def test_running_calls_are_reaped_on_restart(self):
        data = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-test-"))
        self.addCleanup(shutil.rmtree, data, ignore_errors=True)
        with AppEnv(packages=[mcpgate], data_dir=data) as env:
            env.client.post("/settings", {"key": "mcp.enabled", "value": True})
            running = env.client.post("/mcp/authorize", {"tool": READ_TOOL, "client": EXT}).json()["call_id"]
            done = env.client.post("/mcp/authorize", {"tool": READ_TOOL, "client": EXT}).json()["call_id"]
            env.client.post(f"/mcp/calls/{done}/complete", {"status": "ok"})
        with AppEnv(packages=[mcpgate], data_dir=data) as env:
            rows = {r["id"]: r for r in env.client.get("/mcp/calls").json()["items"]}
            self.assertEqual(rows[running]["status"], "interrupted")
            self.assertIsNotNone(rows[running]["finished_at"])
            self.assertEqual(rows[done]["status"], "ok")
            self.assertTrue(env.client.get("/settings").status == 200)
            logged = env.client.get("/mcp/events").json()["items"]
            self.assertTrue(any("interrupted" in e["message"] for e in logged))
            self.assertEqual(env.client.get("/mcp/status").json()["enabled"], True)


class AgentClientTest(GateCase):
    def setUp(self):
        super().setUp()
        self.agent = AgentStub()
        self.ctx.services["agent"] = self.agent
        self.configure(profile="read_only", agent_profile="investigation")

    def test_no_run_id_is_refused(self):
        self.err(self.authorize(READ_TOOL, client={"name": AGENT_CLIENT, "transport": "stdio"}), 403, "agent_run_inactive")
        self.assertEqual(self.calls()[0]["error_code"], "agent_run_inactive")

    def test_inactive_run_is_refused(self):
        e = self.err(self.authorize(READ_TOOL, client=AGENT), 403, "agent_run_inactive")
        self.assertEqual(e["details"]["run_id"], RUN_ID)

    def test_active_run_uses_the_agent_profile(self):
        self.agent.active.add(RUN_ID)
        self.assertEqual(self.ok(self.authorize(INV_TOOL, client=AGENT))["profile"], "investigation")
        self.err(self.authorize(INV_TOOL), 403, "tool_denied")  # external client is still read_only
        self.assertEqual(self.err(self.authorize(REM_TOOL, client=AGENT), 403, "tool_denied")["details"]["reason"], "profile")
        self.setting("mcp.agent_profile", "read_only")
        self.err(self.authorize(INV_TOOL, client=AGENT), 403, "tool_denied")

    def test_run_ending_revokes_access(self):
        self.agent.active.add(RUN_ID)
        self.ok(self.authorize(READ_TOOL, client=AGENT))
        self.agent.active.clear()
        self.err(self.authorize(READ_TOOL, client=AGENT), 403, "agent_run_inactive")

    def test_no_agent_service_means_refused(self):
        del self.ctx.services["agent"]
        self.err(self.authorize(READ_TOOL, client=AGENT), 403, "agent_run_inactive")

    def test_agent_still_obeys_kill_switch_and_disabled_tools(self):
        self.agent.active.add(RUN_ID)
        self.setting("mcp.disabled_tools", [READ_TOOL])
        self.assertEqual(self.err(self.authorize(READ_TOOL, client=AGENT), 403, "tool_denied")["details"]["reason"], "disabled")
        self.setting("mcp.enabled", False)
        self.err(self.authorize(INV_TOOL, client=AGENT), 403, "mcp_disabled")

    def test_agent_policy_uses_agent_profile(self):
        pol = self.ok(self.c.get(f"/mcp/policy?client={AGENT_CLIENT}"))
        self.assertEqual(pol["profile"], "investigation")
        self.assertTrue({t["name"]: t for t in pol["tools"]}[INV_TOOL]["allowed"])


class PendingTest(GateCase):
    def setUp(self):
        super().setUp()
        self.configure(profile="remediation", remediation=[REM_TOOL])
        self.args = {"pid": 4242, "start": "2026-01-01T00:00:00Z", "reason": "test"}

    def create(self, tool=REM_TOOL, args=None, request=None, client="omp"):
        body = {"tool": tool, "args": self.args if args is None else args, "client_name": client}
        if request is not None:
            body["approval_request"] = request
        return self.ok(self.c.post("/mcp/pending", body), 201)

    def decide(self, pid, decision="approve", approval_id=None):
        body = {"decision": decision, **({"approval_id": approval_id} if approval_id else {})}
        return self.c.post(f"/mcp/pending/{pid}/decide", body)

    def consume(self, pid, tool=REM_TOOL, args=None):
        return self.c.post(f"/mcp/pending/{pid}/consume", {"args_digest": McpGate.args_digest(tool, self.args if args is None else args)})

    def test_create_and_read(self):
        p = self.create()
        self.assertTrue(p["id"].startswith("mcp_"))
        self.assertEqual((p["status"], p["tool"], p["tier"], p["client_name"]), ("pending", REM_TOOL, "remediation", "omp"))
        self.assertEqual(p["args"], self.args)
        self.assertEqual(p["args_digest"], McpGate.args_digest(REM_TOOL, self.args))
        self.assertEqual(parse_iso(p["expires_at"]) - parse_iso(p["created_at"]), timedelta(seconds=PENDING_TTL_S))
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["id"], p["id"])
        self.assertEqual(len(self.audit("mcp.pending.create", "approval")), 1)
        self.err(self.c.get("/mcp/pending/mcp_" + "0" * 28), 404, "not_found")

    def test_digest_ignores_pending_id_and_key_order(self):
        base = McpGate.args_digest(REM_TOOL, self.args)
        self.assertEqual(base, McpGate.args_digest(REM_TOOL, {**self.args, "pending_id": "mcp_x"}))
        self.assertEqual(base, McpGate.args_digest(REM_TOOL, dict(reversed(list(self.args.items())))))
        self.assertNotEqual(base, McpGate.args_digest(REM_TOOL, {**self.args, "pid": 1}))
        self.assertNotEqual(base, McpGate.args_digest("add_exclusion", self.args))

    def test_duplicate_open_request_is_reused(self):
        a, b = self.create(), self.create()
        self.assertEqual(a["id"], b["id"])
        self.assertNotEqual(self.create(args={**self.args, "pid": 5})["id"], a["id"])
        self.assertNotEqual(self.create(client="codex")["id"], a["id"])
        self.assertEqual(len(self.audit("mcp.pending.create", "approval")), 3)

    def test_only_approval_tools_can_be_pending(self):
        self.err(self.c.post("/mcp/pending", {"tool": READ_TOOL, "client_name": "omp"}), 400, "bad_request")
        self.err(self.c.post("/mcp/pending", {"tool": "nope", "client_name": "omp"}), 404, "not_found")
        self.create(tool=VT_TOOL, args={"indicators": ["a" * 64]}, request={"action": "intel.lookup"})

    def test_approve_then_consume_exactly_once(self):
        p = self.create()
        d = self.ok(self.decide(p["id"]))
        self.assertEqual(d["status"], "approved")
        self.assertIsNone(d["approval_id"])
        self.assertEqual(parse_iso(d["expires_at"]) - parse_iso(d["decided_at"]), timedelta(seconds=APPROVED_TTL_S))
        used = self.ok(self.consume(p["id"]))
        self.assertEqual((used["status"], used["tool"]), ("consumed", REM_TOOL))
        self.assertEqual(self.err(self.consume(p["id"]), 403, "pending_invalid")["details"]["reason"], "consumed")
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "consumed")
        actions = [i["action"] for i in self.ctx.audit.list(category="approval", limit=50)[0]]
        for a in ("mcp.pending.create", "mcp.pending.approve", "mcp.pending.consume"):
            self.assertIn(a, actions)
        approve = self.audit("mcp.pending.approve", "approval")[0]
        self.assertEqual(approve["actor"], "user")

    def test_consume_requires_approval(self):
        p = self.create()
        self.assertEqual(self.err(self.consume(p["id"]), 403, "pending_invalid")["details"]["reason"], "not_approved")
        self.ok(self.decide(p["id"], "deny"))
        self.assertEqual(self.err(self.consume(p["id"]), 403, "pending_invalid")["details"]["reason"], "not_approved")
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "denied")
        self.assertEqual(self.audit("mcp.pending.deny", "approval")[0]["outcome"], "denied")

    def test_digest_mismatch_does_not_consume(self):
        p = self.create()
        self.ok(self.decide(p["id"]))
        e = self.err(self.consume(p["id"], args={**self.args, "pid": 4}), 403, "pending_invalid")
        self.assertEqual(e["details"]["reason"], "digest_mismatch")
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "approved")
        self.ok(self.consume(p["id"]))  # the right arguments still work
        self.err(self.c.post(f"/mcp/pending/{p['id']}/consume", {"args_digest": "zz"}), 422, "validation_failed")

    def test_approved_request_expires_after_ttl(self):
        p = self.create()
        self.ok(self.decide(p["id"]))
        old = iso(self.ctx.clock.now() - timedelta(seconds=APPROVED_TTL_S + 5))
        self.ctx.db.execute("UPDATE mcp_pending SET decided_at = ? WHERE id = ?", (old, p["id"]))
        self.assertEqual(self.err(self.consume(p["id"]), 403, "pending_invalid")["details"]["reason"], "expired")
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "expired")

    def test_waiting_request_expires_after_ttl(self):
        p = self.create()
        old = iso(self.ctx.clock.now() - timedelta(seconds=PENDING_TTL_S + 5))
        self.ctx.db.execute("UPDATE mcp_pending SET created_at = ? WHERE id = ?", (old, p["id"]))
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "expired")
        self.err(self.decide(p["id"]), 409, "conflict")
        self.assertEqual(self.err(self.consume(p["id"]), 403, "pending_invalid")["details"]["reason"], "expired")
        self.assertNotEqual(self.create()["id"], p["id"])  # an expired request is not reused

    def test_expiry_by_clock(self):
        clock = ManualClock()
        with AppEnv(packages=[mcpgate], clock=clock) as env:
            c = env.client
            c.post("/settings", {"key": "mcp.enabled", "value": True})
            created = c.post("/mcp/pending", {"tool": REM_TOOL, "args": self.args, "client_name": "omp"}).json()
            c.post(f"/mcp/pending/{created['id']}/decide", {"decision": "approve"})
            clock.advance(APPROVED_TTL_S + 1)
            r = c.post(f"/mcp/pending/{created['id']}/consume", {"args_digest": McpGate.args_digest(REM_TOOL, self.args)})
            self.assertEqual((r.status, r.json()["error"]["details"]["reason"]), (403, "expired"))

    def test_decide_is_final(self):
        p = self.create()
        self.ok(self.decide(p["id"], "deny"))
        self.err(self.decide(p["id"]), 409, "conflict")
        self.err(self.decide(p["id"], "deny"), 409, "conflict")
        self.err(self.c.post(f"/mcp/pending/{p['id']}/decide", {"decision": "maybe"}), 422, "validation_failed")
        self.err(self.decide("mcp_" + "0" * 28), 404, "not_found")

    def test_approval_request_needs_a_matching_sentinel_approval(self):
        request = {"action": "intel.lookup", "target": "x", "params": {}}
        p = self.create(tool=VT_TOOL, args={"indicators": ["a" * 64]}, request=request)
        self.assertEqual(p["approval_request"]["action"], "intel.lookup")
        self.err(self.decide(p["id"]), 400, "bad_request")
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "pending")
        apv = "apv_" + "1" * 28
        self.err(self.decide(p["id"], approval_id="nonsense"), 422, "validation_failed")
        self.err(self.decide(p["id"], approval_id=apv), 404, "not_found")  # unknown to this session
        approvals = self.ctx.approvals
        with mock.patch.object(approvals, "get", return_value={"id": apv, "action": "report.export", "status": "active"}):
            self.err(self.decide(p["id"], approval_id=apv), 403, "approval_invalid")
        with mock.patch.object(approvals, "get", return_value={"id": apv, "action": "intel.lookup", "status": "consumed"}):
            self.err(self.decide(p["id"], approval_id=apv), 403, "approval_invalid")
        self.assertEqual(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))["status"], "pending")
        with mock.patch.object(approvals, "get", return_value={"id": apv, "action": "intel.lookup", "status": "active"}):
            d = self.ok(self.decide(p["id"], approval_id=apv))
        self.assertEqual((d["status"], d["approval_id"]), ("approved", apv))
        used = self.ok(self.consume(p["id"], tool=VT_TOOL, args={"indicators": ["a" * 64]}))
        self.assertEqual(used["approval_id"], apv)

    def test_denying_needs_no_approval_id(self):
        p = self.create(tool=VT_TOOL, args={"indicators": ["b" * 64]}, request={"action": "intel.lookup"})
        self.assertEqual(self.ok(self.decide(p["id"], "deny"))["status"], "denied")

    def test_listing_by_status_and_count(self):
        a, b = self.create(), self.create(args={**self.args, "pid": 9})
        self.ok(self.decide(a["id"]))
        self.assertEqual([i["id"] for i in self.ok(self.c.get("/mcp/pending?status=pending"))["items"]], [b["id"]])
        self.assertEqual(self.ok(self.c.get("/mcp/pending"))["page"]["total"], 2)
        self.assertEqual(self.ok(self.c.get("/mcp/status"))["counts"]["pending"], 1)

    def test_secrets_in_pending_args_are_redacted(self):
        secret = "hunter2-NOT-A-REAL-SECRET"
        p = self.create(args={**self.args, "api_key": secret})
        self.assertNotIn(secret, json.dumps(self.ok(self.c.get(f"/mcp/pending/{p['id']}"))))
        self.assertNotIn(secret, self.ctx.db.scalar("SELECT args FROM mcp_pending"))

    def test_pending_is_independent_of_the_master_switch_and_profile(self):
        # the gate only records the request; whether the tool may run is decided by authorize on the original call
        self.setting("mcp.enabled", False)
        self.assertEqual(self.create()["status"], "pending")


class ConnectionTest(GateCase):
    env_kw = {"protector": FakeProtector()}

    def test_stdio_and_http_details(self):
        c = self.ok(self.c.get("/mcp/connection"))
        script = os.path.join(McpGate.repo_root(), "mcp_server.py")
        self.assertEqual(c["script"], script)
        self.assertEqual(c["stdio"]["args"], [script])
        self.assertEqual(c["stdio"]["env"]["SENTINEL_PORT"], str(self.ctx.config.port))
        self.assertEqual(c["stdio"]["cwd"], McpGate.repo_root())
        self.assertNotEqual(os.path.basename(c["python"]).lower(), "pythonw.exe")
        self.assertEqual(c["http"]["port"], 8766)
        self.assertEqual(c["http"]["url"], "http://127.0.0.1:8766/mcp")
        self.assertTrue(c["http"]["token_set"])
        self.assertGreaterEqual(len(c["http"]["token"]), 32)

    def test_snippets_carry_script_port_and_token(self):
        c = self.ok(self.c.get("/mcp/connection"))
        token = c["http"]["token"]
        self.assertEqual(set(c["snippets"]), {"omp", "claude_code", "codex", "generic"})
        for client, snippets in c["snippets"].items():
            self.assertTrue(snippets, client)
            for s in snippets:
                self.assertTrue({"label", "language", "text"} <= set(s), s)
        text = {k: "\n".join(s["text"] for s in v) for k, v in c["snippets"].items()}
        for client, body in text.items():
            self.assertIn("mcp_server.py", body, client)
            self.assertIn("8766", body, client)
            self.assertIn("SENTINEL_PORT", body, client)
        for client in ("omp", "claude_code", "generic"):
            self.assertIn(token, text[client])
        self.assertNotIn(token, text["codex"])  # codex reads the token from the environment
        self.assertIn("bearer_token_env_var", text["codex"])
        self.assertIn("claude mcp add --transport stdio", text["claude_code"])
        self.assertIn("claude mcp add --transport http sentinel http://127.0.0.1:8766/mcp", text["claude_code"])
        self.assertIn("[mcp_servers.sentinel]", text["codex"])
        omp = json.loads(c["snippets"]["omp"][0]["text"])["mcpServers"]["sentinel"]
        self.assertEqual((omp["type"], omp["args"]), ("stdio", [c["script"]]))
        self.assertEqual(omp["env"]["SENTINEL_MCP_CLIENT"], "omp")
        stdio_snippet = text["claude_code"].split("\n")[0]
        self.assertIn(c["script"], stdio_snippet)

    def test_port_follows_the_setting(self):
        self.setting("mcp.http_port", 9123)
        c = self.ok(self.c.get("/mcp/connection"))
        self.assertEqual(c["http"]["url"], "http://127.0.0.1:9123/mcp")
        self.assertIn("9123", "\n".join(s["text"] for s in c["snippets"]["generic"]))

    def test_token_is_stable_and_rotation_changes_it(self):
        first = self.ok(self.c.get("/mcp/connection"))["http"]["token"]
        self.assertEqual(self.ok(self.c.get("/mcp/connection"))["http"]["token"], first)
        rotated = self.ok(self.c.post("/mcp/http-token/rotate"))
        self.assertNotEqual(rotated["http"]["token"], first)
        self.assertEqual(self.ok(self.c.get("/mcp/connection"))["http"]["token"], rotated["http"]["token"])
        self.assertIn(rotated["http"]["token"], "\n".join(s["text"] for s in rotated["snippets"]["omp"]))
        rot = self.audit("mcp.token.rotate", "credential")
        self.assertEqual(len(rot), 1)
        self.assertNotIn(rotated["http"]["token"], json.dumps(self.ctx.audit.list(category="credential", limit=50)[0]))
        self.err(self.c.post("/mcp/http-token/rotate", {"x": 1}), 422, "validation_failed")

    def test_pythonw_is_swapped_for_python(self):
        with mock.patch.object(sys, "executable", os.path.join("C:\\Py", "pythonw.exe")):
            self.assertEqual(McpGate.python_exe(), os.path.join("C:\\Py", "python.exe"))
        with mock.patch.object(sys, "executable", os.path.join("C:\\Py", "python.exe")):
            self.assertEqual(McpGate.python_exe(), os.path.join("C:\\Py", "python.exe"))


class NoCredentialStoreTest(GateCase):
    def test_no_token_without_a_credential_store(self):
        c = self.ok(self.c.get("/mcp/connection"))
        self.assertFalse(c["http"]["token_set"])
        self.assertIsNone(c["http"]["token"])
        self.assertEqual(c["http"]["reason"], "secure credential store unavailable")
        self.assertIn("mcp_server.py", c["snippets"]["omp"][0]["text"])
        self.assertIn("YOUR_SENTINEL_MCP_TOKEN", "\n".join(s["text"] for s in c["snippets"]["omp"]))
        self.err(self.c.post("/mcp/http-token/rotate"), 503, "feature_unavailable")
        self.assertEqual(self.audit("mcp.token.rotate", "credential"), [])

    def test_status_explains_why_http_is_not_running(self):
        self.configure()
        self.setting("mcp.http_enabled", True)
        http = self.ok(self.c.get("/mcp/status"))["transports"]["http"]
        self.assertFalse(http["running"])
        self.assertIn("credential store", http["reason"])


class SelfTestJobTest(GateCase):
    def test_test_route_runs_a_job_that_blocks_without_a_server(self):
        r = self.c.post("/mcp/test", {"tool": READ_TOOL})
        body = self.ok(r, 202)
        job_id = body["job"]["id"]
        self.ctx.jobs.wait(job_id, timeout=20)
        job = self.ok(self.c.get(f"/jobs/{job_id}"))
        self.assertEqual(job["state"], "blocked", json.dumps(job)[:500])
        self.assertEqual(job["error"]["code"], "feature_unavailable")
        self.assertIn("running Sentinel server", job["error"]["message"])

    def test_test_route_passes_tool_and_args_to_the_bridge(self):
        seen = {}

        def selftest(tool, args):
            seen.update(tool=tool, args=args)
            return {"ok": True, "steps": [{"name": "spawn+initialize", "ok": True, "ms": 5, "detail": "2025-11-25"}],
                    "tools_listed": 3, "tool_result_preview": "{}"}

        self.env.legacy.mcp_selftest = selftest
        body = self.ok(self.c.post("/mcp/test", {"tool": "list_processes", "args": {"limit": 1}}), 202)
        self.ctx.jobs.wait(body["job"]["id"], timeout=20)
        job = self.ok(self.c.get(f"/jobs/{body['job']['id']}"))
        self.assertEqual(job["state"], "completed", json.dumps(job)[:500])
        self.assertEqual(seen, {"tool": "list_processes", "args": {"limit": 1}})
        self.assertEqual(job["result"]["tools_listed"], 3)

    def test_default_tool_and_strict_body(self):
        seen = {}
        self.env.legacy.mcp_selftest = lambda tool, args: seen.update(tool=tool) or {"ok": True, "steps": []}
        body = self.ok(self.c.post("/mcp/test", {}), 202)
        self.ctx.jobs.wait(body["job"]["id"], timeout=20)
        self.assertEqual(seen["tool"], "get_system_status")
        self.err(self.c.post("/mcp/test", {"tool": READ_TOOL, "x": 1}), 422, "validation_failed")


class SecurityTest(GateCase):
    def test_every_route_needs_the_token(self):
        for method, path in (("get", "/mcp/status"), ("get", "/mcp/tools"), ("get", "/mcp/connection"), ("get", "/mcp/policy"),
                             ("get", "/mcp/calls"), ("get", "/mcp/events"), ("get", "/mcp/pending"),
                             ("post", "/mcp/authorize"), ("post", "/mcp/pending"), ("post", "/mcp/test"),
                             ("post", "/mcp/http-token/rotate"), ("post", "/mcp/heartbeat"), ("post", "/mcp/events")):
            r = getattr(self.c, method)(path, auth=False)
            self.assertEqual(r.status, 401, f"{method} {path}")

    def test_no_route_can_issue_a_sentinel_approval(self):
        self.configure(profile="remediation", remediation=[REM_TOOL])
        p = self.ok(self.c.post("/mcp/pending", {"tool": REM_TOOL, "args": {"pid": 1}, "client_name": "omp"}), 201)
        self.ok(self.c.post(f"/mcp/pending/{p['id']}/decide", {"decision": "approve"}))
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM approvals"), 0)


if __name__ == "__main__":
    unittest.main()
