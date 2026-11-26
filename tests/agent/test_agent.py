"""Autonomous agent: switch gate, output capture, failure, cancel kills the child, prompt contents.

The omp CLI is replaced by a Python child through the ``build_command`` seam; nothing here runs omp or the network.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import sentinel.agent as agent
import sentinel.mcpgate as mcpgate
from tests.support import AppEnv


class AgentTest(unittest.TestCase):
    def setUp(self):
        self.env = AppEnv(packages=[agent]).__enter__()
        self.ctx, self.c = self.env.ctx, self.env.client
        self.svc = self.ctx.services["agent"]
        self.svc.find_omp = lambda: "x"
        self.prompts = []

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def script(self, code):
        self.svc.build_command = lambda prompt: (self.prompts.append(prompt), [sys.executable, "-c", code])[1]

    def enable(self):
        r = self.c.post("/settings", {"key": "agent.enabled", "value": True})
        self.assertEqual(r.status, 200, r.body[:400])

    def run_task(self, task="do it", inv=None):
        body = {"task": task, **({"investigation_id": inv} if inv else {})}
        r = self.c.post("/agent/runs", body)
        self.assertEqual(r.status, 202, r.body[:400])
        return r.json()

    def finished(self, accepted):
        self.ctx.jobs.wait(accepted["job"]["id"], timeout=20)
        r = self.c.get(f"/agent/runs/{accepted['run_id']}")
        self.assertEqual(r.status, 200)
        return r.json()

    def test_off_by_default_refuses_and_stores_nothing(self):
        self.script("print('x')")
        r = self.c.post("/agent/runs", {"task": "x"})
        self.assertEqual(r.status, 503, r.body[:400])
        self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
        self.assertEqual(self.ctx.db.scalar("SELECT COUNT(*) FROM agent_runs"), 0)

    def test_output_is_captured(self):
        self.script("print('hello from agent')")
        self.enable()
        run = self.finished(self.run_task())
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["exit_code"], 0)
        self.assertIn("hello from agent", run["output"])

    def test_nonzero_exit_is_failed(self):
        self.script("import sys; print('boom'); sys.exit(3)")
        self.enable()
        run = self.finished(self.run_task())
        self.assertEqual((run["status"], run["exit_code"]), ("failed", 3))
        self.assertIn("boom", run["output"])

    def test_cancel_kills_the_child(self):
        pidfile = os.path.join(tempfile.mkdtemp(), "pid")
        self.script(f"import os, time; open({pidfile!r}, 'w').write(str(os.getpid())); time.sleep(60)")
        self.enable()
        accepted = self.run_task()
        deadline = time.monotonic() + 15
        pid_text = ""
        while not pid_text:
            self.assertLess(time.monotonic(), deadline, "child never started")
            if os.path.exists(pidfile):
                with open(pidfile) as f:
                    pid_text = f.read()
            time.sleep(0.1)
        pid = int(pid_text)
        self.assertEqual(self.c.post(f"/jobs/{accepted['job']['id']}/cancel", {}).status, 200)
        run = self.finished(accepted)
        self.assertEqual(run["status"], "cancelled")
        time.sleep(0.5)
        listing = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"], capture_output=True, text=True).stdout
        self.assertNotIn(str(pid), listing)

    def test_prompt_carries_task_and_investigation(self):
        self.script("print('ok')")
        self.enable()
        inv = self.c.post("/investigations", {"target": {"type": "process", "pid": 4242}}).json()["id"]
        self.finished(self.run_task("check the autoruns", inv))
        self.assertIn("check the autoruns", self.prompts[0])
        self.assertIn(inv, self.prompts[0])

    def test_command_runs_in_the_agent_workspace(self):
        cmd = self.svc.build_command("p")
        ws = os.path.join(self.ctx.config.data_dir, "agent-workspace")
        self.assertEqual(cmd[cmd.index("--cwd") + 1], ws)
        self.assertTrue(os.path.isdir(ws))


class AgentMcpConfigTest(unittest.TestCase):
    def setUp(self):
        self.env = AppEnv(packages=[mcpgate, agent]).__enter__()
        self.ctx, self.c = self.env.ctx, self.env.client
        self.svc = self.ctx.services["agent"]
        self.path = os.path.join(self.ctx.config.data_dir, "agent-workspace", ".omp", "mcp.json")

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def set_enabled(self, value):
        r = self.c.post("/settings", {"key": "mcp.enabled", "value": value})
        self.assertEqual(r.status, 200, r.body[:400])

    def test_enabled_writes_the_stdio_entry_and_disabled_removes_it(self):
        self.set_enabled(True)
        with mock.patch("importlib.util.find_spec", return_value=object()):
            self.svc._write_mcp_config("agr_test")
        with open(self.path, encoding="utf-8") as f:
            entry = json.load(f)["mcpServers"]["sentinel"]
        gate = self.ctx.services["mcpgate"]
        self.assertEqual(entry["type"], "stdio")
        self.assertEqual(entry["command"], gate.python_exe())
        self.assertEqual(entry["args"], [gate.script_path()])
        self.assertEqual(entry["env"]["SENTINEL_MCP_CLIENT"], "sentinel-agent")
        self.assertEqual(entry["env"]["SENTINEL_MCP_RUN"], "agr_test")
        self.assertEqual(entry["env"]["SENTINEL_PORT"], str(self.ctx.config.port))
        self.set_enabled(False)
        self.svc._write_mcp_config("agr_test")
        self.assertFalse(os.path.exists(self.path))

    def test_missing_sdk_removes_the_entry(self):
        self.set_enabled(True)
        with mock.patch("importlib.util.find_spec", return_value=object()):
            self.svc._write_mcp_config("agr_test")
        self.assertTrue(os.path.isfile(self.path))
        with mock.patch("importlib.util.find_spec", return_value=None):
            self.svc._write_mcp_config("agr_test")
        self.assertFalse(os.path.exists(self.path))


if __name__ == "__main__":
    unittest.main()
