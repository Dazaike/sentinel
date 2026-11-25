"""Shared fixtures for AI tests: a mock OpenAI-compatible provider via FakeTransport, harmless synthetic evidence."""
import json

import sentinel.ai as ai
from sentinel.ai import prompts
from tests.support import AppEnv, FakeLegacyBridge, FakeResolver, FakeTransport, fake_connection, fake_process

LOCAL = "http://127.0.0.1:11434/v1"
LOCAL2 = "http://localhost:8081/v1"
CLOUD = "https://api.cloud.test/v1"
CLOUD_IP = "93.184.216.34"
API_KEY = "test-key-NOT-A-REAL-SECRET-0123456789"
SHA = "ab" * 32


class FakeProtector:
    """Reversible stand-in for DPAPI (tests only)."""
    scheme = "test-xor"

    def protect(self, data):
        return bytes(b ^ 0x5A for b in data)

    def unprotect(self, data):
        return bytes(b ^ 0x5A for b in data)


def completion(content, *, finish="stop", usage=(900, 150)):
    if not isinstance(content, str):
        content = json.dumps(content)
    body = {"id": "cmpl-test", "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": finish}]}
    if usage:
        body["usage"] = {"prompt_tokens": usage[0], "completion_tokens": usage[1], "total_tokens": sum(usage)}
    return 200, {"content-type": "application/json"}, json.dumps(body).encode()


def verdict(ref, **over):
    v = {"verdict": "suspicious", "confidence": "medium",
         "summary": "An unsigned binary running from a fixture folder.",
         "claims": [{"text": "The binary is not signed.", "stance": "supports", "evidence_refs": [ref]},
                    {"text": "The deterministic rule graded it low.", "stance": "context", "evidence_refs": [ref]}],
         "contrary_evidence": [{"text": "No network activity is recorded.", "evidence_refs": [ref]}],
         "unknowns": ["File hash"],
         "recommendations": [{"text": "Check where the file came from.", "kind": "investigate"}],
         "proposal": None}
    v.update(over)
    return v


def live(procs=None, conns=None):
    return {"procs": procs if procs is not None else [fake_process()], "conns": conns if conns is not None else [fake_connection()],
            "consent": [], "ts": 1767225600.0, "error": None, "defender": {}}


class AIEnv(AppEnv):
    def __init__(self, *, procs=None, modules=None, protector="fake", **kw):
        self.transport = FakeTransport()
        self.bridge = FakeLegacyBridge(live=live(procs), modules=modules)
        super().__init__(packages=[ai], legacy=self.bridge, transport=self.transport,
                         resolver=FakeResolver({"api.cloud.test": [CLOUD_IP]}),
                         protector=FakeProtector() if protector == "fake" else protector, **kw)

    @property
    def svc(self):
        return self.ctx.services["ai"]

    def add_provider(self, expect=201, **body):
        if "id" not in body:
            body.setdefault("name", "Test provider")
            body.setdefault("endpoint", LOCAL)
            body.setdefault("default_model", "test-model")
        r = self.client.post("/providers", body)
        assert r.status == expect, (r.status, r.body)
        return r.json()

    def investigate(self, target=None):
        r = self.client.post("/investigations", {"target": target or {"type": "process", "pid": 4242}})
        assert r.status == 201, (r.status, r.body)
        return r.json()

    def explain(self, inv_id, provider_id, expect=202, **body):
        r = self.client.post("/analysis/explain", {"investigation_id": inv_id, "provider_id": provider_id, **body})
        assert r.status == expect, (r.status, r.body)
        return r.json()

    def wait(self, job_id):
        job = self.ctx.jobs.wait(job_id, timeout=15)
        assert job["state"] not in ("queued", "running", "preflight"), job
        return job

    def run_explain(self, inv_id, provider_id, **body):
        return self.wait(self.explain(inv_id, provider_id, **body)["job"]["id"])

    def analysis(self, analysis_id):
        r = self.client.get(f"/analysis/{analysis_id}")
        assert r.status == 200, (r.status, r.body)
        return r.json()

    def analysis_of(self, job):
        refs = [x["id"] for x in job["result_refs"] if x["kind"] == "analysis"]
        assert refs, job
        return self.analysis(refs[-1])

    def sent_json(self, i=-1):
        return json.loads(self.transport.sent[i].body.decode("utf-8"))

    def sent_block(self, i=-1, message=1):
        """The parsed evidence JSON data block of a sent chat request."""
        content = self.sent_json(i)["messages"][message]["content"]
        return json.loads(content.split(prompts.BLOCK_START + "\n", 1)[1].split("\n" + prompts.BLOCK_END, 1)[0])

    def approve(self, approval_request):
        r = self.client.post("/approvals", approval_request)
        assert r.status == 201, (r.status, r.body)
        return r.json()["approval"]

    def enable_cloud(self, **body):
        self.ctx.settings.set("network.outbound_enabled", True)
        body.setdefault("name", "Cloud")
        body.setdefault("endpoint", CLOUD)
        body.setdefault("default_model", "cloud-model")
        body.setdefault("api_key", API_KEY)
        return self.add_provider(**body)
