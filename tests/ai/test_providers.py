"""Provider configuration: derived locality, endpoint validation, credentials (never returned), discovery/test jobs."""
import json
import os
import unittest

from tests.ai.helpers import API_KEY, CLOUD, LOCAL, AIEnv


class ProviderConfigTests(unittest.TestCase):
    def test_locality_is_derived_from_endpoint(self):
        with AIEnv() as env:
            self.assertEqual(env.add_provider(endpoint="http://localhost:11434/v1/")["locality"], "local")
            self.assertEqual(env.add_provider(endpoint="http://[::1]:8080/v1")["locality"], "local")
            p = env.add_provider(endpoint="http://127.0.0.5:9000")
            self.assertEqual((p["locality"], p["endpoint"]), ("local", "http://127.0.0.5:9000"))
            c = env.add_provider(endpoint=CLOUD)
            self.assertEqual((c["locality"], c["endpoint_host"]), ("cloud", "api.cloud.test"))
            self.assertEqual(c["kind"], "openai_compatible")
            self.assertEqual(c["pricing"], {"input_per_mtok": None, "output_per_mtok": None, "currency": "USD", "price_known": False})

    def test_bad_endpoints_rejected(self):
        with AIEnv() as env:
            own = f"http://127.0.0.1:{env.client.port}/v1"
            for endpoint, code in (("http://api.cloud.test/v1", "non_https"), ("https://10.0.0.5/v1", "non_public_address"),
                                   ("https://192.168.1.10/v1", "non_public_address"), ("ftp://127.0.0.1/v1", "invalid_scheme"),
                                   ("https://user:pw@api.cloud.test/v1", "credentials_in_url"),
                                   ("https://api.cloud.test/v1?key=1", "invalid_url"), (own, "own_port")):
                r = env.client.post("/providers", {"name": "x", "endpoint": endpoint})
                self.assertEqual(r.status, 422, endpoint)
                self.assertEqual(r.json()["error"]["details"]["errors"][0]["code"], code, endpoint)
            # locality cannot be declared by the user
            r = env.client.post("/providers", {"name": "x", "endpoint": CLOUD, "locality": "local"})
            self.assertEqual(r.status, 422)
            self.assertEqual(env.client.get("/providers").json()["page"]["total"], 0)

    def test_local_endpoint_registered_and_forgotten(self):
        with AIEnv() as env:
            p = env.add_provider(endpoint=LOCAL)
            self.assertIn(("http", "127.0.0.1", 11434), env.ctx.outbound._local)
            env.add_provider(expect=200, id=p["id"], enabled=False)
            self.assertNotIn(("http", "127.0.0.1", 11434), env.ctx.outbound._local)
            env.add_provider(expect=200, id=p["id"], enabled=True)
            self.assertEqual(env.client.post(f"/providers/{p['id']}/delete", {}).status, 200)
            self.assertNotIn(("http", "127.0.0.1", 11434), env.ctx.outbound._local)
            self.assertEqual(env.client.get(f"/providers/{p['id']}").status, 404)

    def test_api_key_stored_only_in_credentials_and_never_returned(self):
        with AIEnv() as env:
            c = env.add_provider(endpoint=CLOUD, api_key=API_KEY)
            self.assertTrue(c["has_credential"])
            self.assertNotIn("api_key", c)
            self.assertEqual(env.ctx.credentials.get(f"ai.provider.{c['id']}"), API_KEY)
            for path in ("/providers", f"/providers/{c['id']}", "/audit", "/features"):
                self.assertNotIn(API_KEY.encode(), env.client.get(path).body, path)
            env.ctx.db.close_all()
            for name in os.listdir(env.data_dir):
                if name.startswith("sentinel.db"):
                    with open(os.path.join(env.data_dir, name), "rb") as fh:
                        self.assertNotIn(API_KEY.encode(), fh.read(), name)

    def test_key_rejected_without_secure_storage(self):
        with AIEnv(protector=None) as env:
            r = env.client.post("/providers", {"name": "Cloud", "endpoint": CLOUD, "api_key": API_KEY})
            self.assertEqual(r.status, 503)
            self.assertEqual(r.json()["error"]["code"], "feature_unavailable")
            self.assertEqual(env.client.get("/providers").json()["page"]["total"], 0)
            self.assertFalse(env.client.get("/features").json()["features"]["ai.cloud"]["available"])

    def test_endpoint_origin_change_drops_key(self):
        with AIEnv() as env:
            c = env.add_provider(endpoint=CLOUD, api_key=API_KEY, default_model="m")
            env.client.get(f"/providers/{c['id']}")
            u = env.add_provider(expect=200, id=c["id"], endpoint="https://other.cloud.test/v1")
            self.assertFalse(u["has_credential"])
            self.assertTrue(any("API key was removed" in n for n in u["notes"]))
            # same origin, different path keeps the key
            u = env.add_provider(expect=200, id=c["id"], api_key=API_KEY)
            u = env.add_provider(expect=200, id=c["id"], endpoint="https://other.cloud.test/v2")
            self.assertTrue(u["has_credential"])
            u = env.add_provider(expect=200, id=c["id"], clear_api_key=True)
            self.assertFalse(u["has_credential"])

    def test_features(self):
        with AIEnv() as env:
            f = env.client.get("/features").json()
            feats = f["features"]
            self.assertFalse(feats["ai.binary_transfer"]["available"])
            self.assertFalse(feats["ai.native_providers"]["available"])
            self.assertFalse(feats["ai.local"]["enabled"])
            env.add_provider()
            self.assertTrue(env.client.get("/features").json()["features"]["ai.local"]["enabled"])
            apv = {a["name"]: a for a in f["actions"]}
            self.assertTrue(apv["ai.cloud_transfer"]["has_binder"])
            self.assertFalse(apv["ai.binary_transfer"]["enabled"])
            r = env.client.post("/approvals", {"action": "ai.binary_transfer", "target": {}, "params": {}, "confirm": True})
            self.assertEqual(r.status, 503)


class ProviderJobTests(unittest.TestCase):
    def test_model_discovery_is_a_user_initiated_job(self):
        with AIEnv() as env:
            p = env.add_provider()
            self.assertEqual(env.transport.sent, [])  # creating a provider never contacts it
            env.transport.responses.append((200, {}, json.dumps({"object": "list", "data": [
                {"id": "llama-test:8b"}, {"id": "bad model name!"}, {"id": "qwen/test"}]}).encode()))
            r = env.client.get(f"/providers/{p['id']}/models")
            self.assertEqual(r.status, 202)
            job = env.wait(r.json()["job"]["id"])
            self.assertEqual(job["state"], "completed")
            self.assertEqual(job["result"]["models"], ["llama-test:8b", "qwen/test"])
            self.assertEqual(job["result"]["skipped_invalid"], 1)
            self.assertEqual(env.transport.sent[0].method, "GET")
            self.assertEqual(env.transport.sent[0].target, "/v1/models")
            self.assertEqual(env.client.get(f"/providers/{p['id']}").json()["models"], ["llama-test:8b", "qwen/test"])

    def test_connection_test(self):
        with AIEnv() as env:
            p = env.add_provider()
            env.transport.responses.append((200, {}, b'{"data":[{"id":"test-model"}]}'))
            job = env.wait(env.client.post(f"/providers/{p['id']}/test", {}).json()["job"]["id"])
            self.assertEqual(job["state"], "completed")
            self.assertTrue(job["result"]["ok"])
            self.assertTrue(job["result"]["default_model_listed"])
            env.transport.responses.append((401, {}, b'{"error":"bad key"}'))
            job = env.wait(env.client.post(f"/providers/{p['id']}/test", {}).json()["job"]["id"])
            self.assertFalse(job["result"]["ok"])
            self.assertEqual(job["result"]["reason"], "provider_auth_failed")

    def test_cloud_discovery_needs_outbound(self):
        with AIEnv() as env:
            c = env.add_provider(endpoint=CLOUD, api_key=API_KEY)
            r = env.client.get(f"/providers/{c['id']}/models")
            self.assertEqual(r.status, 503)
            self.assertEqual(env.transport.sent, [])
            env.ctx.settings.set("network.outbound_enabled", True)
            env.transport.responses.append((200, {}, b'{"data":[{"id":"cloud-model"}]}'))
            job = env.wait(env.client.get(f"/providers/{c['id']}/models").json()["job"]["id"])
            self.assertEqual(job["state"], "completed")
            req = env.transport.sent[0]
            self.assertEqual((req.scheme, req.host, req.ip), ("https", "api.cloud.test", "93.184.216.34"))
            self.assertEqual(req.headers.get("Authorization"), f"Bearer {API_KEY}")


if __name__ == "__main__":
    unittest.main()
