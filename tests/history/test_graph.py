"""Evidence/ancestry graph: provenance on every edge, observed vs inferred certainty, bounded queries and truncation."""
import unittest

from tests.history.helpers import SHA_A, conn, feed, history_env, proc, rec
from tests.history.test_recorder import autoruns

PARENT_START = "2025-12-31T23:00:00.0000000+00:00"
CHILD_START = "2026-01-01T00:00:00.0000000+00:00"


class GraphTests(unittest.TestCase):
    def _inv(self, env, pid=4242):
        r = env.client.post("/investigations", {"target": {"type": "process", "pid": pid}})
        self.assertEqual(r.status, 201, r.body)
        return r.json()["id"]

    def test_provenance_and_certainty(self):
        with history_env() as env:
            parent = proc(10, PARENT_START, name="parent.exe", path=r"C:\Fixtures\parent.exe",
                          sig={"status": "Valid", "signer": "Fixture Corp"})
            child = proc(4242, CHILD_START, ppid=10)
            feed(env, [parent, child], [conn(host="c2.example.test")])
            rec(env).process_module("autoruns", autoruns(SHA_A))
            env.legacy.live["procs"] = [parent, child]
            inv = self._inv(env)
            g = env.client.get(f"/investigations/{inv}/graph?depth=3&limit=200").json()
            self.assertFalse(g["truncated"])
            nodes = {n["id"]: n for n in g["nodes"]}
            for e in g["edges"]:
                self.assertIn(e["certainty"], ("observed", "inferred"))
                self.assertTrue(e["provenance"].get("source"))
                self.assertIn(e["from"], nodes)
                self.assertIn(e["to"], nodes)
            by_type = {}
            for e in g["edges"]:
                by_type.setdefault(e["type"], []).append(e)
            parent_edge = by_type["parent_of"][0]
            self.assertEqual(parent_edge["certainty"], "observed")  # parent created before child, both identities known
            self.assertEqual(by_type["reverse_dns"][0]["certainty"], "inferred")  # PTR name is not what the process asked for
            self.assertEqual(by_type["owns_connection"][0]["certainty"], "observed")
            self.assertTrue(any(e["provenance"]["source"].startswith("sentinel.module:autoruns") for e in by_type["has_hash"]))
            self.assertIn("signed_by", by_type)
            self.assertIn("references", by_type)
            types = {n["type"] for n in g["nodes"]}
            self.assertTrue({"process", "file", "hash", "signer", "connection", "ip", "domain", "item"} <= types)

    def test_parent_by_ppid_only_is_inferred_and_reuse_rejected(self):
        with history_env() as env:
            late_parent = proc(10, "2026-01-01T00:30:00.0000000+00:00", name="late.exe", path=r"C:\Fixtures\late.exe")
            child = proc(4242, CHILD_START, ppid=10)
            feed(env, [late_parent, child])
            r = env.ctx.db.query_one("SELECT parent_key, parent_certainty FROM hist_process WHERE pid = 4242")
            self.assertEqual((r["parent_key"], r["parent_certainty"]), (None, "ppid_reused"))
            nostart_parent = proc(11, None, name="ns.exe", path=r"C:\Fixtures\ns.exe")
            child2 = proc(4343, CHILD_START, ppid=11)
            feed(env, [nostart_parent, child2])
            r = env.ctx.db.query_one("SELECT parent_certainty FROM hist_process WHERE pid = 4343")
            self.assertEqual(r["parent_certainty"], "inferred")
            env.legacy.live["procs"] = [nostart_parent, child2]
            g = env.client.get(f"/investigations/{self._inv(env, 4343)}/graph").json()
            pe = [e for e in g["edges"] if e["type"] == "parent_of"]
            self.assertEqual([e["certainty"] for e in pe], ["inferred"])

    def test_truncation_and_bounds(self):
        with history_env() as env:
            parent = proc(10, PARENT_START, name="parent.exe", path=r"C:\Fixtures\parent.exe")
            kids = [proc(1000 + i, CHILD_START, ppid=10, name=f"k{i}.exe", path=fr"C:\Fixtures\k{i}.exe") for i in range(60)]
            feed(env, [parent] + kids)
            env.legacy.live["procs"] = [parent]
            inv = self._inv(env, 10)
            g = env.client.get(f"/investigations/{inv}/graph?depth=2&limit=10").json()
            self.assertTrue(g["truncated"])
            self.assertLessEqual(len(g["nodes"]), 10)
            g = env.client.get(f"/investigations/{inv}/graph?depth=1&limit=500").json()
            self.assertTrue(g["truncated"])  # fan-out cap per expansion (25 children)
            for bad in ("depth=0", "depth=5", "limit=0", "limit=501", "depth=x"):
                self.assertEqual(env.client.get(f"/investigations/{inv}/graph?{bad}").status, 422, bad)
            self.assertEqual(env.client.get("/investigations/inv_missing/graph").status, 404)

    def test_evidence_nodes_are_claims(self):
        with history_env() as env:
            feed(env, [proc()])
            inv = self._inv(env)
            env.ctx.evidence.add(kind="intel.reputation", source="sentinel.intel", trust_class="external_claim", investigation_id=inv,
                                 observed_at="2026-01-01T00:00:10.000Z",
                                 data={"indicator": {"type": "domain", "value": "c2.example.test"}, "results": []})
            g = env.client.get(f"/investigations/{inv}/graph").json()
            ev = [n for n in g["nodes"] if n["type"] == "evidence"]
            self.assertEqual(ev[0]["props"]["trust_class"], "external_claim")
            claims = [e for e in g["edges"] if e["type"] == "claims_about"]
            self.assertEqual(claims[0]["to"], "domain:c2.example.test")
            about = [e for e in g["edges"] if e["type"] == "about"]
            self.assertIn("not verified", about[0]["props"]["note"])


if __name__ == "__main__":
    unittest.main()
