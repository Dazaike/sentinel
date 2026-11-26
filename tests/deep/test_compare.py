"""Reference registration and artifact-vs-reference comparison with two synthetic builds that differ in controlled
ways: missing reference/static, architecture/version/module-type mismatch, security-relevant differences, function
similarity with an explicit denominator, partial inputs, cancellation, identity mutation, caching and evidence."""
import os
from unittest import mock

from sentinel.app import DEFAULT_PACKAGES
from sentinel.deep import compare as cmpmod
from tests.deep.helpers import (ART_FUNCTIONS, REF_FUNCTIONS, VERSION, DeepTestCase, Gate, artifact_pe, export_lines,
                                reference_pe, sig_doc)
from tests.support import AppEnv

SIGNER = {"subject": "CN=Fixture Corp, O=Fixture Corp", "issuer": "CN=Fixture CA", "thumbprint": "AB" * 20}


class ReferenceTests(DeepTestCase):
    def test_manual_registration_records_provenance_and_signature(self):
        self.sig_docs["ref.exe"] = sig_doc("Valid", "Authenticode", signer=SIGNER)
        ref = self.register_reference("ref.exe", reference_pe())
        self.assertTrue(ref["id"].startswith("ref_"))
        self.assertEqual(len(ref["sha256"]), 64)
        self.assertEqual(ref["provenance"]["retrieval"], "manual")
        self.assertEqual(ref["provenance"]["asserted_by"], "user")
        self.assertEqual((ref["provenance"]["vendor"], ref["provenance"]["arch"], ref["provenance"]["channel"]),
                         ("Fixture Corp", "x64", "stable"))
        self.assertEqual((ref["signature"]["status"], ref["signature"]["signer"]), ("valid", "Fixture Corp"))
        self.assertTrue(any("assertions" in x for x in ref["limitations"]))
        self.assertEqual(self.sig_calls, [os.path.join(self.tmp.path, "ref.exe")])
        self.assertEqual(self.c.get("/references").json()["page"]["total"], 1)
        self.assertEqual(self.c.get(f"/references/{ref['id']}").json()["id"], ref["id"])
        # same file + same provenance -> same reference
        self.assertEqual(self.register_reference("ref.exe", reference_pe())["id"], ref["id"])
        self.assertEqual(self.ctx.audit.list(category="artifact", action="deep.reference.register")[1], 1)
        self.assert_no_network()

    def test_registration_validation(self):
        self.register_reference("notes.txt", b"plain text", expect=422)
        self.register_reference("ref.exe", reference_pe(), expect=422, arch="sparc")
        self.register_reference("ref.exe", reference_pe(), expect=422, vendor="bad\nvendor")
        self.register_reference("ref.exe", reference_pe(), expect=422, url="https://vendor.example/ref.exe")
        r = self.c.post("/references/register", {"path": os.path.join(self.tmp.path, "nope.exe"), "vendor": "v", "product": "p",
                                                 "version": "1", "arch": "x64", "channel": "stable"})
        self.assertEqual(r.status, 404)
        self.assertEqual(self.c.get("/references/ref_missing").status, 404)
        feats = self.c.get("/features").json()["features"]
        self.assertFalse(feats["deep.reference_fetch"]["available"])
        self.assertIn("not implemented", feats["deep.reference_fetch"]["reason"])
        self.assertEqual(self.c.post("/approvals", {"action": "deep.reference_fetch", "target": {}, "params": {},
                                                    "confirm": True}).status, 503)


class CompareTests(DeepTestCase):
    def setUp(self):
        super().setUp()
        self.sig_docs["ref.exe"] = sig_doc("Valid", "Authenticode", signer=SIGNER)
        self.art = self.ready_artifact("sample.exe", artifact_pe(), ART_FUNCTIONS)

    def ready_reference(self, data=None, functions=REF_FUNCTIONS, **prov):
        ref = self.register_reference("ref.exe", data or reference_pe(), **prov)
        self.analyze(ref["artifact_id"])
        if functions is not None:
            self.ghidra.outputs[ref["sha256"]] = export_lines(functions)
        return ref

    def test_missing_reference_static_or_unknown_ids(self):
        self.compare(self.art["id"], "ref_doesnotexist", expect=404)
        ref = self.register_reference("ref.exe", reference_pe())
        r = self.c.post("/analysis/compare", {"artifact_id": self.art["id"], "reference_id": ref["id"]})
        self.assertEqual(r.status, 409, r.body)
        self.assertEqual(r.json()["error"]["details"]["reason"], "static_analysis_required")
        self.assertEqual(r.json()["error"]["details"]["missing"], [{"role": "reference", "artifact_id": ref["artifact_id"]}])
        self.assertEqual(self.c.post("/analysis/compare", {"artifact_id": self.art["id"]}).status, 422)

    def test_controlled_differences_without_decompilation(self):
        ref = self.ready_reference()
        inv = self.investigate(self.art["id"])
        before = self.c.get(f"/investigations/{inv['id']}").json()
        job = self.compare(self.art["id"], ref["id"], investigation_id=inv["id"])
        self.assertEqual(job["state"], "completed", job)
        c = self.comparison(job)
        self.assertEqual(c["comparability"], "high")  # same arch, module type, product, version, linker, subsystem
        self.assertTrue(c["reasons"])
        m = c["metrics"]
        self.assertFalse(m["hashes"]["identical"])
        self.assertTrue(m["metadata"]["arch"]["same"])
        self.assertEqual(m["sections"]["added"], [".xdat"])
        self.assertIn("kernel32.dll!WriteProcessMemory", m["imports"]["added"])
        self.assertIn("wininet.dll!InternetOpenW", m["imports"]["added"])
        self.assertEqual(m["imports"]["removed"], [])
        self.assertEqual(m["strings"]["new_indicators"], [{"type": "url", "value": "http://update.example.invalid/stage2.bin"}])
        self.assertTrue({"injection", "credential_access"} <= {x["category"] for x in m["capabilities"]["added"]})
        self.assertFalse(m["signature"]["same"])
        self.assertEqual(m["functions"]["status"], "unavailable")
        self.assertIsNone(m["functions"]["similarity"])
        self.assertIn("union of both function sets", m["functions"]["denominator_definition"])
        kinds = {(x["kind"], x["category"]) for x in c["security_relevant_changes"]}
        for expected in (("new_import", "injection"), ("new_import", "credential_access"), ("new_import", "network"),
                         ("new_high_entropy_section", None), ("new_network_indicator", "network"),
                         ("signature_difference", None), ("new_capability", "injection")):
            self.assertIn(expected, kinds)
        text = str(c).lower()
        for word in ("patch", "bypass", "crack", "keygen", "likely_malicious", "verdict\":"):
            self.assertNotIn(word, text)
        self.assertTrue(any("not a probability" in x for x in c["limitations"]))
        # evidence, not a verdict; baseline severity untouched
        evs = self.c.get(f"/investigations/{inv['id']}/evidence?kind=deep.comparison").json()["items"]
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["trust_class"], "machine_observation")
        self.assertEqual(evs[0]["data"]["comparability"], "high")
        self.assertNotIn("verdict", evs[0]["data"])
        after = self.c.get(f"/investigations/{inv['id']}").json()
        self.assertEqual((before["rule_severity"], before["status"]), (after["rule_severity"], after["status"]))
        # cache by both hashes + inputs
        again = self.compare(self.art["id"], ref["id"])
        self.assertTrue(again["result"]["cached"])
        self.assertEqual(self.comparison(again)["metrics"], m)
        self.assertEqual(self.c.get(f"/comparisons?artifact_id={self.art['id']}").json()["page"]["total"], 2)
        self.assertEqual(self.c.get("/comparisons/cmp_missing").status, 404)
        self.assert_no_network()

    def test_function_similarity_with_explicit_denominator(self):
        self.configure_ghidra()
        ref = self.ready_reference()
        for aid in (self.art["id"], ref["artifact_id"]):
            self.assertEqual(self.decompile(aid)["state"], "completed")
        job = self.compare(self.art["id"], ref["id"])
        f = self.comparison(job)["metrics"]["functions"]
        # non-thunk: artifact 6, reference 4; matched by name (entry, ReadSettings) and shape (FUN_1100, FUN_1200)
        self.assertEqual((f["status"], f["artifact_total"], f["reference_total"], f["matched"]), ("compared", 6, 4, 4))
        self.assertEqual(f["denominator"], 6 + 4 - 4)
        self.assertEqual(f["similarity"], round(4 / 6, 4))
        self.assertEqual((f["artifact_only"], f["reference_only"]), (2, 0))
        self.assertEqual(f["changed_count"], 2)  # entry calls more, ReadSettings grew
        changes = self.comparison(job)["security_relevant_changes"]
        self.assertIn(("function_capability_change", "credential_access"), {(x["kind"], x["category"]) for x in changes})
        self.assertIn(("new_function_with_capability", "injection"), {(x["kind"], x["category"]) for x in changes})
        self.assertTrue(self.compare(self.art["id"], ref["id"])["result"]["cached"])

    def test_architecture_mismatch_is_low(self):
        ref = self.ready_reference(reference_pe(pe64=False), arch="x86")
        c = self.comparison(self.compare(self.art["id"], ref["id"]))
        self.assertEqual(c["comparability"], "low")
        self.assertTrue(any("Architecture differs" in r for r in c["reasons"]))

    def test_version_mismatch_is_low_and_declared_mismatch_noted(self):
        ref = self.ready_reference(reference_pe(version={**VERSION, "FileVersion": "2.0.0.0", "ProductVersion": "2.0.0.0"}),
                                   version="2.0.0.0")
        c = self.comparison(self.compare(self.art["id"], ref["id"]))
        self.assertEqual(c["comparability"], "low")
        self.assertTrue(any("Versions differ (1.2.3.4 vs 2.0.0.0)" in r for r in c["reasons"]))

    def test_module_type_mismatch_is_none_and_channel_lowers(self):
        ref = self.ready_reference(reference_pe(dll=True), channel="beta")
        c = self.comparison(self.compare(self.art["id"], ref["id"]))
        self.assertEqual(c["comparability"], "none")
        self.assertTrue(any("DLL" in r for r in c["reasons"]))
        self.assertTrue(any("beta build" in r for r in c["reasons"]))

    def test_linker_mismatch_is_low(self):
        from tests.staticanalysis import pegen
        data = bytearray(reference_pe())
        data[pegen.OPT_OFF + 2] = 12  # major linker version 12 instead of 14
        ref = self.ready_reference(bytes(data))
        c = self.comparison(self.compare(self.art["id"], ref["id"]))
        self.assertEqual(c["comparability"], "low")
        self.assertTrue(any("Linker versions differ" in r for r in c["reasons"]))

    def test_identical_files_are_high(self):
        ref = self.ready_reference(artifact_pe())
        self.sig_docs["sample.exe"] = self.sig_docs["ref.exe"]
        c = self.comparison(self.compare(self.art["id"], ref["id"]))
        self.assertEqual(c["comparability"], "high")
        self.assertTrue(c["metrics"]["hashes"]["identical"])

    def test_partial_decompilation_makes_comparison_partial(self):
        self.configure_ghidra()
        ref = self.ready_reference()
        self.decompile(ref["artifact_id"])
        self.ghidra.outputs[self.art["sha256"]] = export_lines(ART_FUNCTIONS[:4], end=False)
        self.assertEqual(self.decompile(self.art["id"])["state"], "partial")
        job = self.compare(self.art["id"], ref["id"])
        self.assertEqual(job["state"], "partial", job)
        c = self.comparison(job)
        self.assertEqual(c["status"], "partial")
        self.assertTrue(any("decompilation is partial" in x for x in c["limitations"]))
        self.assertFalse(self.compare(self.art["id"], ref["id"])["result"]["cached"])  # partial is never reused

    def test_cancellation_keeps_computed_areas(self):
        ref = self.ready_reference()
        gate = Gate()
        real = cmpmod.diff_strings

        def slow(*a):
            gate.started.set()
            gate.release.wait(20)
            return real(*a)

        with mock.patch.object(cmpmod, "diff_strings", side_effect=slow):
            jid = self.c.post("/analysis/compare", {"artifact_id": self.art["id"], "reference_id": ref["id"]}).json()["job"]["id"]
            self.assertTrue(gate.started.wait(20))
            self.c.post(f"/jobs/{jid}/cancel", {})
            gate.release.set()
            job = self.wait(jid)
        self.assertEqual(job["state"], "cancelled", job)
        c = self.comparison(job)
        self.assertEqual(c["status"], "cancelled")
        self.assertIn("sections", c["metrics"])
        self.assertIn("imports", c["metrics"])
        self.assertNotIn("capabilities", c["metrics"])
        self.assertTrue(any("stopped before it finished" in x for x in c["limitations"]))

    def test_identity_mutation_blocks(self):
        ref = self.ready_reference()
        with open(os.path.join(self.tmp.path, "ref.exe"), "ab") as fh:
            fh.write(b"tampered")
        job = self.compare(self.art["id"], ref["id"])
        self.assertEqual((job["state"], job["error"]["code"]), ("blocked", "artifact_changed"))
        c = self.comparison(job)
        self.assertEqual((c["status"], c["comparability"]), ("blocked", None))
        self.assertEqual(self.compare(self.art["id"], ref["id"], expect=409)["error"]["code"], "artifact_changed")
        self.assertTrue(any("no longer matches" in x for x in self.c.get(f"/references/{ref['id']}").json()["limitations"]))


class CompositionTests(DeepTestCase):
    def test_composes_with_production_packages(self):
        with AppEnv(packages=list(dict.fromkeys([*DEFAULT_PACKAGES, "sentinel.deep"]))) as env:
            self.assertEqual([p for p in env.ctx.packages if not p["ok"]], [])
            routes = env.app.router.routes()
            keys = [(r["method"], r["path"]) for r in routes]
            self.assertEqual(len(keys), len(set(keys)))
            deep_routes = [r for r in routes if r["owner"] == "sentinel.deep"]
            self.assertEqual(len(deep_routes), 15)
            for r in deep_routes:
                path = r["path"][len("/api/v1"):].replace(":", "x_")
                # no body: a 401 sent before an unread request body can make Windows reset the connection
                reply = env.client.request(r["method"], path, None, auth=False)
                self.assertEqual(reply.status, 401, r["path"])
