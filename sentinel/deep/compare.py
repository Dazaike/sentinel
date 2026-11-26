"""Artifact vs. registered reference build comparison.

Inputs are the stored static-analysis results of both files (required) and, when both exist, their decompilations.
Nothing is executed or re-parsed here; both files' identities are re-verified before comparing. Output is
descriptive: a comparability rating with reasons, per-area differences, function-level similarity with an explicit
denominator, and security-relevant changes. It never produces a verdict, a patch or instructions.
"""
import re

from sentinel.foundation.errors import ApiError, ArtifactChanged, NotFound
from sentinel.foundation.jobs import JobCancelled, JobTimeout
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

from .decompile import SOURCE, api_categories, is_auto_name

COMPARE_VERSION = 1
RANK = ("none", "low", "medium", "high")
HIGH_ENTROPY = 7.0
STRINGS_CAP = 200000
LIST_CAP = 200
NOTABLE_KINDS = ("url", "ip", "domain", "path", "registry")
STABLE_CHANNELS = ("stable", "lts", "esr")
SECURITY_CATEGORIES = ("injection", "credential_access", "network", "keyboard_monitoring", "screen_capture",
                       "privilege", "persistence", "process_creation", "cryptography")
MATCHING = ("Thunks and external stubs are excluded. Functions are paired one-to-one by name when Ghidra has a real "
            "(non-generated) name, otherwise by a structural key: body size, the sorted imported APIs it calls, its "
            "number of calls and its referenced strings.")
DENOMINATOR = ("union of both function sets: artifact_total + reference_total - matched. similarity = matched / "
               "denominator (Jaccard index), the share of all distinct functions that have a counterpart.")
BASE_LIMITATIONS = [
    "Similarity and differences are descriptive. Similarity is not a probability that either file is malicious, and "
    "no verdict is made.",
    "Legitimate releases differ for ordinary reasons (fixes, features, compiler updates, timestamps, signing); "
    "differences are only meaningful between builds of the same version, architecture and channel.",
    "The reference's vendor, product, version, architecture and channel are the user's assertions.",
    "Strings, names and indicators are sample-controlled text; indicators are never contacted.",
]


def _ver(s):
    m = re.search(r"\d+(?:\s?[.,]\s?\d+){1,3}", s or "")
    if not m:
        return None
    parts = [int(x) for x in re.split(r"\s?[.,]\s?", m.group())][:4]
    return tuple(parts + [0] * (4 - len(parts)))


def _vs(v):
    return ".".join(str(x) for x in v) if v else None


def _norm(s):
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def comparability(a, r, prov):
    """``a``/``r``: ``{"sha256", "static"}``; ``prov``: reference provenance -> ``(rating, reasons)``."""
    if a["sha256"] == r["sha256"]:
        return "high", ["Identical SHA-256: the files are byte-for-byte the same."]
    ap, rp = a["static"].get("pe"), r["static"].get("pe")
    if not ap or not rp:
        return "none", ["One of the files was not parsed as a PE image, so its structure cannot be compared."]
    level, reasons = 3, []

    def cap(lvl, why):
        nonlocal level
        level = min(level, RANK.index(lvl))
        reasons.append(why)

    if bool(ap.get("is_dll")) != bool(rp.get("is_dll")):
        cap("none", "One file is a DLL and the other an executable; they are different kinds of module.")
    if ap.get("arch") != rp.get("arch"):
        cap("low", f"Architecture differs ({ap.get('arch')} vs {rp.get('arch')}): code, imports and layout are not "
                   "directly comparable.")
    if prov.get("arch") not in ("any", "unknown", None) and prov["arch"] != rp.get("arch"):
        cap("low", f"The reference was declared as {prov['arch']} but parses as {rp.get('arch')}.")
    if bool(ap.get("dotnet")) != bool(rp.get("dotnet")):
        cap("low", "One file is a .NET assembly and the other native code.")
    avi = (ap.get("resources") or {}).get("version_info") or {}
    rvi = (rp.get("resources") or {}).get("version_info") or {}
    a_prod, r_prod = avi.get("ProductName"), rvi.get("ProductName") or prov.get("product")
    if a_prod and r_prod and _norm(a_prod) != _norm(r_prod):
        cap("low", "Product names differ between the version resources; they may not be the same program.")
    a_ver = _ver(avi.get("FileVersion")) or _ver(avi.get("ProductVersion"))
    r_ver = _ver(rvi.get("FileVersion")) or _ver(rvi.get("ProductVersion"))
    d_ver = _ver(prov.get("version"))
    if r_ver and d_ver and r_ver != d_ver:
        cap("medium", f"The reference's version resource ({_vs(r_ver)}) differs from its declared version ({_vs(d_ver)}).")
    ref_ver = r_ver or d_ver
    if a_ver is None:
        cap("medium", "The artifact has no readable version resource, so being the same release cannot be confirmed.")
    elif ref_ver and a_ver != ref_ver:
        cap("low", f"Versions differ ({_vs(a_ver)} vs {_vs(ref_ver)}); many differences may be ordinary release changes.")
    if ap.get("linker_version") != rp.get("linker_version"):
        cap("low", f"Linker versions differ ({ap.get('linker_version')} vs {rp.get('linker_version')}): a different "
                   "toolchain changes code layout and functions.")
    if ap.get("subsystem") != rp.get("subsystem"):
        cap("low", f"Subsystems differ ({ap.get('subsystem')} vs {rp.get('subsystem')}).")
    channel = prov.get("channel")
    if channel == "unknown":
        cap("medium", "The reference's release channel is unknown.")
    elif channel not in STABLE_CHANNELS:
        cap("medium", f"The reference is a {channel} build; the artifact's channel cannot be determined from the file.")
    if "partial" in (a["static"].get("status"), r["static"].get("status")):
        cap("medium", "A static-analysis result is partial.")
    if level == 3:
        reasons.append("Same architecture, module type, product, version, linker version and subsystem.")
    return RANK[level], reasons


def _pair_by_name(a_items, r_items, name):
    """Pair same-named items in order; returns (pairs, added, removed)."""
    rq = {}
    for x in r_items:
        rq.setdefault(name(x), []).append(x)
    pairs, added = [], []
    for x in a_items:
        lst = rq.get(name(x))
        if lst:
            pairs.append((x, lst.pop(0)))
        else:
            added.append(x)
    removed = [x for lst in rq.values() for x in lst]
    return pairs, added, removed


def diff_sections(ap, rp):
    a_s, r_s = (ap or {}).get("sections") or [], (rp or {}).get("sections") or []
    pairs, added, removed = _pair_by_name(a_s, r_s, lambda s: s["name"])
    changed, changes = [], []
    for a, r in pairs:
        ca, cr = set(a.get("characteristics") or []), set(r.get("characteristics") or [])
        if (a["raw_size"], a["virtual_size"], a.get("entropy"), ca) != (r["raw_size"], r["virtual_size"], r.get("entropy"), cr):
            changed.append({"name": a["name"], "raw_size": [a["raw_size"], r["raw_size"]],
                            "virtual_size": [a["virtual_size"], r["virtual_size"]], "entropy": [a.get("entropy"), r.get("entropy")],
                            "characteristics_added": sorted(ca - cr), "characteristics_removed": sorted(cr - ca)})
        ea, er = a.get("entropy") or 0, r.get("entropy") or 0
        if ea >= HIGH_ENTROPY > er:
            changes.append({"kind": "section_entropy_increase", "category": None,
                            "description": f"Section {a['name']!r} has high entropy ({ea:.2f}) in the artifact but not in the "
                                           f"reference ({er:.2f}); compressed or encrypted data may have been added.",
                            "evidence": [{"type": "section", "value": a["name"]}]})
        if {"execute", "write"} <= ca and not {"execute", "write"} <= cr:
            changes.append({"kind": "section_writable_executable", "category": None,
                            "description": f"Section {a['name']!r} is writable and executable in the artifact only.",
                            "evidence": [{"type": "section", "value": a["name"]}]})
    for s in added:
        if (s.get("entropy") or 0) >= HIGH_ENTROPY:
            changes.append({"kind": "new_high_entropy_section", "category": None,
                            "description": f"The artifact has an extra section {s['name']!r} with high entropy "
                                           f"({s['entropy']:.2f}) that the reference lacks.",
                            "evidence": [{"type": "section", "value": s["name"]}]})
    if ap and rp and ap.get("entry_section") != rp.get("entry_section"):
        changes.append({"kind": "entry_point_section_changed", "category": None,
                        "description": f"The entry point lies in section {ap.get('entry_section')!r} in the artifact but "
                                       f"{rp.get('entry_section')!r} in the reference.",
                        "evidence": [{"type": "section", "value": str(ap.get("entry_section"))}]})
    metrics = {"artifact_count": len(a_s), "reference_count": len(r_s), "added": [s["name"] for s in added],
               "removed": [s["name"] for s in removed], "changed": changed[:LIST_CAP]}
    return metrics, changes


def _imp_key(i):
    name = i["name"] if i["name"] else f"#{i['ordinal']}"
    return f"{i['dll'].lower()}!{name}"


def diff_imports(a_imps, r_imps, truncated):
    ak = {_imp_key(i): i for i in a_imps}
    rk = {_imp_key(i): i for i in r_imps}
    added, removed = sorted(set(ak) - set(rk)), sorted(set(rk) - set(ak))
    by_cat = {}
    for k in added:
        i = ak[k]
        name = i["name"] or f"Ordinal_{i['ordinal']}"
        for cat in api_categories(i["dll"], name):
            by_cat.setdefault(cat, []).append(f"{i['dll']}!{i['name'] or '#' + str(i['ordinal'])}")
    changes = [{"kind": "new_import", "category": cat,
                "description": f"The artifact imports {len(v)} {cat.replace('_', ' ')} API(s) the reference does not.",
                "evidence": [{"type": "import", "value": x} for x in v[:20]]}
               for cat, v in sorted(by_cat.items(), key=lambda kv: SECURITY_CATEGORIES.index(kv[0]))]
    metrics = {"artifact_count": len(ak), "reference_count": len(rk), "added_count": len(added), "removed_count": len(removed),
               "added": added[:LIST_CAP], "removed": removed[:LIST_CAP], "truncated": truncated}
    return metrics, changes


def diff_exports(ap, rp):
    an = {e.get("name") or f"#{e.get('ordinal')}" for e in (ap or {}).get("exports") or []}
    rn = {e.get("name") or f"#{e.get('ordinal')}" for e in (rp or {}).get("exports") or []}
    return {"artifact_count": (ap or {}).get("export_count", 0), "reference_count": (rp or {}).get("export_count", 0),
            "added": sorted(an - rn)[:LIST_CAP], "removed": sorted(rn - an)[:LIST_CAP],
            "truncated": bool((ap or {}).get("exports_truncated") or (rp or {}).get("exports_truncated"))}


def diff_strings(a_strings, r_strings, a_ind, r_ind):
    av, rv = {s["value"] for s in a_strings}, {s["value"] for s in r_strings}
    added = av - rv
    notable = sorted({(s["kind"], s["value"]) for s in a_strings if s["value"] in added and s["kind"] in NOTABLE_KINDS})
    r_set = {(i["type"], i["value"]) for i in r_ind}
    new_ind = [i for i in a_ind if (i["type"], i["value"]) not in r_set]
    changes = []
    if new_ind:
        changes.append({"kind": "new_network_indicator", "category": "network",
                        "description": f"The artifact contains {len(new_ind)} network indicator(s) (URL, domain or IP) that "
                                       "the reference does not. They are recorded only and never contacted.",
                        "evidence": [{"type": i["type"], "value": i["value"]} for i in new_ind[:20]]})
    metrics = {"artifact_count": len(av), "reference_count": len(rv), "added_count": len(added),
               "removed_count": len(rv - av), "common_count": len(av & rv),
               "added_notable": [{"kind": k, "value": v} for k, v in notable[:LIST_CAP]],
               "new_indicators": [{"type": i["type"], "value": i["value"]} for i in new_ind[:LIST_CAP]]}
    return metrics, changes


def diff_resources(ap, rp):
    ar, rr = (ap or {}).get("resources") or {}, (rp or {}).get("resources") or {}
    at, rt = set(ar.get("types") or []), set(rr.get("types") or [])
    avi, rvi = ar.get("version_info") or {}, rr.get("version_info") or {}
    vchanged = {k: [avi.get(k), rvi.get(k)] for k in sorted(set(avi) | set(rvi)) if avi.get(k) != rvi.get(k)}
    am, rm = ar.get("manifest") or {}, rr.get("manifest") or {}
    changes = []
    if am.get("execution_level") != rm.get("execution_level") and am.get("execution_level") in ("requireAdministrator",
                                                                                                "highestAvailable"):
        changes.append({"kind": "manifest_elevation_changed", "category": "privilege",
                        "description": f"The artifact's manifest requests {am.get('execution_level')}; the reference's "
                                       f"requests {rm.get('execution_level') or 'no elevation'}.",
                        "evidence": [{"type": "manifest", "value": f"requestedExecutionLevel={am.get('execution_level')}"}]})
    metrics = {"artifact_types": sorted(at), "reference_types": sorted(rt), "added_types": sorted(at - rt),
               "removed_types": sorted(rt - at), "count": [ar.get("count", 0), rr.get("count", 0)],
               "total_size": [ar.get("total_size", 0), rr.get("total_size", 0)], "version_info_changed": vchanged,
               "overlay_size": [(ap or {}).get("overlay_size", 0), (rp or {}).get("overlay_size", 0)],
               "tls_callbacks": [((ap or {}).get("tls") or {}).get("callbacks"), ((rp or {}).get("tls") or {}).get("callbacks")]}
    if (ap or {}).get("overlay_size", 0) and not (rp or {}).get("overlay_size", 0):
        changes.append({"kind": "overlay_added", "category": None,
                        "description": f"The artifact has {ap['overlay_size']} bytes appended after its last section; the "
                                       "reference has none.", "evidence": [{"type": "overlay", "value": str(ap["overlay_size"])}]})
    a_tls, r_tls = metrics["tls_callbacks"]
    if (a_tls or 0) > (r_tls or 0):
        changes.append({"kind": "tls_callbacks_added", "category": None,
                        "description": "The artifact has TLS callbacks (code that runs before the entry point) the reference "
                                       "does not.", "evidence": [{"type": "tls_callbacks", "value": str(a_tls)}]})
    return metrics, changes


def diff_capabilities(a_caps, r_caps):
    key = lambda c: (c["category"], c["name"], c["basis"])  # noqa: E731
    ak, rk = {key(c): c for c in a_caps}, {key(c): c for c in r_caps}
    added, removed = [ak[k] for k in sorted(set(ak) - set(rk))], [rk[k] for k in sorted(set(rk) - set(ak))]
    r_cats = {c["category"] for c in r_caps}
    changes = [{"kind": "new_capability", "category": c["category"],
                "description": f"Static capability '{c['name']}' ({c['basis']}, {c['confidence']} confidence) appears in "
                               "the artifact but not in the reference.",
                "evidence": (c.get("evidence") or [])[:10]}
               for c in added if c["category"] not in r_cats]
    metrics = {"artifact_count": len(ak), "reference_count": len(rk),
               "added": [{"category": c["category"], "name": c["name"], "basis": c["basis"]} for c in added],
               "removed": [{"category": c["category"], "name": c["name"], "basis": c["basis"]} for c in removed]}
    return metrics, changes


def diff_signature(a_sig, r_sig):
    pick = lambda s: {k: (s or {}).get(k) for k in ("status", "signer", "signature_type", "timestamped")}  # noqa: E731
    a, r = pick(a_sig), pick(r_sig)
    changes = []
    if a["status"] != r["status"] or a["signer"] != r["signer"]:
        changes.append({"kind": "signature_difference", "category": None,
                        "description": f"Signature differs: artifact {a['status']}"
                                       f"{' by ' + a['signer'] if a['signer'] else ''}, reference {r['status']}"
                                       f"{' by ' + r['signer'] if r['signer'] else ''}.",
                        "evidence": [{"type": "signature", "value": f"artifact={a['status']}"},
                                     {"type": "signature", "value": f"reference={r['status']}"}]})
    return {"artifact": a, "reference": r, "same": a == r}, changes


def _fkey(f):
    if not is_auto_name(f["name"]):
        return "name:" + f["name"]
    imps = sorted(f"{i['dll'].lower()}!{i['name']}" for i in loads(f["imports"], []))
    return "shape:" + digest([f["size"], imps, len(loads(f["calls"], [])), sorted(loads(f["strings"], []))])


def diff_functions(a_fns, r_fns):
    a = [f for f in a_fns if not f["is_thunk"]]
    r = [f for f in r_fns if not f["is_thunk"]]
    pairs, added, removed = _pair_by_name(a, r, _fkey)
    matched = len(pairs)
    denom = len(a) + len(r) - matched
    identical, changed, changes = 0, [], []
    cats = lambda f: set(loads(f["capability_links"], {}).get("categories", []))  # noqa: E731
    for x, y in pairs:
        same = (x["size"] == y["size"] and loads(x["imports"]) == loads(y["imports"])
                and len(loads(x["calls"], [])) == len(loads(y["calls"], [])) and loads(x["strings"]) == loads(y["strings"]))
        if same:
            identical += 1
        else:
            changed.append({"name": x["name"], "artifact_id": x["id"], "reference_id": y["id"], "size": [x["size"], y["size"]]})
        new = cats(x) - cats(y)
        if new:
            changes.append({"kind": "function_capability_change", "category": sorted(new)[0],
                            "description": f"Function {x['name']!r} now calls {', '.join(sorted(new))} APIs it does not call "
                                           "in the reference.",
                            "evidence": [{"type": "function", "value": x["id"]}]})
    new_fns = [f for f in added if cats(f)]
    for f in new_fns[:25]:
        changes.append({"kind": "new_function_with_capability", "category": sorted(cats(f))[0],
                        "description": f"Function {f['name']!r} has no counterpart in the reference and calls "
                                       f"{', '.join(sorted(cats(f)))} APIs.",
                        "evidence": [{"type": "function", "value": f["id"]}]})
    metrics = {"status": "compared", "matched": matched, "artifact_total": len(a), "reference_total": len(r),
               "denominator": denom, "similarity": round(matched / denom, 4) if denom else None,
               "identical": identical, "changed_count": len(changed), "changed": changed[:LIST_CAP],
               "artifact_only": len(added), "reference_only": len(removed),
               "new_functions_with_capabilities": len(new_fns), "matching": MATCHING, "denominator_definition": DENOMINATOR}
    return metrics, changes


def functions_unavailable(reason):
    return {"status": "unavailable", "reason": reason, "matched": None, "artifact_total": None, "reference_total": None,
            "denominator": None, "similarity": None, "matching": MATCHING, "denominator_definition": DENOMINATOR}


class Comparer:
    def __init__(self, ctx, decompiler, references):
        self.ctx, self.dec, self.refs = ctx, decompiler, references

    @property
    def static(self):
        return self.dec.static

    def _static(self, art):
        try:
            st = self.static.latest(art["id"])
        except NotFound:
            return None
        if st["sha256"] != art["sha256"] or st["status"] == "failed" or not st.get("result_id"):
            return None
        return st

    def check_submit(self, art, ref_row):
        ref_art = self.ctx.artifacts.get(ref_row["artifact_id"])
        for a in (art, ref_art):
            if a["status"] != "valid":
                raise ArtifactChanged(a["id"], a["status"])
        if ref_art["sha256"] != ref_row["sha256"]:
            raise ArtifactChanged(ref_art["id"], "content_changed")
        missing = [{"role": role, "artifact_id": a["id"]} for role, a in (("artifact", art), ("reference", ref_art))
                   if self._static(a) is None]
        if missing:
            raise ApiError("conflict", "run static analysis (POST /analysis/static) on both files first",
                           details={"reason": "static_analysis_required", "missing": missing})

    def _side(self, art):
        st = self._static(art)
        if st is None:
            raise ApiError("conflict", "static analysis of both files is required",
                           details={"reason": "static_analysis_required", "artifact_id": art["id"]})
        imps, _, _ = self.static.imports(art["id"], limit=1000000, offset=0)
        strings, n_str, _ = self.static.strings(art["id"], limit=STRINGS_CAP, offset=0)
        caps, _, _ = self.static.capabilities(art["id"], limit=100000, offset=0)
        dec = None
        try:
            row = self.dec.latest_with_data(art["id"])
            if row["sha256"] == art["sha256"]:
                dec = row
        except NotFound:
            pass
        return {"art": art, "sha256": art["sha256"], "static": st, "imports": imps, "strings": strings,
                "strings_total": n_str, "caps": caps, "dec": dec}

    def cache_key(self, a, r, ref_row):
        sig = lambda s: [(s["static"].get("signature") or {}).get(k) for k in ("status", "signer")]  # noqa: E731
        dec = lambda s: [s["dec"]["data_id"], s["dec"]["cache_key"], s["dec"]["status"]] if s["dec"] else None  # noqa: E731
        return digest({"v": COMPARE_VERSION, "a": a["sha256"], "r": r["sha256"], "a_static": a["static"]["result_id"],
                       "r_static": r["static"]["result_id"], "a_sig": sig(a), "r_sig": sig(r), "a_dec": dec(a), "r_dec": dec(r),
                       "prov": ref_row["provenance_digest"]})

    def run_job(self, job):
        ctx, p = self.ctx, job.params
        job.stage("verify")
        art = ctx.artifacts.get(p["artifact_id"])
        ref_row = self.refs.row(p["reference_id"])
        rec = {"job": job, "art": art, "ref": ref_row, "iid": p.get("investigation_id"), "key": None, "inputs": {}}
        state = {"metrics": {}, "changes": [], "comparability": None, "reasons": []}
        try:
            ctx.artifacts.revalidate(art["id"])
            ref_art = ctx.artifacts.revalidate(ref_row["artifact_id"])
            if ref_art["sha256"] != ref_row["sha256"]:
                raise ArtifactChanged(ref_art["id"], "content_changed")
            a, r = self._side(art), self._side(ref_art)
            rec["inputs"] = {"artifact": self._inputs(a), "reference": self._inputs(r)}
            rec["key"] = key = self.cache_key(a, r, ref_row)
            hit = ctx.db.query_one("SELECT * FROM deep_comparisons WHERE cache_key = ? AND status = 'completed'"
                                   " ORDER BY created_at DESC LIMIT 1", (key,))
            if hit:
                job.log("comparison reused from cache", comparison_id=hit["id"])
                state.update(metrics=loads(hit["metrics"]), changes=loads(hit["changes"]), comparability=hit["comparability"],
                             reasons=loads(hit["reasons"]))
                return self._finish(rec, "completed", state, cached=True, limitations=loads(hit["limitations"]))
            job.stage("compare")
            lims, partial = self.compute(a, r, ref_row, state, job.check)
            return self._finish(rec, "partial" if partial else "completed", state, extra_lims=lims)
        except (JobCancelled, JobTimeout) as e:
            self._finish(rec, "cancelled" if isinstance(e, JobCancelled) else "partial", state,
                         extra_lims=["The comparison was stopped before it finished; only the areas computed so far are "
                                     "included."])
            raise
        except ApiError as e:
            if not rec.get("done"):
                self._finish(rec, "blocked" if e.code in ("artifact_changed", "feature_unavailable") else "failed", state,
                             error=e.to_dict())
            raise

    @staticmethod
    def _inputs(s):
        return {"artifact_id": s["art"]["id"], "sha256": s["sha256"], "static_id": s["static"]["id"],
                "static_result_id": s["static"]["result_id"], "static_status": s["static"]["status"],
                "decompilation_id": s["dec"]["id"] if s["dec"] else None,
                "decompilation_status": s["dec"]["status"] if s["dec"] else None}

    def compute(self, a, r, ref_row, state, check):
        """Fill ``state`` area by area (so a cancellation keeps what was computed). Returns (limitations, partial)."""
        prov = loads(ref_row["provenance"], {})
        ap, rp = a["static"].get("pe"), r["static"].get("pe")
        m, ch, lims, partial = state["metrics"], state["changes"], [], False
        state["comparability"], state["reasons"] = comparability(a, r, prov)
        m["hashes"] = {"artifact_sha256": a["sha256"], "reference_sha256": r["sha256"], "identical": a["sha256"] == r["sha256"],
                       "artifact_size": a["art"]["size"], "reference_size": r["art"]["size"]}
        keys = ("pe_type", "machine", "arch", "subsystem", "is_dll", "dotnet", "linker_version", "os_version", "timestamp",
                "entry_section", "image_base", "characteristics", "dll_characteristics")
        m["metadata"] = {k: {"artifact": (ap or {}).get(k), "reference": (rp or {}).get(k),
                             "same": (ap or {}).get(k) == (rp or {}).get(k)} for k in keys}
        check()
        steps = [("sections", lambda: diff_sections(ap, rp)),
                 ("imports", lambda: diff_imports(a["imports"], r["imports"],
                                                  bool((ap or {}).get("imports_truncated") or (rp or {}).get("imports_truncated")))),
                 ("exports", lambda: (diff_exports(ap, rp), [])),
                 ("strings", lambda: diff_strings(a["strings"], r["strings"], a["static"].get("indicators") or [],
                                                  r["static"].get("indicators") or [])),
                 ("resources", lambda: diff_resources(ap, rp)),
                 ("capabilities", lambda: diff_capabilities(a["caps"], r["caps"])),
                 ("signature", lambda: diff_signature(a["static"].get("signature"), r["static"].get("signature")))]
        for name, fn in steps:
            m[name], new = fn()
            ch.extend(new)
            check()
        for s, role in ((a, "artifact"), (r, "reference")):
            ss = s["static"].get("strings_summary") or {}
            if ss.get("truncated"):
                lims.append(f"The {role}'s string extraction stopped at its limit; string differences are incomplete.")
            if s["static"]["status"] == "partial":
                partial = True
                lims.append(f"The {role}'s static analysis is partial.")
        if m["imports"]["truncated"]:
            lims.append("An import table was truncated by the parser; import differences may be incomplete.")
        if a["dec"] and r["dec"]:
            m["functions"], new = diff_functions(self.dec.all_functions(a["dec"]["data_id"]),
                                                 self.dec.all_functions(r["dec"]["data_id"]))
            ch.extend(new)
            for s, role in ((a, "artifact"), (r, "reference")):
                if s["dec"]["status"] != "completed" or s["dec"]["truncated"]:
                    partial = True
                    lims.append(f"The {role}'s decompilation is {s['dec']['status']}"
                                f"{' and truncated' if s['dec']['truncated'] else ''}; function similarity covers only the "
                                "exported functions.")
            if a["dec"]["tool_version"] != r["dec"]["tool_version"]:
                lims.append("The two decompilations used different Ghidra versions; function boundaries may differ.")
        else:
            which = [role for s, role in ((a, "artifact"), (r, "reference")) if not s["dec"]]
            m["functions"] = functions_unavailable(f"No decompilation of the {' and '.join(which)}; run POST "
                                                   "/analysis/decompile on both files for function-level similarity.")
        ch.sort(key=lambda c: (c["category"] is None, SECURITY_CATEGORIES.index(c["category"])
                               if c["category"] in SECURITY_CATEGORIES else 99, c["kind"]))
        return lims, partial

    def _finish(self, rec, status, state, *, cached=False, error=None, extra_lims=(), limitations=None):
        ctx, art, ref, job = self.ctx, rec["art"], rec["ref"], rec["job"]
        rec["done"] = True
        cid = new_id("cmp")
        lims = list(limitations) if limitations is not None else list(BASE_LIMITATIONS) + list(extra_lims)
        cacheable = status == "completed" and not cached
        ctx.db.execute(
            "INSERT INTO deep_comparisons(id, schema_version, artifact_id, reference_id, artifact_sha256, reference_sha256, status,"
            " cached, cache_key, comparability, reasons, metrics, changes, inputs, error, limitations, evidence_refs,"
            " investigation_id, job_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'[]',?,?,?)",
            (cid, SCHEMA_VERSION, art["id"], ref["id"], art["sha256"], ref["sha256"], status, int(cached),
             rec["key"] if (cacheable or cached) else None, state["comparability"], dumps(state["reasons"]),
             dumps(state["metrics"]), dumps(state["changes"]), dumps(rec["inputs"]), dumps(error) if error else None,
             dumps(lims), rec["iid"], job.job_id, iso(ctx.clock.now())))
        job.add_result_ref("comparison", cid)
        refs = []
        if rec["iid"] and status in ("completed", "partial"):
            refs.append(self._evidence(cid, rec["iid"]))
            ctx.db.execute("UPDATE deep_comparisons SET evidence_refs = ? WHERE id = ?", (dumps(refs), cid))
            job.add_result_ref("evidence", refs[0])
        if status in ("completed", "partial"):
            an = ctx.analyses.create(kind="deep.comparison", tool="sentinel.deep", tool_version=str(COMPARE_VERSION),
                                     artifact_id=art["id"], investigation_id=rec["iid"], config_digest=rec["key"], status=status,
                                     job_id=job.job_id, result={"comparison_id": cid, "comparability": state["comparability"],
                                                                "cached": cached},
                                     provenance={"source": SOURCE, "tool": "sentinel.deep", "tool_version": str(COMPARE_VERSION),
                                                 "collected_at": iso(ctx.clock.now())})
            job.add_result_ref("analysis", an["id"])
        if status == "partial":
            job.mark_partial("the comparison is based on partial inputs; see its limitations")
        return {"comparison_id": cid, "status": status, "cached": cached, "comparability": state["comparability"],
                "evidence_refs": refs}

    def _evidence(self, cid, iid):
        c = self.get(cid)
        ref = loads(self.ctx.db.scalar("SELECT provenance FROM deep_references WHERE id = ?", (c["reference_id"],)), {})
        m = c["metrics"]
        summary = {k: {kk: vv for kk, vv in (m.get(k) or {}).items() if kk.endswith(("_count", "count", "added", "removed"))}
                   for k in ("sections", "imports", "exports", "capabilities")}
        data = {"comparison_id": cid, "artifact_id": c["artifact_id"], "reference_id": c["reference_id"],
                "artifact_sha256": c["artifact_sha256"], "reference_sha256": c["reference_sha256"], "status": c["status"],
                "comparability": c["comparability"], "reasons": c["reasons"],
                "reference_provenance": {k: ref.get(k) for k in ("vendor", "product", "version", "arch", "channel")},
                "metrics": {**summary, "functions": {k: (m.get("functions") or {}).get(k) for k in
                                                     ("status", "matched", "artifact_total", "reference_total", "denominator",
                                                      "similarity", "identical", "changed_count")},
                            "signature": (m.get("signature") or {}).get("same"),
                            "strings": {k: (m.get("strings") or {}).get(k) for k in ("added_count", "removed_count")}},
                "security_relevant_changes": c["security_relevant_changes"][:100]}
        return self.ctx.evidence.add(kind="deep.comparison", source=SOURCE, trust_class="machine_observation", data=data,
                                     investigation_id=iid, observed_at=c["created_at"], limitations=c["limitations"],
                                     provenance={"source": SOURCE, "tool": "sentinel.deep",
                                                 "tool_version": str(COMPARE_VERSION), "collected_at": c["created_at"]})["id"]

    def get(self, cid):
        r = self.ctx.db.query_one("SELECT * FROM deep_comparisons WHERE id = ?", (cid,))
        if not r:
            raise NotFound("comparison")
        return self._out(r)

    def _out(self, r):
        m = loads(r["metrics"], {})
        m.setdefault("functions", functions_unavailable("not computed"))
        return {"schema_version": r["schema_version"], "id": r["id"], "artifact_id": r["artifact_id"],
                "reference_id": r["reference_id"], "artifact_sha256": r["artifact_sha256"],
                "reference_sha256": r["reference_sha256"], "status": r["status"], "cached": bool(r["cached"]),
                "comparability": r["comparability"], "reasons": loads(r["reasons"], []), "metrics": m,
                "security_relevant_changes": loads(r["changes"], []), "inputs": loads(r["inputs"], {}),
                "error": loads(r["error"]), "evidence_refs": loads(r["evidence_refs"], []),
                "investigation_id": r["investigation_id"], "job_id": r["job_id"], "limitations": loads(r["limitations"], []),
                "provenance": {"source": SOURCE, "tool": "sentinel.deep", "tool_version": str(COMPARE_VERSION),
                               "collected_at": r["created_at"]},
                "created_at": r["created_at"]}

    def list(self, *, artifact_id=None, reference_id=None, limit, offset):
        where, params = [], []
        for col, v in (("artifact_id", artifact_id), ("reference_id", reference_id)):
            if v:
                where.append(f"{col} = ?")
                params.append(v)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.ctx.db.scalar(f"SELECT COUNT(*) FROM deep_comparisons{w}", params)
        rows = self.ctx.db.query(f"SELECT * FROM deep_comparisons{w} ORDER BY created_at DESC, id LIMIT ? OFFSET ?",
                                 [*params, limit, offset])
        return [self._out(x) for x in rows], total
