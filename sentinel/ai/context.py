"""Immutable evidence context for AI prompts.

The context is built only from an investigation's current (non-superseded) evidence rows; nothing is fetched
from the live monitor, the network or other packages. Every subject field carries the evidence ID it came from;
fields no evidence records are listed in ``unavailable`` with a reason, never invented. ``ai.*`` evidence (the
model's own earlier interpretations) and ``deep.*`` evidence (may contain decompiled code) are never included.
"""
import json
import re
from dataclasses import dataclass

from sentinel.foundation.util import digest

CONTEXT_VERSION = 1
MODES = {
    # max evidence items, per-string cap, command-line cap, per-item JSON budget for generic evidence, output cap
    "quick": {"max_items": 15, "str_cap": 400, "cmd_cap": 1500, "generic_cap": 2000, "output_cap": 1200},
    "deep": {"max_items": 40, "str_cap": 2000, "cmd_cap": 4000, "generic_cap": 8000, "output_cap": None},
}
EVIDENCE_PAGE = 200
EXCLUDED_PREFIXES = ("ai.", "deep.")
BINARY_KEY = re.compile(r"(?i)^(raw|raw_bytes|bytes|b64|base64|data_b64|blob|hexdump|hex|code|decompiled|pseudocode|"
                        r"disassembly|assembly|asm|dump|memory_dump|minidump)$")
SHA256 = re.compile(r"^[0-9a-fA-F]{64}\Z")
KNOWN_COLUMNS = {
    "autoruns": ["Entry", "Category", "Entry Location", "Signer", "VT detection", "Image Path", "Launch String", "SHA-256"],
    "sigcheck": ["Path", "Verified", "Publisher", "Date", "SHA256"],
    "memory": ["PID", "Process", "Implanted PE", "Shellcode", "Replaced", "Header mod", "Hooks/patches", "IAT hooks", "Path"],
}
PERSISTENCE_MODULES = {"persistence", "tasks", "autoruns"}
MEMORY_MODULES = {"memory"}

SUBJECT_FIELDS = ("image_name", "path", "sha256", "signature_status", "publisher", "file_version", "pid", "process_created_at",
                  "process_identity", "parent_pid", "parent_process_identity", "command_line", "network_links", "vt_result",
                  "install_date_estimate", "persistence_findings", "memory_findings", "baseline_rule")
REASONS = {
    "sha256": "No evidence in this investigation records a file hash (live snapshots do not hash files; register the file "
              "as an artifact or attach static-analysis evidence).",
    "vt_result": "No VirusTotal or intelligence evidence is attached; Explain never performs lookups itself.",
    "file_version": "No static-analysis evidence with version information is attached.",
    "network_links": "No connection evidence is attached to this investigation.",
    "parent_process_identity": "The live monitor records only the parent PID, not the parent's creation time, so the parent's "
                               "runtime identity cannot be established (PIDs are reused).",
    "install_date_estimate": "No evidence records an install or file date.",
    "persistence_findings": "No persistence/autostart scan finding is attached.",
    "memory_findings": "No memory-scan (hollows_hunter) finding is attached.",
    "signature_status": "No evidence records an Authenticode signature status.",
    "publisher": "No evidence records a signer/publisher.",
    "baseline_rule": "No evidence carries a deterministic rule result.",
}
MISSING_MAP = {"cmd": "command_line", "path": "path", "start": "process_created_at", "ppid": "parent_pid", "sig": "signature_status",
               "owner_process_start": "process_created_at", "name": "image_name"}


@dataclass(frozen=True)
class BuiltContext:
    block: dict  # the JSON data block given to the model (before any redaction)
    evidence_ids: frozenset
    sha256s: frozenset
    evidence_pairs: tuple  # ((id, digest), ...) sorted by id
    evidence_digest: str
    unavailable: tuple
    limitations: tuple


class _Fields:
    def __init__(self):
        self.values = {}

    def add(self, name, value, ev_id):
        if value is None or value == "" or value == [] or value == {}:
            return
        if name == "sha256":
            if not isinstance(value, str) or not SHA256.match(value):
                return
            value = value.lower()
        lst = self.values.setdefault(name, [])
        if not any(v["value"] == value and v["evidence_id"] == ev_id for v in lst):
            lst.append({"value": value, "evidence_id": ev_id})


class _Cap:
    def __init__(self, cfg):
        self.cfg, self.truncated = cfg, []

    def s(self, v, path, limit=None):
        if not isinstance(v, str):
            return v
        n = limit or self.cfg["str_cap"]
        if len(v) <= n:
            return v
        self.truncated.append(path)
        return v[:n] + " [truncated]"


class ContextBuilder:
    def __init__(self, ctx):
        self.ctx = ctx

    def build(self, investigation_id, mode):
        cfg = MODES[mode]
        inv = self.ctx.investigations.get(investigation_id, with_snapshot=False)
        rows, total = self.ctx.evidence.list(investigation_id=investigation_id, include_superseded=False, limit=EVIDENCE_PAGE)
        lims = []
        if total > EVIDENCE_PAGE:
            lims.append(f"Only the first {EVIDENCE_PAGE} of {total} evidence rows were considered.")
        deep = [e for e in rows if e["kind"].startswith("deep.")]
        if deep:
            lims.append(f"{len(deep)} deep-analysis evidence item(s) were excluded: decompiled code is never sent to AI models "
                        "(ai.binary_transfer is disabled).")
        usable = [e for e in rows if not e["kind"].startswith(EXCLUDED_PREFIXES)]
        usable.sort(key=lambda e: (0 if e["kind"].startswith("observation.") else 1, e["created_at"], e["id"]))
        if len(usable) > cfg["max_items"]:
            lims.append(f"{len(usable) - cfg['max_items']} evidence item(s) were omitted by the {mode} mode cap "
                        f"({cfg['max_items']} items); deep mode includes more.")
            usable = usable[:cfg["max_items"]]
        fields, missing, cap = _Fields(), {}, _Cap(cfg)
        items, stripped = [], []
        for i, e in enumerate(usable):
            norm = self._normalize(e, fields, missing, cap, f"$.evidence[{i}].data", stripped)
            items.append({"id": e["id"], "kind": e["kind"], "trust_class": e["trust_class"], "source": e["source"],
                          "observed_at": e["observed_at"], "data": norm,
                          "limitations": [cap.s(x, f"$.evidence[{i}].limitations") for x in (e["limitations"] or [])[:10]]})
        if stripped:
            lims.append("Fields that may hold raw bytes or code were omitted from attached evidence: "
                        + ", ".join(sorted(set(stripped))[:20]))
        unavailable = []
        for name in SUBJECT_FIELDS:
            if name in fields.values:
                continue
            if name == "parent_process_identity" and "parent_pid" not in fields.values:
                reason = "No evidence records a parent process."
            elif name in missing:
                reason = f"Not collected by the source (listed in missing_fields of {missing[name]})."
            else:
                reason = REASONS.get(name, "Not present in the investigation's evidence.")
            unavailable.append({"field": name, "reason": reason})
        if cap.truncated:
            lims.append(f"{len(cap.truncated)} long text value(s) were truncated for the {mode} mode.")
        block = {"context_version": CONTEXT_VERSION, "mode": mode,
                 "investigation": {"id": inv["id"], "target_type": inv["target"]["type"], "label": inv["target"]["label"]},
                 "subject": {k: fields.values[k] for k in SUBJECT_FIELDS if k in fields.values},
                 "unavailable": unavailable, "evidence": items, "limitations": lims,
                 "truncated_fields": cap.truncated[:100]}
        pairs = tuple(sorted((e["id"], e["digest"]) for e in usable))
        sha = frozenset(v["value"] for v in fields.values.get("sha256", []))
        return BuiltContext(block=block, evidence_ids=frozenset(e["id"] for e in usable), sha256s=sha, evidence_pairs=pairs,
                            evidence_digest=digest([list(p) for p in pairs]), unavailable=tuple(u["field"] for u in unavailable),
                            limitations=tuple(lims))

    # -- per-kind normalization (only fields the evidence actually holds)

    def _normalize(self, e, f, missing, cap, path, stripped):
        kind, data, eid = e["kind"], e["data"] if isinstance(e["data"], dict) else {}, e["id"]
        for m in data.get("missing_fields") or []:
            if m in MISSING_MAP:
                missing.setdefault(MISSING_MAP[m], eid)
        if kind == "observation.process":
            return self._process(data, eid, f, cap, path)
        if kind == "observation.connection":
            return self._connection(data, eid, f, cap, path)
        if kind == "observation.finding":
            return self._finding(data, eid, f, cap, path)
        if kind == "observation.artifact":
            return self._artifact(data, eid, f, cap, path)
        return self._generic(kind, data, eid, f, cap, path, stripped)

    @staticmethod
    def _rule(data, eid, f):
        rule = data.get("rule")
        if isinstance(rule, dict):
            f.add("baseline_rule", {k: rule.get(k) for k in ("level", "severity", "flags", "excluded", "excluded_flags")}, eid)
        return rule

    def _process(self, data, eid, f, cap, path):
        r = data.get("record") or {}
        sig = r.get("sig") if isinstance(r.get("sig"), dict) else {}
        out = {"image_name": cap.s(r.get("name"), f"{path}.image_name"), "path": cap.s(r.get("path"), f"{path}.path"),
               "command_line": cap.s(r.get("cmd"), f"{path}.command_line", cap.cfg["cmd_cap"]),
               "pid": r.get("pid"), "parent_pid": r.get("ppid"), "process_created_at": r.get("start"),
               "process_identity": data.get("process_identity"), "window_title": cap.s(r.get("title"), f"{path}.window_title"),
               "signature": {"status": sig.get("status"), "signer": sig.get("signer")} if sig else None,
               "collected_at": data.get("collected_at"), "missing_fields": data.get("missing_fields") or [],
               "baseline_rule": self._rule(data, eid, f)}
        for k in ("image_name", "path", "command_line", "pid", "parent_pid", "process_created_at", "process_identity"):
            f.add(k, out[k], eid)
        if sig:
            f.add("signature_status", sig.get("status"), eid)
            f.add("publisher", sig.get("signer"), eid)
        return out

    def _connection(self, data, eid, f, cap, path):
        r = data.get("record") or {}
        owner = r.get("owner_process") if isinstance(r.get("owner_process"), dict) else {}
        link = {"proto": r.get("proto"), "local": f"{r.get('la')}:{r.get('lp')}",
                "remote": f"{r.get('ra')}:{r.get('rp')}" if r.get("ra") else None, "state": r.get("st"),
                "remote_host": r.get("host") or None, "public": r.get("public")}
        out = {"image_name": r.get("name"), "link": link, "owner_process": owner, "collected_at": data.get("collected_at"),
               "missing_fields": data.get("missing_fields") or [], "baseline_rule": self._rule(data, eid, f)}
        f.add("network_links", link, eid)
        f.add("image_name", r.get("name"), eid)
        f.add("pid", owner.get("pid"), eid)
        f.add("process_created_at", owner.get("start"), eid)
        f.add("process_identity", owner.get("process_identity"), eid)
        return out

    def _finding(self, data, eid, f, cap, path):
        r = data.get("record") or {}
        module = r.get("module") if isinstance(r.get("module"), dict) else {}
        mid = module.get("id") or ""
        cols = KNOWN_COLUMNS.get(mid)
        rows = []
        for i, row in enumerate((r.get("rows") or [])[:20]):
            cells = row.get("cells") or []
            if cols and len(cells) == len(cols):
                mapped = {c: cap.s(v, f"{path}.rows[{i}].{c}") for c, v in zip(cols, cells)}
            else:
                mapped = {"cells": [cap.s(v, f"{path}.rows[{i}].cells") for v in cells]}
            rows.append({"columns": mapped, "flags": row.get("flags"), "level": row.get("level"), "excluded": row.get("excluded")})
            self._columns(mid, mapped, eid, f)
        flags = [{"sev": x.get("sev"), "why": x.get("why"), "section": x.get("section"), "text": cap.s(x.get("text"), f"{path}.flags.text")}
                 for x in (r.get("flags") or [])[:20] if isinstance(x, dict)]
        out = {"module": mid, "module_name": module.get("name"), "scan_finished": module.get("finished"),
               "ran_elevated": module.get("ranElevated"), "finding_key": cap.s(r.get("key"), f"{path}.finding_key"),
               "flags": flags, "rows": rows, "collected_at": data.get("collected_at"), "baseline_rule": self._rule(data, eid, f)}
        summary = {"module": mid, "finding_key": out["finding_key"], "flags": [[x["sev"], x["why"]] for x in flags]}
        if mid in PERSISTENCE_MODULES:
            f.add("persistence_findings", summary, eid)
        elif mid in MEMORY_MODULES:
            f.add("memory_findings", summary, eid)
        return out

    @staticmethod
    def _columns(mid, c, eid, f):
        if mid == "autoruns":
            signer = c.get("Signer") or ""
            status = "Verified" if signer.startswith("(Verified)") else "Not verified" if signer.startswith("(Not verified)") else signer or None
            f.add("signature_status", status, eid)
            f.add("publisher", re.sub(r"^\((?:Not )?[Vv]erified\)\s*", "", signer) or None, eid)
            f.add("vt_result", {"source": "autoruns -vt", "value": c.get("VT detection")} if c.get("VT detection") else None, eid)
            f.add("path", c.get("Image Path"), eid)
            f.add("command_line", c.get("Launch String"), eid)
            f.add("sha256", c.get("SHA-256"), eid)
        elif mid == "sigcheck":
            f.add("path", c.get("Path"), eid)
            f.add("signature_status", c.get("Verified"), eid)
            f.add("publisher", c.get("Publisher"), eid)
            if c.get("Date"):
                f.add("install_date_estimate", {"value": c.get("Date"), "basis": "sigcheck file date (not an install record)"}, eid)
            f.add("sha256", c.get("SHA256"), eid)
        elif mid == "memory":
            f.add("path", c.get("Path"), eid)
            pid = c.get("PID")
            f.add("pid", int(pid) if isinstance(pid, str) and pid.isdigit() else None, eid)

    def _artifact(self, data, eid, f, cap, path):
        r = data.get("record") or {}
        out = {k: r.get(k) for k in ("id", "sha256", "size", "format", "display_name", "status", "signature", "last_verified_at")}
        out["path"] = cap.s(r.get("path"), f"{path}.path")
        f.add("sha256", r.get("sha256"), eid)
        f.add("path", out["path"], eid)
        sig = r.get("signature") if isinstance(r.get("signature"), dict) else None
        if sig:
            f.add("signature_status", sig.get("status"), eid)
            f.add("publisher", sig.get("signer"), eid)
        out["baseline_rule"] = self._rule(data, eid, f)
        return out

    def _generic(self, kind, data, eid, f, cap, path, stripped):
        """Evidence from other packages (intel/static/rules/history/sandbox): kept as typed data, binary-like keys removed,
        strings capped, total size bounded. Only unambiguous keys are lifted into subject fields."""
        out = self._walk(data, cap, path, stripped, 0)
        for key, value in _scan(data):
            k = key.lower()
            if k in ("sha256", "sha_256", "sha-256"):
                f.add("sha256", value, eid)
            elif kind.startswith("static.") and k in ("file_version", "product_version") and isinstance(value, (str, int, float)):
                f.add("file_version", value, eid)
        if kind == "static.signature":
            f.add("signature_status", data.get("status"), eid)
            f.add("publisher", data.get("signer"), eid)
        if kind.startswith("intel."):
            text = json.dumps(data, ensure_ascii=False, default=str).lower()
            if "virustotal" in text:
                summary = data.get("summary") if data.get("summary") is not None else out
                f.add("vt_result", {"source": kind, "summary": _compact(summary, 600)}, eid)
        s = json.dumps(out, ensure_ascii=False, sort_keys=True, default=str)
        if len(s) > cap.cfg["generic_cap"]:
            cap.truncated.append(path)
            return {"truncated_json": s[:cap.cfg["generic_cap"]], "note": "evidence data exceeded the mode's size budget"}
        return out

    def _walk(self, v, cap, path, stripped, depth):
        if depth > 6:
            return "[nested data omitted]"
        if isinstance(v, dict):
            out = {}
            for k, item in list(v.items())[:60]:
                if BINARY_KEY.match(str(k)):
                    stripped.append(str(k))
                    continue
                out[str(k)] = self._walk(item, cap, f"{path}.{k}", stripped, depth + 1)
            return out
        if isinstance(v, list):
            return [self._walk(x, cap, f"{path}[{i}]", stripped, depth + 1) for i, x in enumerate(v[:50])]
        if isinstance(v, str):
            return cap.s(v, path)
        return v


def _scan(v, depth=0):
    if depth > 4:
        return
    if isinstance(v, dict):
        for k, item in list(v.items())[:100]:
            if isinstance(item, (dict, list)):
                yield from _scan(item, depth + 1)
            else:
                yield str(k), item
    elif isinstance(v, list):
        for item in v[:50]:
            yield from _scan(item, depth + 1)


def _compact(v, n):
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    return s if len(s) <= n else s[:n] + " [truncated]"
