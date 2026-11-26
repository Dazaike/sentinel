"""Validation of untrusted model output (``sentinel.foundation.schema``).

Order: parse JSON (one object; a single surrounding markdown fence is tolerated) -> strip control/format characters
from every string -> drop unknown keys (recorded) -> default the optional sections -> strict schema (enums, length
caps) -> evidence-reference policy -> structural proposal check.

Fabricated-reference policy (explain/compare):
* a claim or contrary_evidence item citing any ID that is not in the context is removed and recorded in
  ``validation.rejected``; the analysis becomes ``partial``;
* the whole result is rejected (``failed``, reason ``fabricated_evidence_refs``) when no claim survives or more than
  half of the claims were removed;
* a proposal that is structurally invalid, cites unknown IDs, or names a sha256 absent from the context is set to
  ``null`` (recorded; analysis ``partial``). Proposals are stored only, never applied.
Chat: an answer citing any unknown ID is rejected as a whole.
"""
import json
import unicodedata
from dataclasses import dataclass, field
from typing import Optional

from sentinel.foundation.schema import validate

OUTPUT_SCHEMA_VERSION = 1
VERDICTS = ("likely_legitimate", "expected_but_risky", "potentially_unwanted", "suspicious", "likely_malicious", "inconclusive")
CONFIDENCE = ("low", "medium", "high")
STANCES = ("supports", "contradicts", "context")
REC_KINDS = ("investigate", "monitor", "remove_manually", "no_action", "collect_more")
PROPOSAL_TYPES = ("rule_exception", "severity_adjustment")
SEVERITIES = ("high", "med", "low", "info")

REF = {"type": "string", "minLength": 1, "maxLength": 64}
REFS = {"type": "array", "minItems": 1, "maxItems": 10, "items": REF}
CLAIM = {"type": "object", "required": ["text", "stance", "evidence_refs"], "additionalProperties": False,
         "properties": {"text": {"type": "string", "minLength": 1, "maxLength": 1000}, "stance": {"enum": list(STANCES)},
                        "evidence_refs": REFS}}
CONTRARY = {"type": "object", "required": ["text", "evidence_refs"], "additionalProperties": False,
            "properties": {"text": {"type": "string", "minLength": 1, "maxLength": 1000}, "evidence_refs": REFS}}
REC = {"type": "object", "required": ["text", "kind"], "additionalProperties": False,
       "properties": {"text": {"type": "string", "minLength": 1, "maxLength": 500}, "kind": {"enum": list(REC_KINDS)}}}
VERDICT_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["verdict", "confidence", "summary", "claims", "contrary_evidence", "unknowns", "recommendations", "proposal"],
    "properties": {
        "verdict": {"enum": list(VERDICTS)},
        "confidence": {"enum": list(CONFIDENCE)},
        "summary": {"type": "string", "minLength": 1, "maxLength": 2000},
        "claims": {"type": "array", "minItems": 1, "maxItems": 20, "items": CLAIM},
        "contrary_evidence": {"type": "array", "maxItems": 10, "items": CONTRARY},
        "unknowns": {"type": "array", "maxItems": 20, "items": {"type": "string", "minLength": 1, "maxLength": 500}},
        "recommendations": {"type": "array", "maxItems": 10, "items": REC},
        "proposal": {"type": ["object", "null"]},
    },
}
# Shared Proposal shape (LEDGER §8). Agent 2 checks structure only; Agent 5 is authoritative.
PROPOSAL_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["type", "rule_id", "match", "expires_in_days", "rationale", "evidence_refs"],
    "properties": {
        "type": {"enum": list(PROPOSAL_TYPES)},
        "rule_id": {"type": "string", "minLength": 1, "maxLength": 200},
        "match": {"type": "object", "required": ["sha256"], "additionalProperties": False,
                  "properties": {"sha256": {"type": "string", "pattern": r"^[0-9a-fA-F]{64}\Z"},
                                 "path": {"type": "string", "minLength": 1, "maxLength": 1000},
                                 "signer": {"type": "string", "minLength": 1, "maxLength": 300}}},
        "new_severity": {"enum": list(SEVERITIES)},
        "expires_in_days": {"type": "integer", "minimum": 1, "maximum": 90},
        "rationale": {"type": "string", "minLength": 1, "maxLength": 2000},
        "evidence_refs": REFS,
    },
}
CHAT_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["answer", "evidence_refs", "unknowns"],
    "properties": {"answer": {"type": "string", "minLength": 1, "maxLength": 4000},
                   "evidence_refs": {"type": "array", "maxItems": 20, "items": REF},
                   "unknowns": {"type": "array", "maxItems": 10, "items": {"type": "string", "minLength": 1, "maxLength": 500}}},
}
TOP_KEYS = tuple(VERDICT_SCHEMA["properties"])
NESTED_KEYS = {"claims": tuple(CLAIM["properties"]), "contrary_evidence": tuple(CONTRARY["properties"]),
               "recommendations": tuple(REC["properties"])}
PROPOSAL_NOTE = "Structural check only. Submit it with POST /rule-proposals; the rules package validates and decides. Never applied automatically."
# Zl/Zp (U+2028/U+2029) render as line breaks inside prompts and UI text, so they are dropped as well.
_DROP_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


@dataclass
class Outcome:
    status: str  # completed | partial | failed
    result: Optional[dict]
    report: dict = field(default_factory=dict)
    failure: Optional[dict] = None


def clean_text(s):
    """Remove control, format (bidi overrides, zero-width), line/paragraph separator (U+2028/U+2029), surrogate,
    private-use and unassigned characters."""
    return "".join(ch for ch in s if ch in "\n\t" or unicodedata.category(ch) not in _DROP_CATEGORIES).strip()


def sanitize(v, depth=0):
    if depth > 20:
        return None
    if isinstance(v, str):
        return clean_text(v)
    if isinstance(v, list):
        return [sanitize(x, depth + 1) for x in v]
    if isinstance(v, dict):
        return {clean_text(str(k))[:100]: sanitize(x, depth + 1) for k, x in v.items()}
    return v


def _reject_constant(name):
    raise ValueError(f"invalid JSON constant {name}")


def parse_model_json(content):
    """Return ``(dict, None)`` or ``(None, reason)``."""
    s = (content or "").strip()
    if s.startswith("```"):
        s = s.split("\n", 1)[1] if "\n" in s else ""
        if s.rstrip().endswith("```"):
            s = s.rstrip()[:-3]
    try:
        obj = json.loads(s, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None, "invalid_json"
    if not isinstance(obj, dict):
        return None, "invalid_json"
    return obj, None


def _prune(obj, allowed, path, ignored):
    for k in [k for k in obj if k not in allowed]:
        ignored.append(f"{path}.{k}"[:120])
        del obj[k]


def _schema_failure(errors):
    return {"code": "schema_invalid", "message": "model output does not match the required schema",
            "errors": [{"path": e["path"], "code": e["code"]} for e in errors[:10]]}


def _short(r):
    return str(r)[:64]


def validate_verdict(raw, evidence_ids, sha256s):
    obj = sanitize(raw)
    ignored, defaulted = [], []
    _prune(obj, TOP_KEYS, "$", ignored)
    for k, default in (("contrary_evidence", []), ("unknowns", []), ("recommendations", []), ("proposal", None)):
        if k not in obj:
            obj[k] = default
            defaulted.append(k)
    for k, allowed in NESTED_KEYS.items():
        if isinstance(obj.get(k), list):
            for i, item in enumerate(obj[k]):
                if isinstance(item, dict):
                    _prune(item, allowed, f"$.{k}[{i}]", ignored)
    report = {"ignored_keys": ignored[:50], "defaulted": defaulted, "rejected": [], "proposal": None}
    errors = validate(obj, VERDICT_SCHEMA)
    if errors:
        return Outcome("failed", None, report, _schema_failure(errors))
    for k in ("claims", "contrary_evidence"):
        kept = []
        for i, item in enumerate(obj[k]):
            refs = list(dict.fromkeys(item["evidence_refs"]))
            bad = [r for r in refs if r not in evidence_ids]
            if bad:
                report["rejected"].append({"path": f"$.{k}[{i}]", "reason": "unknown_evidence_ref", "refs": [_short(r) for r in bad[:5]]})
            else:
                kept.append({**item, "evidence_refs": refs})
        if k == "claims":
            removed = len(obj[k]) - len(kept)
            if not kept or removed * 2 > len(obj[k]):
                return Outcome("failed", None, report,
                               {"code": "fabricated_evidence_refs",
                                "message": f"{removed} of {len(obj[k])} claims cite evidence IDs that are not in the context"})
        obj[k] = kept
    if obj["proposal"] is not None:
        obj["proposal"], report["proposal"] = _proposal(obj["proposal"], evidence_ids, sha256s, ignored)
        if obj["proposal"] is None:
            report["rejected"].append({"path": "$.proposal", "reason": "invalid_proposal"})
    status = "partial" if report["rejected"] else "completed"
    return Outcome(status, obj, report)


def _proposal(p, evidence_ids, sha256s, ignored):
    errors = validate(p, PROPOSAL_SCHEMA)
    problems = [{"path": e["path"], "code": e["code"]} for e in errors[:10]]
    if not errors:
        if p["type"] == "severity_adjustment" and "new_severity" not in p:
            problems.append({"path": "$.new_severity", "code": "required"})
        if p["type"] == "rule_exception" and "new_severity" in p:
            problems.append({"path": "$.new_severity", "code": "not_allowed"})
        bad = [r for r in p["evidence_refs"] if r not in evidence_ids]
        if bad:
            problems.append({"path": "$.evidence_refs", "code": "unknown_evidence_ref"})
        if p["match"]["sha256"].lower() not in sha256s:
            problems.append({"path": "$.match.sha256", "code": "sha256_not_in_context"})
    if problems:
        return None, {"present": True, "ok": False, "errors": problems, "note": PROPOSAL_NOTE}
    p = {**p, "match": {**p["match"], "sha256": p["match"]["sha256"].lower()},
         "evidence_refs": list(dict.fromkeys(p["evidence_refs"]))}
    return p, {"present": True, "ok": True, "errors": [], "note": PROPOSAL_NOTE}


def validate_chat(raw, evidence_ids, _sha256s=None):
    obj = sanitize(raw)
    ignored, defaulted = [], []
    _prune(obj, tuple(CHAT_SCHEMA["properties"]), "$", ignored)
    for k in ("evidence_refs", "unknowns"):
        if k not in obj:
            obj[k] = []
            defaulted.append(k)
    report = {"ignored_keys": ignored[:50], "defaulted": defaulted, "rejected": []}
    errors = validate(obj, CHAT_SCHEMA)
    if errors:
        return Outcome("failed", None, report, _schema_failure(errors))
    obj["evidence_refs"] = list(dict.fromkeys(obj["evidence_refs"]))
    bad = [r for r in obj["evidence_refs"] if r not in evidence_ids]
    if bad:
        report["rejected"].append({"path": "$.evidence_refs", "reason": "unknown_evidence_ref", "refs": [_short(r) for r in bad[:5]]})
        return Outcome("failed", None, report, {"code": "fabricated_evidence_refs",
                                                "message": "the answer cites evidence IDs that are not in the context"})
    return Outcome("completed", obj, report)
