"""Structural validation of rule proposals (ledger §8 Proposal). Proposals are constrained data, never code.

``validate_proposal(proposal, catalog)`` returns ``(normalized, errors, unsupported)``:

- ``errors``: ``[{"path", "code", "message"}]``; any error -> the proposal is rejected (HTTP 422) and not stored.
- ``unsupported``: a reason string when the proposal asks for something the legacy engine cannot express safely
  (new/refined detection predicates); it is stored with status ``unsupported`` and never becomes applicable.

Checks that need the database or the live system (evidence refs exist, identity verified) live in the service.
"""
import re

from sentinel.foundation.artifacts import check_path
from sentinel.foundation.errors import ApiError
from sentinel.foundation.redaction import PH
from sentinel.foundation.util import canonical_json

from .catalog import MODULE_FAMILY, SEV

TYPES = ("rule_exception", "severity_adjustment")
PREDICATE_TYPES = ("detection_predicate", "new_rule", "refine_rule", "rule_predicate", "new_detection",
                   "refined_detection", "detection_rule")
UNSUPPORTED_REASON = ("The legacy deterministic engine (server.py assess_proc/assess_conn/RULES/judge_vt/staging_grade/"
                      "hollows_table) has no data-driven predicate language: adding or refining a detection would mean "
                      "changing code. Proposals of this kind are recorded for review but can never be applied.")
PROPOSAL_KEYS = ("type", "rule_id", "match", "new_severity", "expires_in_days", "rationale", "evidence_refs")
MATCH_KEYS = ("sha256", "path", "signer")
EXEC_KEYS = {"code", "script", "command", "cmd", "exec", "eval", "python", "powershell", "pwsh", "shell", "bash",
             "lambda", "payload", "program", "callable", "function", "js", "javascript", "vbscript", "action", "run"}
BROAD_KEYS = {"directory", "dir", "folder", "name", "filename", "file_name", "publisher", "vendor", "company", "product",
              "process", "process_name", "extension", "prefix", "suffix", "contains", "startswith", "endswith", "any",
              "all", "everything", "module", "modules", "scanner", "scope", "host", "domain", "ip", "port"}
WILDCARD_KEYS = {"glob", "pattern", "regex", "regexp", "wildcard", "like", "match_any"}
# Markup is rejected outright (QA-25): any ``<``/``>``, event-handler attributes, href= and script URLs. The only
# exception is Sentinel's own redaction placeholders (QA-51: ``<user>``, ``<private-ip>``, ``<redacted>``, ...: exact,
# case-sensitive tokens from foundation/redaction.py PH), which a model proposal may quote from its redacted context.
# They are replaced by a space before the scan, so they can never join surrounding text into markup.
PLACEHOLDER_RE = re.compile("|".join(re.escape(t) for t in sorted(set(PH.values()))))
EXEC_RE = re.compile(r"(?i)[<>]|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|\bon[a-z]+\s*=|\bhref\s*=|"
                     r"__import__|\beval\s*\(|\bexec\s*\(|\bos\.system|\bsubprocess\.|\bpopen\s*\(|"
                     r"\b(powershell|pwsh)(\.exe)?\s+-|\bcmd(\.exe)?\s+/[ck]\b|\bInvoke-Expression\b|\biex\s*[\(\$]|"
                     r"\bStart-Process\b|\$\(|;\s*rm\s+-")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
RULE_ID_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+){1,3}$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
EV_RE = re.compile(r"^ev_[0-9a-f]{28}$")
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SUPPRESS_ALL = {"*", "all", "any", "everything", "*.*", ".*", "%", "every", "rules", "all_rules"}
SCANNER_WORDS = {"scanner", "module", "modules", "defender", "msert", "autoruns", "sigcheck", "memory", "hollows",
                 "hollows_hunter", "live", "monitor", "detection", "detections"} | set(MODULE_FAMILY)
MAX_PROPOSAL_BYTES = 16 * 1024
MAX_RATIONALE = 2000
MAX_PATH = 520
MAX_SIGNER = 200
MAX_REFS = 50
DEFAULT_EXPIRY_DAYS = 30
MAX_EXPIRY_DAYS = 90


def _e(errors, path, code, message):
    errors.append({"path": path, "code": code, "message": message})


def _depth(v, d=0):
    if d > 6:
        return d
    if isinstance(v, dict):
        return max([_depth(x, d + 1) for x in v.values()] or [d])
    if isinstance(v, list):
        return max([_depth(x, d + 1) for x in v] or [d])
    return d


def _scan_keys(obj, path, errors):
    """Flag code-carrying and broad-scope keys anywhere in the proposal."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in EXEC_KEYS:
                _e(errors, f"{path}.{k}", "executable_content", "proposals are data; code, scripts and commands are not accepted")
            _scan_keys(v, f"{path}.{k}", errors)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _scan_keys(v, f"{path}[{i}]", errors)
    elif isinstance(obj, str):
        err = free_text_error(obj)
        if err:
            _e(errors, path, *err)


def free_text_error(s):
    """``(code, message)`` when a free-text value carries script, markup, command or control content, else None."""
    if EXEC_RE.search(PLACEHOLDER_RE.sub(" ", s)):
        return "executable_content", "value contains script, markup or command content"
    if CTRL_RE.search(s):
        return "invalid_characters", "value contains control or bidirectional-override characters"
    return None


def _wild(s):
    return any(c in s for c in "*?%") or s.strip() in SUPPRESS_ALL


def validate_proposal(proposal, catalog):
    errors = []
    if not isinstance(proposal, dict):
        _e(errors, "$.proposal", "invalid_type", "proposal must be an object")
        return None, errors, None
    try:
        size = len(canonical_json(proposal))
    except (TypeError, ValueError):
        _e(errors, "$.proposal", "invalid_value", "proposal must be plain JSON")
        return None, errors, None
    if size > MAX_PROPOSAL_BYTES:
        _e(errors, "$.proposal", "too_large", f"proposal must be at most {MAX_PROPOSAL_BYTES} bytes")
        return None, errors, None
    if _depth(proposal) > 4:
        _e(errors, "$.proposal", "too_deep", "proposal is nested too deeply")
        return None, errors, None
    _scan_keys(proposal, "$.proposal", errors)

    ptype = proposal.get("type")
    if ptype is None:
        _e(errors, "$.proposal.type", "missing_type", "type is required")
    elif not isinstance(ptype, str) or (ptype not in TYPES and ptype not in PREDICATE_TYPES):
        _e(errors, "$.proposal.type", "unknown_type", "type must be rule_exception or severity_adjustment")
    if ptype in PREDICATE_TYPES:
        if errors:
            return None, errors, None
        rationale = proposal.get("rationale")
        norm = {"type": ptype, "rationale": rationale[:MAX_RATIONALE] if isinstance(rationale, str) else "",
                "evidence_refs": [r for r in proposal.get("evidence_refs") or [] if isinstance(r, str) and EV_RE.match(r)][:MAX_REFS],
                "requested": {k: v for k, v in proposal.items() if k not in ("type", "rationale", "evidence_refs")}}
        return norm, [], UNSUPPORTED_REASON

    for k in proposal:
        kl = str(k).lower()
        if k in PROPOSAL_KEYS or kl in EXEC_KEYS:
            continue
        if kl in BROAD_KEYS:
            _e(errors, f"$.proposal.{k}", "broad_scope", "only an exact SHA-256 (+ optional exact path/signer) may scope an exception")
        elif kl in WILDCARD_KEYS:
            _e(errors, f"$.proposal.{k}", "wildcard", "wildcards, globs and regular expressions are not accepted")
        elif kl in ("predicate", "condition", "conditions", "expression", "operator", "detection"):
            _e(errors, f"$.proposal.{k}", "unsupported_predicate", "detection predicates cannot be part of an exception")
        else:
            _e(errors, f"$.proposal.{k}", "unknown_field", "field is not part of the proposal schema")

    rule = None
    rid = proposal.get("rule_id")
    if rid is None:
        _e(errors, "$.proposal.rule_id", "missing_rule", "rule_id is required (an existing rule ID from GET /rules)")
    elif not isinstance(rid, str) or len(rid) > 80:
        _e(errors, "$.proposal.rule_id", "invalid_rule_id", "rule_id must be a string of at most 80 characters")
    elif rid.strip().lower() in SUPPRESS_ALL or rid.strip() in ("", "."):
        _e(errors, "$.proposal.rule_id", "suppress_all", "suppress-all proposals are not accepted")
    elif _wild(rid) or re.search(r"[\[\]\(\)\|\^\$\+\\]", rid):
        _e(errors, "$.proposal.rule_id", "wildcard", "rule_id must name exactly one existing rule")
    elif rid.lower() in SCANNER_WORDS or rid.lower().split(".")[0] in ("module", "scanner", "modules") \
            or (rid.lower().endswith((".all", ".any")) and rid.lower().split(".")[0] in SCANNER_WORDS | {"proc", "conn", "vt", "sig", "mem", "text"}):
        _e(errors, "$.proposal.rule_id", "scanner_disable", "disabling scanners, modules or whole rule families is not accepted")
    elif not RULE_ID_RE.match(rid):
        _e(errors, "$.proposal.rule_id", "invalid_rule_id", "rule_id is not a valid rule identifier")
    else:
        rule = catalog.get(rid)
        if rule is None:
            _e(errors, "$.proposal.rule_id", "unknown_rule", "rule_id does not name an existing rule (see GET /rules)")
        elif not rule.exceptable:
            _e(errors, "$.proposal.rule_id", "rule_not_exceptable", rule.reason)

    match = proposal.get("match")
    norm_match = {}
    if match is None:
        _e(errors, "$.proposal.match", "missing_hash", "match.sha256 (exact SHA-256 of the file) is required")
    elif not isinstance(match, dict):
        _e(errors, "$.proposal.match", "invalid_type", "match must be an object")
    else:
        for k in match:
            kl = str(k).lower()
            if k in MATCH_KEYS or kl in EXEC_KEYS:
                continue
            if kl in BROAD_KEYS:
                _e(errors, f"$.proposal.match.{k}", "broad_scope", "directory, name and publisher scopes are not accepted")
            elif kl in WILDCARD_KEYS:
                _e(errors, f"$.proposal.match.{k}", "wildcard", "wildcards, globs and regular expressions are not accepted")
            else:
                _e(errors, f"$.proposal.match.{k}", "unknown_field", "match accepts only sha256, path and signer")
        sha = match.get("sha256")
        if sha is None or sha == "":
            _e(errors, "$.proposal.match.sha256", "missing_hash", "an exact SHA-256 is required")
        elif not isinstance(sha, str):
            _e(errors, "$.proposal.match.sha256", "invalid_hash", "sha256 must be a 64-character hex string")
        elif _wild(sha):
            _e(errors, "$.proposal.match.sha256", "wildcard", "sha256 must be exact")
        elif not SHA_RE.match(sha):
            _e(errors, "$.proposal.match.sha256", "invalid_hash", "sha256 must be a 64-character hex string")
        elif sha.lower() == EMPTY_SHA or set(sha) == {"0"}:
            _e(errors, "$.proposal.match.sha256", "invalid_hash", "the hash of an empty file or an all-zero hash is not an identity")
        else:
            norm_match["sha256"] = sha.lower()
        path = match.get("path")
        if path is not None:
            if not isinstance(path, str) or not path:
                _e(errors, "$.proposal.match.path", "invalid_path", "path must be a non-empty string")
            elif len(path) > MAX_PATH:
                _e(errors, "$.proposal.match.path", "too_long", f"path must be at most {MAX_PATH} characters")
            elif _wild(path):
                _e(errors, "$.proposal.match.path", "wildcard", "path must be one exact file path (no * ? or %VAR%)")
            elif path.endswith(("\\", "/")):
                _e(errors, "$.proposal.match.path", "broad_scope", "directory scopes are not accepted")
            else:
                try:
                    norm_match["path"] = check_path(path)
                except ApiError:
                    _e(errors, "$.proposal.match.path", "invalid_path", "path must be an absolute local file path")
        signer = match.get("signer")
        if signer is not None:
            if not isinstance(signer, str) or not signer.strip():
                _e(errors, "$.proposal.match.signer", "invalid_signer", "signer must be a non-empty string")
            elif len(signer) > MAX_SIGNER:
                _e(errors, "$.proposal.match.signer", "too_long", f"signer must be at most {MAX_SIGNER} characters")
            elif _wild(signer):
                _e(errors, "$.proposal.match.signer", "wildcard", "signer must be exact")
            else:
                norm_match["signer"] = signer.strip()

    new_sev = proposal.get("new_severity")
    if ptype == "severity_adjustment":
        if new_sev is None:
            _e(errors, "$.proposal.new_severity", "missing_severity", "severity_adjustment needs new_severity")
        elif new_sev not in SEV:
            _e(errors, "$.proposal.new_severity", "invalid_severity", "new_severity must be one of info, low, med")
        elif rule is not None and SEV[new_sev] >= SEV[rule.severity]:
            _e(errors, "$.proposal.new_severity", "severity_not_lower",
               f"severity can only be lowered (rule baseline is {rule.severity})")
    elif new_sev is not None:
        _e(errors, "$.proposal.new_severity", "unexpected_field", "new_severity is only valid for severity_adjustment")

    days = proposal.get("expires_in_days", DEFAULT_EXPIRY_DAYS)
    if isinstance(days, bool) or not isinstance(days, int):
        _e(errors, "$.proposal.expires_in_days", "invalid_type", "expires_in_days must be an integer")
    elif days < 1:
        _e(errors, "$.proposal.expires_in_days", "invalid_expiry", "expires_in_days must be at least 1")
    elif days > MAX_EXPIRY_DAYS:
        _e(errors, "$.proposal.expires_in_days", "expiry_too_long", f"exceptions expire after at most {MAX_EXPIRY_DAYS} days")

    rationale = proposal.get("rationale", "")
    if not isinstance(rationale, str):
        _e(errors, "$.proposal.rationale", "invalid_type", "rationale must be a string")
    elif len(rationale) > MAX_RATIONALE:
        _e(errors, "$.proposal.rationale", "too_long", f"rationale must be at most {MAX_RATIONALE} characters")

    refs = proposal.get("evidence_refs", [])
    if not isinstance(refs, list):
        _e(errors, "$.proposal.evidence_refs", "invalid_type", "evidence_refs must be a list")
        refs = []
    elif len(refs) > MAX_REFS:
        _e(errors, "$.proposal.evidence_refs", "too_many", f"at most {MAX_REFS} evidence references")
    else:
        for i, r in enumerate(refs):
            if not isinstance(r, str) or not EV_RE.match(r):
                _e(errors, f"$.proposal.evidence_refs[{i}]", "invalid_evidence_ref", "evidence references look like ev_<28 hex>")

    if errors:
        return None, errors, None
    norm = {"type": ptype, "rule_id": rid, "match": norm_match, "expires_in_days": days,
            "rationale": rationale, "evidence_refs": sorted(set(refs))}
    if ptype == "severity_adjustment":
        norm["new_severity"] = new_sev
    return norm, [], None


SOURCE_KINDS = ("user", "model")
AN_RE = re.compile(r"^an_[0-9a-f]{28}$")


def validate_source(source):
    errors = []
    if source is None:
        return {"kind": "user", "analysis_id": None}, errors
    if not isinstance(source, dict):
        _e(errors, "$.source", "invalid_type", "source must be an object")
        return None, errors
    for k in source:
        if k not in ("kind", "analysis_id"):
            _e(errors, f"$.source.{k}", "unknown_field", "source accepts kind and analysis_id")
    kind = source.get("kind", "user")
    if kind not in SOURCE_KINDS:
        _e(errors, "$.source.kind", "invalid_source", "source.kind must be user or model")
    aid = source.get("analysis_id")
    if aid is not None and (not isinstance(aid, str) or not AN_RE.match(aid)):
        _e(errors, "$.source.analysis_id", "invalid_analysis_ref", "analysis_id looks like an_<28 hex>")
    return ({"kind": kind, "analysis_id": aid} if not errors else None), errors
