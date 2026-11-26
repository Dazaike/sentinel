"""Local investigation reports: JSON, Markdown and self-contained HTML.

Safety rules:
- default reports are redacted with ``ctx.redactor`` and carry evidence *summaries*, never raw evidence ``data``;
- raw data (unredacted evidence ``data``) only with ``include_raw: true`` plus a consumed ``history.export_raw``
  approval bound to the investigation's evidence bundle digest and the format;
- every untrusted string is escaped for the target format: HTML through ``html.escape`` (no ``<a>``, ``src``,
  forms, scripts or external resources; a strict CSP meta allows only the one hashed inline stylesheet); Markdown
  through backslash escapes of every punctuation character that could form markup, links, autolinks or HTML, and
  raw data only inside fences longer than any backtick run it contains; JSON with ``<``, ``>``, ``&`` escaped;
- bidi embedding/override/isolate controls (U+202A-202E, U+2066-2069) are stripped from every format (raw data too), so
  a sample-controlled name such as ``invoice<U+202E>fdp.exe`` cannot display reordered in the report;
- the report is returned to the caller; nothing is fetched, uploaded or written elsewhere.
"""
import base64
import hashlib
import html
import json
import re

from sentinel.foundation.errors import ApiError, ValidationFailed
from sentinel.foundation.policy import Binding
from sentinel.foundation.util import digest, dumps, iso, new_id

from .timeline import _ev_summary, build_timeline, identity_history

FORMATS = {"json": "application/json", "md": "text/markdown; charset=utf-8", "html": "text/html; charset=utf-8"}
REPORT_VERSION = "sentinel.history.report/1"
MAX_EVIDENCE = 2000
MAX_TIMELINE = 1000
MAX_RAW_BYTES = 64 * 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
EXPORT_RAW_PARAMS_SCHEMA = {"type": "object", "required": ["format"], "additionalProperties": False,
                            "properties": {"format": {"enum": list(FORMATS)}}}
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+\-.!|~:&\"'=])")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
STYLE = ("body{font-family:system-ui,sans-serif;margin:2rem;color:#111}table{border-collapse:collapse;width:100%;margin:1rem 0}"
         "td,th{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top;font-size:13px;word-break:break-word}"
         "pre{white-space:pre-wrap;word-break:break-all;background:#f5f5f5;padding:8px;font-size:12px}"
         ".lim{color:#7a4b00}.muted{color:#555}")
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode("utf-8")).digest()).decode("ascii")
CSP = (f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; img-src 'none'; font-src 'none'; connect-src 'none'; "
       "script-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'")


def bind_export_raw(ctx, target, params):
    inv_id = (target or {}).get("investigation_id")
    if not isinstance(inv_id, str):
        raise ValidationFailed("invalid approval target", [{"path": "$.target.investigation_id", "code": "required",
                                                           "message": "investigation_id is required"}])
    ctx.investigations.get(inv_id, with_snapshot=False)
    items, total = ctx.evidence.list(investigation_id=inv_id, limit=MAX_EVIDENCE)
    bundle = ctx.evidence.bundle_digest(inv_id)
    return Binding(target_digest=digest({"investigation_id": inv_id, "bundle_digest": bundle, "format": params["format"]}),
                   scope=f"investigation:{inv_id}",
                   preview={"investigation_id": inv_id, "format": params["format"], "evidence_count": total,
                            "kinds": sorted({e["kind"] for e in items}), "bundle_digest": bundle,
                            "warning": "The report will contain unredacted raw evidence (paths, command lines, user names, "
                                       "addresses). It is returned to this browser only; Sentinel does not upload it."})


def build_report(ctx, inv_id, *, include_raw):
    inv = ctx.investigations.get(inv_id, with_snapshot=False)
    evs, total = ctx.evidence.list(investigation_id=inv_id, limit=MAX_EVIDENCE)
    _, tl, gaps, tl_lims = build_timeline(ctx, inv_id)
    hist = identity_history(ctx, inv_id)
    lims = ["Generated locally by Sentinel. Rule severity comes from deterministic rules; AI content is a model "
            "interpretation and external intelligence is a third-party claim; neither is proof.",
            "Correlation in the timeline is not causation."]
    if total > len(evs):
        lims.append(f"Only the first {len(evs)} of {total} evidence rows are included.")
    if len(tl) > MAX_TIMELINE:
        lims.append(f"Only the first {MAX_TIMELINE} of {len(tl)} timeline items are included.")
    evidence = []
    for e in evs:
        row = {"id": e["id"], "kind": e["kind"], "source": e["source"], "trust_class": e["trust_class"], "observed_at": e["observed_at"],
               "digest": e["digest"], "supersedes": e["supersedes"], "superseded_by": e["superseded_by"], "summary": _ev_summary(e),
               "limitations": e["limitations"], "provenance": e["provenance"]}
        if include_raw:
            raw = dumps(e["data"])
            if len(raw.encode("utf-8")) > MAX_RAW_BYTES:
                row["data_truncated"] = True
                row["data_text"] = raw.encode("utf-8")[:MAX_RAW_BYTES].decode("utf-8", "ignore")
            else:
                row["data"] = e["data"]
        evidence.append(row)
    report = {
        "schema_version": 1, "report_version": REPORT_VERSION, "generated_at": iso(ctx.clock.now()),
        "investigation": {k: inv[k] for k in ("id", "target", "status", "notes", "rule_severity", "created_at", "updated_at")},
        "evidence": evidence,
        "timeline": {"items": tl[:MAX_TIMELINE], "gaps": gaps, "truncated": len(tl) > MAX_TIMELINE, "limitations": tl_lims},
        "history": {k: hist[k] for k in ("identity", "first_seen", "last_seen", "file", "versions", "hash_changes", "pid_reuse",
                                         "rule_events", "fp_reviews", "watch_hits")},
        "replays": [{k: r[k] for k in ("id", "mode", "status", "comparison", "versions", "created_at", "completed_at", "limitations")}
                    for r in hist["replays"]],
        "sources": [{"ref": e["id"], "kind": e["kind"], "source": e["source"], "trust_class": e["trust_class"],
                     "provenance": e["provenance"], "digest": e["digest"]} for e in evs],
        "include_raw": include_raw, "limitations": lims + hist["limitations"],
    }
    if include_raw:
        report["redaction"] = {"applied": False, "fields_redacted": 0,
                               "note": "Raw export approved by the user: no redaction applied."}
    else:
        report, fields = ctx.redactor.redact(report)
        report["redaction"] = {"applied": True, "fields_redacted": len(fields),
                               "note": "User names, computer names, emails, SIDs, private addresses and secrets were replaced "
                                       "with placeholders. Raw evidence data is not included."}
    return report


def render(report, fmt):
    if fmt == "json":
        text = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
        text = text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    elif fmt == "md":
        text = _markdown(report)
    else:
        text = _html(report)
    return _BIDI.sub("", text)


def export(ctx, inv_id, fmt, *, include_raw, approval_id=None, request_id=None):
    if fmt not in FORMATS:
        raise ValidationFailed("invalid format", [{"path": "$.format", "code": "enum", "message": "md, json or html"}])
    ctx.investigations.get(inv_id, with_snapshot=False)
    if include_raw:
        if not approval_id:
            raise ApiError("approval_required", "raw export requires a history.export_raw approval",
                           details={"approval_request": {"action": "history.export_raw", "target": {"investigation_id": inv_id},
                                                         "params": {"format": fmt}, "confirm": True}})
        ctx.approvals.consume(approval_id, action="history.export_raw", target={"investigation_id": inv_id}, params={"format": fmt},
                              request_id=request_id)
    report = build_report(ctx, inv_id, include_raw=include_raw)
    content = render(report, fmt)
    data = content.encode("utf-8")
    if len(data) > MAX_REPORT_BYTES:
        raise ApiError("payload_too_large", "the report exceeds 8 MiB; export JSON without raw data or reduce evidence")
    sha = hashlib.sha256(data).hexdigest()
    eid, now = new_id("hexp"), iso(ctx.clock.now())
    ctx.db.execute("INSERT INTO hist_export(id, investigation_id, format, include_raw, redacted, approval_id, sha256, size, created_at)"
                   " VALUES (?,?,?,?,?,?,?,?,?)", (eid, inv_id, fmt, int(include_raw), int(not include_raw), approval_id, sha,
                                                   len(data), now))
    ctx.audit.record("investigation", "history.export", actor="user", target=inv_id, request_id=request_id,
                     details={"format": fmt, "include_raw": include_raw, "export_id": eid, "sha256": sha, "size": len(data)})
    stamp = now.replace(":", "").replace("-", "").replace(".", "")[:15]
    return {"schema_version": 1, "id": eid, "filename": f"sentinel-{inv_id}-{stamp}.{fmt}", "media_type": FORMATS[fmt],
            "content": content, "size": len(data), "sha256": sha, "include_raw": include_raw, "redacted": not include_raw,
            "created_at": now, "limitations": ["Open the file locally; it references no external resources."]}


# ---------------------------------------------------------------------------- Markdown

def md(v):
    """Inline-safe Markdown text: one line, every markup/link/autolink/HTML character backslash-escaped."""
    s = "" if v is None else (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True))
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return _MD_SPECIAL.sub(r"\\\1", s)


def _fence(text):
    runs = [len(m.group(0)) for m in re.finditer(r"`+", text)]
    f = "`" * max(3, (max(runs) + 1) if runs else 3)
    return f"{f}text\n{text}\n{f}"


def _markdown(r):
    inv = r["investigation"]
    out = [f"# {md('Sentinel investigation report')}", "",
           f"- {md('Investigation')}: {md(inv['id'])}", f"- {md('Target')}: {md(inv['target'].get('label'))} {md(inv['target'].get('type'))}",
           f"- {md('Status')}: {md(inv['status'])}",
           f"- {md('Rule severity (deterministic rules)')}: {md(inv['rule_severity'].get('severity'))}",
           f"- {md('Generated')}: {md(r['generated_at'])}", f"- {md('Redaction')}: {md(r['redaction']['note'])}", ""]
    if inv.get("notes"):
        out += [f"## {md('Notes')}", "", md(inv["notes"]), ""]
    out += [f"## {md('Limitations')}", ""] + [f"- {md(x)}" for x in r["limitations"]] + [""]
    out += [f"## {md('Timeline')}", "", "| at | quality | kind | relation | summary | ref |", "|---|---|---|---|---|---|"]
    for it in r["timeline"]["items"]:
        out.append(f"| {md(it['at'] or 'unknown')} | {md(it['at_quality'])} | {md(it['kind'])} | {md(it['relation'] or '')} | "
                   f"{md(it['summary'])} | {md(it['evidence_ref'] or it['history_ref'] or '')} |")
    out.append("")
    if r["timeline"]["gaps"]:
        out += [f"### {md('Collection gaps')}", ""] + [f"- {md(g['from'])} to {md(g['to'])}: {md(g['reason'])}" for g in r["timeline"]["gaps"]] + [""]
    out += [f"## {md('Evidence')}", ""]
    for e in r["evidence"]:
        out += [f"### {md(e['id'])}", "", f"- {md('kind')}: {md(e['kind'])}", f"- {md('trust class')}: {md(e['trust_class'])}",
                f"- {md('source')}: {md(e['source'])}", f"- {md('observed at')}: {md(e['observed_at'])}",
                f"- {md('digest')}: {md(e['digest'])}", f"- {md('summary')}: {md(e['summary'])}"]
        out += [f"- {md('limitation')}: {md(x)}" for x in e.get("limitations") or []]
        if "data" in e or "data_text" in e:
            raw = e.get("data_text") or json.dumps(e["data"], indent=2, ensure_ascii=False, sort_keys=True)
            out += ["", _fence(raw)]
        out.append("")
    h = r["history"]
    out += [f"## {md('History')}", "", f"- {md('first seen')}: {md(h['first_seen'] or 'not recorded')}",
            f"- {md('last seen')}: {md(h['last_seen'] or 'not recorded')}"]
    for v in h["versions"]:
        out.append(f"- {md('version')}: {md(v)}")
    for v in h["hash_changes"]:
        out.append(f"- {md('hash change')}: {md(v.get('at'))} {md(v.get('summary'))}")
    for v in h["pid_reuse"]:
        out.append(f"- {md('PID reuse (different process)')}: {md(v)}")
    for v in h["rule_events"]:
        out.append(f"- {md('rule event')}: {md(v.get('at'))} {md(v.get('type'))} {md(v.get('rule_id'))}")
    for v in h["fp_reviews"]:
        out.append(f"- {md('review')}: {md(v.get('created_at'))} {md(v.get('decision'))} {md(v.get('note'))}")
    out.append("")
    if r["replays"]:
        out += [f"## {md('Replays')}", ""] + [f"- {md(x['id'])} {md(x['mode'])} {md(x['status'])}: {md(x['comparison'])}" for x in r["replays"]] + [""]
    out += [f"## {md('Source references')}", ""] + [f"- {md(s['ref'])} {md(s['kind'])} {md(s['source'])} {md(s['trust_class'])} "
                                                    f"{md('sha256 of data')} {md(s['digest'])}" for s in r["sources"]]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------- HTML

def h(v):
    s = "" if v is None else (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True))
    return html.escape(s, quote=True)


def _table(headers, rows):
    head = "".join(f"<th>{h(x)}</th>" for x in headers)
    body = "".join("<tr>" + "".join(f"<td>{h(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _html(r):
    inv = r["investigation"]
    parts = ["<!DOCTYPE html>", "<html lang=\"en\"><head><meta charset=\"utf-8\">",
             f"<meta http-equiv=\"Content-Security-Policy\" content=\"{h(CSP)}\">",
             "<meta name=\"referrer\" content=\"no-referrer\">",
             f"<title>{h('Sentinel report ' + inv['id'])}</title>", f"<style>{STYLE}</style></head><body>",
             "<h1>Sentinel investigation report</h1>",
             _table(["field", "value"], [["investigation", inv["id"]], ["target", f"{inv['target'].get('label')} ({inv['target'].get('type')})"],
                                         ["status", inv["status"]], ["rule severity (deterministic rules)", inv["rule_severity"].get("severity")],
                                         ["generated", r["generated_at"]], ["redaction", r["redaction"]["note"]]])]
    if inv.get("notes"):
        parts += ["<h2>Notes</h2>", f"<pre>{h(inv['notes'])}</pre>"]
    parts += ["<h2>Limitations</h2><ul>"] + [f"<li class=\"lim\">{h(x)}</li>" for x in r["limitations"]] + ["</ul>"]
    parts += ["<h2>Timeline</h2>", _table(["at", "quality", "kind", "relation", "summary", "ref"],
                                          [[i["at"] or "unknown", i["at_quality"], i["kind"], i["relation"] or "", i["summary"],
                                            i["evidence_ref"] or i["history_ref"] or ""] for i in r["timeline"]["items"]])]
    if r["timeline"]["gaps"]:
        parts += ["<h3>Collection gaps</h3>", _table(["from", "to", "reason"], [[g["from"], g["to"], g["reason"]] for g in r["timeline"]["gaps"]])]
    parts.append("<h2>Evidence</h2>")
    for e in r["evidence"]:
        parts += [f"<h3>{h(e['id'])}</h3>",
                  _table(["field", "value"], [["kind", e["kind"]], ["trust class", e["trust_class"]], ["source", e["source"]],
                                              ["observed at", e["observed_at"]], ["digest", e["digest"]], ["summary", e["summary"]],
                                              ["limitations", "; ".join(e.get("limitations") or [])]])]
        if "data" in e or "data_text" in e:
            parts.append(f"<pre>{h(e.get('data_text') or json.dumps(e['data'], indent=2, ensure_ascii=False, sort_keys=True))}</pre>")
    hh = r["history"]
    parts += ["<h2>History</h2>", _table(["field", "value"], [["first seen", hh["first_seen"] or "not recorded"],
                                                             ["last seen", hh["last_seen"] or "not recorded"]])]
    if hh["versions"]:
        parts.append(_table(["version"], [[v] for v in hh["versions"]]))
    if hh["hash_changes"]:
        parts.append(_table(["hash change at", "summary"], [[v.get("at"), v.get("summary")] for v in hh["hash_changes"]]))
    if hh["pid_reuse"]:
        parts.append(_table(["PID reuse (different process)"], [[v] for v in hh["pid_reuse"]]))
    if hh["rule_events"]:
        parts.append(_table(["rule event at", "type", "rule"], [[v.get("at"), v.get("type"), v.get("rule_id")] for v in hh["rule_events"]]))
    if hh["fp_reviews"]:
        parts.append(_table(["review at", "decision", "note"], [[v.get("created_at"), v.get("decision"), v.get("note")] for v in hh["fp_reviews"]]))
    if r["replays"]:
        parts += ["<h2>Replays</h2>", _table(["id", "mode", "status", "comparison"],
                                             [[x["id"], x["mode"], x["status"], x["comparison"]] for x in r["replays"]])]
    parts += ["<h2>Source references</h2>", _table(["ref", "kind", "source", "trust class", "sha256 of data"],
                                                   [[s["ref"], s["kind"], s["source"], s["trust_class"], s["digest"]] for s in r["sources"]])]
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"
