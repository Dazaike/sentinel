"""``triage.search``: deterministic matching of a typed question across the local data Sentinel has.

Sources, in this order: running processes, network connections, saved scan modules (every output line and table row),
registered artifacts, and file *names and paths* under the chosen folders (or bounded well-known user-writable places).
Nothing is executed, no file content is read, nothing leaves the computer. A question that is the path of an existing
file registers that file as an artifact (the one place a file is hashed).
"""
import os
import re
from collections import Counter

from sentinel.foundation.errors import ApiError
from sentinel.foundation.jobs import JobCancelled, JobTimeout
from sentinel.foundation.util import iso

from .common import clean_text, severity_of
from .terms import Matcher, extract
from .walk import WalkStats, walk

SOURCES = ("process", "connection", "scan_module", "artifact", "file")
SOURCE_LABEL = {"process": "Running processes", "connection": "Network connections", "scan_module": "Saved scan results",
                "artifact": "Registered files", "file": "Files and folders by name"}
PER_SOURCE_CAP = 100
EVIDENCE_HITS_PER_SOURCE = 15
MODULE_LINES_PER_MODULE = 20000
MODULE_LINES_TOTAL = 200000
ARTIFACT_SCAN_CAP = 1000
KEY_MAX = 1000
HEADER_RE = re.compile(r"^=+ .+? =+$")
FIELD_LABEL = {"name": "name", "path": "path", "cmd": "command line", "title": "window title", "pid": "PID", "ra": "remote address",
               "host": "remote host", "remote": "remote address and port", "rp": "remote port", "lp": "local port", "owner": "owner",
               "line": "text", "cells": "table row", "sha256": "SHA-256", "display_name": "name"}


class _Collector:
    """Keeps the best ``PER_SOURCE_CAP`` hits per source and counts every match."""

    def __init__(self):
        self.items = {s: {} for s in SOURCES}
        self.matches = Counter()
        self.seq = 0

    def offer(self, source, key, hit):
        self.matches[source] += 1
        old = self.items[source].get(key)
        if old is not None:
            self.matches[source] -= 1
            if hit["score"] <= old["score"]:
                return
        self.seq += 1
        self.items[source][key] = {**hit, "source": source, "seq": self.seq}
        if len(self.items[source]) > 4 * PER_SOURCE_CAP:
            self._trim(source, 2 * PER_SOURCE_CAP)

    def _trim(self, source, keep):
        best = sorted(self.items[source].items(), key=lambda kv: (-kv[1]["score"], kv[1]["seq"]))[:keep]
        self.items[source] = dict(best)

    def top(self, source, limit):
        return sorted(self.items[source].values(), key=lambda h: (-h["score"], h["seq"]))[:max(limit, 0)]


class SearchRunner:
    def __init__(self, service):
        self.t = service

    # -- job entry

    def run(self, job):
        t, ctx = self.t, self.t.ctx
        iid = job.params["investigation_id"]
        inv, rec = t.investigation(iid, "search")
        query, scopes = rec["query"], list(rec.get("scopes") or [])
        ex = extract(query)
        matcher = Matcher(ex.terms)
        state = {"coverage": {"sources": {}}, "remaining": t.setting("triage.search_max_hits"), "stopped": None,
                 "limits": [], "truncated": False, "capped": False, "locations": [], "registered": []}
        job.stage("terms")
        stored = []
        try:
            if not ex.terms:
                state["limits"].append("The question contains no searchable terms (only common words were left after removing "
                                       "words like 'is', 'safe' or 'what').")
            else:
                self._gather(job, matcher, ex, scopes, state, stored)
        except (JobCancelled, JobTimeout) as e:
            state["stopped"] = "cancelled" if isinstance(e, JobCancelled) else "time limit"
            state["truncated"] = True
            raise
        finally:
            refs = self._finalize(job, inv, query, ex, scopes, state, stored)
            for r in refs:
                job.add_result_ref("evidence", r)
        by_source = {s: len([h for h in stored if h["source"] == s]) for s in SOURCES}
        if state["truncated"]:
            job.mark_partial("; ".join(state["limits"]) or "The search stopped at one of its limits.")
        return {"investigation_id": iid, "hits": len(stored), "by_source": by_source, "terms": [x.as_dict() for x in ex.terms],
                "truncated": state["truncated"], "limits": state["limits"], "coverage": state["coverage"]}

    # -- stages

    def _gather(self, job, m, ex, scopes, state, stored):
        stages = (("identify", self._identify), ("processes", self._processes), ("connections", self._connections),
                  ("scan_modules", self._modules), ("artifacts", self._artifacts), ("files", self._files))
        col = _Collector()
        for name, fn in stages:
            job.check()
            job.stage(name)
            source = {"identify": "artifact", "processes": "process", "connections": "connection", "scan_modules": "scan_module",
                      "artifacts": "artifact", "files": "file"}[name]
            try:
                fn(job, m, ex, scopes, state, col)
            except ApiError as e:
                if e.code in ("feature_unavailable", "not_found"):
                    state["coverage"]["sources"][name] = f"not searched: {e.message}"
                    state["limits"].append(f"{SOURCE_LABEL[source]} were not searched ({e.message}).")
                else:
                    raise
            if name != "identify":  # identify only seeds the artifact source; it is flushed with the artifact stage
                self._flush(job, col, source, state, stored)
        job.stage("done", progress=1.0)

    def _flush(self, job, col, source, state, stored):
        keep = col.top(source, min(PER_SOURCE_CAP, state["remaining"]))
        rows = self.t.store_hits(job.params["investigation_id"], job.job_id, keep)
        state["remaining"] -= len(rows)
        stored.extend(rows)
        col.items[source] = {}  # stored once; the artifact source is only flushed after both of its stages
        if col.matches[source] > len(rows):
            state["capped"] = True
            more = col.matches[source] - len(rows)
            state["limits"].append(f"{SOURCE_LABEL[source]}: {more} more match(es) not kept (limit {PER_SOURCE_CAP} per source and "
                                   f"{self.t.setting('triage.search_max_hits')} overall).")
        job.partial({"hits": len(stored), "by_source": dict(Counter(h["source"] for h in stored)), "stage": source})

    def _hit(self, kind, title, detail, score, terms, where, target, *, severity=None, file_path=None, artifact_id=None):
        title, bidi = clean_text(title, 200)
        detail, bidi2 = clean_text(detail, 300)
        labels = ", ".join(dict.fromkeys(FIELD_LABEL.get(w, w) for w in where))
        if labels:
            detail = f"{detail} · matched in {labels}" if detail else f"matched in {labels}"
        return {"kind": kind, "title": title, "detail": detail, "score": score + (2 if bidi or bidi2 else 0),
                "matched": [x.value for x in terms][:8], "severity": severity, "target": target,
                "file_path": file_path, "artifact_id": artifact_id}

    def _identify(self, job, m, ex, scopes, state, col):
        """A path in the question that exists is registered (hashed) or offered as a folder scan."""
        for term in ex.terms:
            if term.kind != "path":
                continue
            p = term.value
            try:
                if os.path.isdir(p):
                    col.offer("file", ("dir", os.path.normcase(p)), self._hit(
                        "folder", p, "A folder with this path exists. Scan it to analyse the files inside.", 20, [term], [],
                        {"type": "folder", "path": p}))
                elif os.path.isfile(p):
                    art = self.t.ctx.artifacts.register(p, request_id=None)
                    state["registered"].append(art["id"])
                    col.offer("artifact", ("art", art["id"]), self._hit(
                        "artifact", art["display_name"], f"{art['path']} · {art['size']} bytes · SHA-256 {art['sha256'][:16]}…", 20,
                        [term], [], {"type": "artifact", "artifact_id": art["id"]}, artifact_id=art["id"], file_path=art["path"]))
            except ApiError as e:
                state["limits"].append(f"The path in the question could not be registered as a file ({e.code}).")

    def _processes(self, job, m, ex, scopes, state, col):
        live = self.t.ctx.legacy.live_snapshot()
        procs = live.get("procs") or []
        state["coverage"]["sources"]["processes"] = {"checked": len(procs)}
        for p in procs:
            job.check()
            score, terms, where = m.match({"name": p.get("name"), "path": p.get("path"), "cmd": p.get("cmd"),
                                           "title": p.get("title"), "pid": p.get("pid")})
            if not score:
                continue
            target = {"type": "process", "pid": p["pid"], **({"start": p["start"]} if p.get("start") else {})}
            col.offer("process", ("pid", p["pid"], p.get("start")), self._hit(
                "process", f"{p.get('name') or '?'} (PID {p['pid']})", p.get("path") or "path unknown", score, terms, where, target,
                severity=severity_of(p.get("level")), file_path=p.get("path") or None))

    def _connections(self, job, m, ex, scopes, state, col):
        live = self.t.ctx.legacy.live_snapshot()
        conns = live.get("conns") or []
        by_pid = {p.get("pid"): p for p in live.get("procs") or []}
        state["coverage"]["sources"]["connections"] = {"checked": len(conns)}
        for c in conns:
            job.check()
            remote = f"{c.get('ra')}:{c.get('rp')}" if c.get("ra") else None
            score, terms, where = m.match({"name": c.get("name"), "ra": c.get("ra"), "host": c.get("host"), "remote": remote,
                                           "rp": c.get("rp"), "lp": c.get("lp"), "pid": c.get("pid")})
            if not score:
                continue
            target = {"type": "connection", "pid": c["pid"]}
            for k in ("proto", "la", "lp", "ra", "rp"):
                if c.get(k) not in (None, ""):
                    target[k] = c[k]
            owner = by_pid.get(c.get("pid")) or {}
            host = f" ({c['host']})" if c.get("host") else ""
            col.offer("connection", ("conn", c.get("pid"), c.get("proto"), c.get("la"), c.get("lp"), c.get("ra"), c.get("rp")),
                      self._hit("connection", f"{c.get('name') or '?'} → {c.get('ra') or '*'}:{c.get('rp')}{host}",
                                f"{c.get('proto')} {c.get('st') or ''} · local {c.get('la')}:{c.get('lp')}", score, terms, where,
                                target, severity=severity_of(c.get("level")), file_path=owner.get("path") or None))

    def _modules(self, job, m, ex, scopes, state, col):
        legacy = self.t.ctx.legacy
        ids = legacy.module_ids()
        checked, missing, lines_total = [], [], 0
        for mid in ids:
            job.check()
            detail = legacy.module_detail(mid)
            if not detail or detail.get("status") not in ("done", "error") and not (detail.get("text") or detail.get("table")):
                missing.append(mid)
                continue
            checked.append(mid)
            name = detail.get("name") or mid
            section, n = None, 0
            for raw in (detail.get("text") or "").split("\n"):
                line = raw.strip()
                if not line:
                    continue
                if HEADER_RE.match(line):
                    section = line.strip("= ").strip()
                    continue
                n += 1
                lines_total += 1
                if n > MODULE_LINES_PER_MODULE or lines_total > MODULE_LINES_TOTAL:
                    state["truncated"] = True
                    state["limits"].append(f"Scan results: stopped reading '{name}' at its line limit.")
                    break
                if n % 2000 == 0:
                    job.check()
                if len(line) > KEY_MAX:
                    continue
                score, terms, where = m.match({"line": line})
                if score:
                    col.offer("scan_module", (mid, line), self._hit(
                        "module_line", line, f"{name}" + (f" · {section}" if section else ""), score, terms, where,
                        {"type": "finding", "module": mid, "key": line}))
            for row in ((detail.get("table") or {}).get("rows") or [])[:MODULE_LINES_PER_MODULE]:
                cells = [str(c) for c in row.get("cells") or []]
                key = row.get("key") or " | ".join(cells[:3])
                score, terms, where = m.match({"cells": " | ".join(cells)})
                if score and key and len(key) <= KEY_MAX:
                    col.offer("scan_module", (mid, key), self._hit(
                        "module_row", key, f"{name} · table row", score + 1, terms, where,
                        {"type": "finding", "module": mid, "key": key}, severity=severity_of(row.get("level"))))
        state["coverage"]["sources"]["scan_modules"] = {"checked": checked, "no_saved_result": missing, "lines": lines_total}
        if missing:
            state["limits"].append("Scan modules with no saved result were not searched: " + ", ".join(missing) + ".")

    def _artifacts(self, job, m, ex, scopes, state, col):
        offset, seen = 0, 0
        while seen < ARTIFACT_SCAN_CAP:
            job.check()
            items, total = self.t.ctx.artifacts.list(limit=200, offset=offset)
            if not items:
                break
            for a in items:
                seen += 1
                score, terms, where = m.match({"display_name": a["display_name"], "path": a["path"], "sha256": a["sha256"]})
                if score:
                    col.offer("artifact", ("art", a["id"]), self._hit(
                        "artifact", a["display_name"], f"{a['path']} · {a['size']} bytes", score, terms, where,
                        {"type": "artifact", "artifact_id": a["id"]}, artifact_id=a["id"], file_path=a["path"]))
            offset += len(items)
            if offset >= total:
                break
        state["coverage"]["sources"]["artifacts"] = {"checked": seen}
        if seen >= ARTIFACT_SCAN_CAP:
            state["truncated"] = True
            state["limits"].append(f"Registered files: only the newest {ARTIFACT_SCAN_CAP} were checked.")

    def _files(self, job, m, ex, scopes, state, col):
        t = self.t
        roots = [{"label": "Chosen folder", "path": p} for p in scopes] or t.locations()
        state["locations"] = [r["path"] for r in roots]
        use_path = any(x.kind == "path" for x in ex.terms)
        start = t.monotonic()
        limit_s = t.setting("triage.search_max_seconds")
        expired = lambda: t.monotonic() - start >= limit_s  # noqa: E731
        budget = t.setting("triage.search_max_entries")
        stats = WalkStats()
        per_root, covered = [], set()
        for i, root in enumerate(roots):
            job.check()
            if expired():
                stats.stopped_by = "time"
                break
            share = max(budget // (len(roots) - i), 1)
            sub = WalkStats()
            for e in walk(root["path"], sub, include_dirs=True, max_entries=share, check=job.check, expired=expired,
                          skip_dirs=frozenset(covered)):
                fields = {"name": e.name, **({"path": e.path} if use_path else {})}
                score, terms, where = m.match(fields)
                if score:
                    if e.is_dir:
                        hit = self._hit("folder", e.path, "Folder", score, terms, where, {"type": "folder", "path": e.path})
                    else:
                        hit = self._hit("file", e.name, f"{e.path} · {e.size} bytes", score, terms, where,
                                        {"type": "file", "path": e.path}, file_path=e.path)
                    col.offer("file", ("fs", os.path.normcase(e.path)), hit)
            covered.add(os.path.normcase(root["path"]))
            budget -= sub.files + sub.dirs
            stats.files += sub.files
            stats.dirs += sub.dirs
            stats.skipped_links += sub.skipped_links
            stats.unreadable += sub.unreadable
            per_root.append({"label": root["label"], "path": root["path"], "visited": sub.files + sub.dirs, "stopped_by": sub.stopped_by})
            if sub.stopped_by == "time":
                stats.stopped_by = "time"
                break
        state["coverage"]["sources"]["files"] = {"roots": per_root, **stats.as_dict()}
        if stats.stopped_by or any(r["stopped_by"] for r in per_root):
            state["truncated"] = True
            state["limits"].append("File names: the search stopped at its limit"
                                   + (" (time)" if stats.stopped_by == "time" else " (number of entries visited)")
                                   + "; folders deeper in the tree or later in the list may not have been looked at.")
        if len(per_root) < len(roots):
            state["truncated"] = True
            state["limits"].append("File names: " + ", ".join(r["path"] for r in roots[len(per_root):]) + " were not reached.")
        if not scopes:
            state["limits"].append("No folder was chosen, so only well-known user-writable places were searched by name: "
                                   + ", ".join(r["label"] for r in roots) + ".")

    # -- evidence

    def _finalize(self, job, inv, query, ex, scopes, state, stored):
        ctx = self.t.ctx
        iid = inv["id"]
        by_source = {s: [h for h in stored if h["source"] == s] for s in SOURCES}
        summary_limits = list(state["limits"])
        if state["stopped"]:
            summary_limits.insert(0, f"The search stopped early ({state['stopped']}); results below are partial.")
        summary_limits += ["Matching is deterministic text matching on the data Sentinel holds; a hit is not a finding and no hits "
                           "does not mean the thing is absent or safe.",
                           "File names and paths are untrusted text taken from the file system.",
                           "File contents were not read and nothing was executed or sent anywhere."]
        now = iso(ctx.clock.now())
        prov = {"source": "sentinel.triage", "tool": "sentinel.triage", "tool_version": "1", "collected_at": now}
        refs = []
        try:
            refs.append(ctx.evidence.add(
                kind="observation.search_summary", source="sentinel.triage", trust_class="machine_observation",
                data={"question": query, "terms": [x.as_dict() for x in ex.terms], "terms_dropped": ex.dropped,
                      "scope_mode": "custom" if scopes else "default", "scopes": scopes, "locations_searched": state["locations"],
                      "hit_counts": {s: len(v) for s, v in by_source.items()}, "coverage": state["coverage"],
                      "complete": not state["truncated"] and not state["stopped"], "results_capped": state["capped"],
                      "registered_artifacts": state["registered"],
                      "method": "deterministic term extraction and matching (no model)"},
                investigation_id=iid, observed_at=now, limitations=summary_limits, provenance=prov)["id"])
            for s in SOURCES:
                hits = by_source[s]
                if not hits:
                    continue
                shown = hits[:EVIDENCE_HITS_PER_SOURCE]
                refs.append(ctx.evidence.add(
                    kind="observation.search_hit", source="sentinel.triage", trust_class="machine_observation",
                    data={"source": s, "source_label": SOURCE_LABEL[s], "hits_total": len(hits), "hits_shown": len(shown),
                          "hits": [{"id": h["id"], "kind": h["kind"], "title": h["title"][:160], "detail": h["detail"][:200],
                                    "matched": h["matched"], "score": h["score"], "severity": h["severity"], "target": h["target"]}
                                   for h in shown]},
                    investigation_id=iid, observed_at=None,
                    limitations=["Hit text comes from processes, scan output or file names and is untrusted.",
                                 f"Best {len(shown)} of {len(hits)} kept hits shown here; all are in the investigation's hit list."
                                 if len(hits) > len(shown) else "All kept hits for this source."],
                    provenance=prov)["id"])
        except Exception as e:  # noqa: BLE001 - evidence failure must not hide the stored hits
            job.log("search evidence could not be written", error=type(e).__name__)
        return refs
