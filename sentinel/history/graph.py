"""Bounded process-ancestry and evidence graph around an investigation subject.

Nodes: ``process``, ``file``, ``hash``, ``signer``, ``connection``, ``ip``, ``domain``, ``item`` (autostart, service,
scheduled task, signature, memory or text scan entry), ``evidence``. Every edge carries ``provenance`` (which table or
evidence row says so), ``observed_at`` and ``certainty``:

- ``observed``: a collector recorded exactly this relation (process image path, parent with matching creation-time
  order, connection owner, scanner-recorded hash of a path, entry referencing a path, evidence about an indicator);
- ``inferred``: derived, not recorded as such (parent found only by PPID, reverse-DNS name of a remote address,
  hash known for a path at another time than the process observation).

Breadth-first from the subject, ``depth`` 1-4 (default 2), ``limit`` 1-500 nodes (default 100); ``truncated`` is
true when a node, an edge or an expansion query was cut.
"""
from sentinel.foundation.util import loads

from .common import clip
from .timeline import subject_of

MAX_DEPTH = 4
MAX_LIMIT = 500
FANOUT = 25


class _G:
    def __init__(self, limit):
        self.limit, self.nodes, self.edges, self.truncated = limit, {}, {}, False

    def node(self, nid, type_, label, props=None):
        if nid in self.nodes:
            return True
        if len(self.nodes) >= self.limit:
            self.truncated = True
            return False
        self.nodes[nid] = {"id": nid, "type": type_, "label": clip(label, 200), "props": props or {}}
        return True

    def edge(self, frm, to, type_, provenance, observed_at, certainty, props=None):
        if frm not in self.nodes or to not in self.nodes:
            return
        eid = f"{type_}:{frm}->{to}"
        if eid in self.edges:
            return
        if len(self.edges) >= self.limit * 4:
            self.truncated = True
            return
        e = {"id": eid, "from": frm, "to": to, "type": type_, "provenance": provenance, "observed_at": observed_at,
             "certainty": certainty}
        if props:
            e["props"] = props
        self.edges[eid] = e


def build_graph(ctx, inv_id, *, depth=2, limit=100):
    s = subject_of(ctx, inv_id)
    g = _G(limit)
    db = ctx.db
    frontier = []

    def q(sql, params):
        rows = db.query(sql + " LIMIT ?", (*params, FANOUT + 1))
        if len(rows) > FANOUT:
            g.truncated = True
            rows = rows[:FANOUT]
        return rows

    def add_proc_row(r):
        nid = "process:" + r["key"]
        ok = g.node(nid, "process", f"{r['name'] or '?'} (PID {r['pid']})",
                    {"pid": r["pid"], "created": r["created"], "created_utc": r["created_utc"], "identity_quality": r["identity_quality"],
                     "path": r["path"], "signature": {"status": r["sig_status"], "signer": r["signer"]}, "level": r["level"],
                     "flags": loads(r["flags"], []), "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                     "ended_at": r["ended_at"]})
        return nid if ok else None

    def add_file(pn, path):
        nid = "file:" + pn
        return nid if g.node(nid, "file", path or pn, {"path": path or pn}) else None

    def add_hash(sha):
        nid = "hash:" + sha
        return nid if g.node(nid, "hash", sha[:16] + "…", {"sha256": sha}) else None

    def add_conn_row(r):
        nid = "connection:" + r["key"]
        ok = g.node(nid, "connection", f"{r['proto']} {r['la']}:{r['lp']} -> {r['ra'] or '*'}:{r['rp']}",
                    {"state": r["state"], "public": bool(r["public"]), "level": r["level"], "flags": loads(r["flags"], []),
                     "first_seen": r["first_seen"], "last_seen": r["last_seen"]})
        return nid if ok else None

    def add_item_row(r):
        nid = f"item:{r['module']}|{r['key']}"
        ok = g.node(nid, "item", f"{r['module']}: {r['key']}", {"module": r["module"], "category": r["category"],
                                                               "level": r["level"], "flags": loads(r["flags"], []),
                                                               "first_seen": r["first_seen"], "last_seen": r["last_seen"]})
        return nid if ok else None

    # ---- root
    root = None
    if s["type"] == "connection" and s["conn_key"]:
        r = db.query_one("SELECT * FROM hist_conn WHERE key = ?", (s["conn_key"],))
        if r:
            root = add_conn_row(r)
    if root is None and s["key"]:
        r = db.query_one("SELECT * FROM hist_process WHERE key = ?", (s["key"],))
        root = add_proc_row(r) if r else None
        if root is None:
            root = "process:" + s["key"]
            g.node(root, "process", f"{s['name'] or '?'} (PID {s['pid']})",
                   {"pid": s["pid"], "created": s["created"], "path": s["path"], "recorded": False})
    if root is None and s["item_key"]:
        mod, key = s["item_key"].split("|", 1)
        r = db.query_one("SELECT * FROM hist_item WHERE module = ? AND key = ?", (mod, key))
        root = add_item_row(r) if r else None
        if root is None:
            root = "item:" + s["item_key"]
            g.node(root, "item", s["label"] or s["item_key"], {"recorded": False})
    if root is None and s["path_norm"]:
        root = add_file(s["path_norm"], s["path"])
        for sha in sorted(s["sha256"]):
            h = add_hash(sha)
            if h:
                g.edge(root, h, "has_hash", {"source": "artifact registration"}, None, "observed")
    if root is None:
        root = "investigation:" + inv_id
        g.node(root, "evidence", s["label"] or inv_id, {"investigation_id": inv_id})
    frontier.append(root)

    # ---- attached evidence (intel/static/AI/rules/sandbox) as evidence nodes
    evs, _ = ctx.evidence.list(investigation_id=inv_id, limit=200)
    for ev in evs:
        if ev["kind"].startswith("observation."):
            continue
        nid = "evidence:" + ev["id"]
        if not g.node(nid, "evidence", ev["kind"], {"kind": ev["kind"], "trust_class": ev["trust_class"], "source": ev["source"],
                                                    "observed_at": ev["observed_at"], "evidence_id": ev["id"]}):
            break
        g.edge(nid, root, "about", {"source": "evidence", "evidence_id": ev["id"]}, ev["observed_at"], "observed",
               {"trust_class": ev["trust_class"], "note": "The evidence row is attached to this investigation; its claims are "
                                                          "not verified by this edge."})
        d = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        ind = d.get("indicator") if isinstance(d.get("indicator"), dict) else None
        if ind and isinstance(ind.get("value"), str):
            t, v = ind.get("type"), ind["value"].lower()
            tgt = None
            if t == "sha256":
                tgt = add_hash(v)
            elif t in ("domain", "ip") and g.node(f"{t}:{v}", t, v, {}):
                tgt = f"{t}:{v}"
            if tgt:
                g.edge(nid, tgt, "claims_about", {"source": "evidence", "evidence_id": ev["id"]}, ev["observed_at"], "observed",
                       {"trust_class": ev["trust_class"]})

    # ---- breadth-first expansion
    seen = set()
    for level in range(depth):
        nxt = []
        for nid in frontier:
            if nid in seen:
                continue
            seen.add(nid)
            type_, _, key = nid.partition(":")
            added = []
            if type_ == "process":
                r = db.query_one("SELECT * FROM hist_process WHERE key = ?", (key,))
                if not r:
                    continue
                if r["path_norm"]:
                    f = add_file(r["path_norm"], r["path"])
                    if f:
                        added.append(f)
                        g.edge(nid, f, "image", {"source": "hist_process", "detail": "live monitor image path"}, r["first_seen"], "observed")
                        if r["signer"]:
                            sg = "signer:" + r["signer"].lower()
                            if g.node(sg, "signer", r["signer"], {"status": r["sig_status"]}):
                                added.append(sg)
                                g.edge(f, sg, "signed_by", {"source": "hist_process", "detail": "Authenticode check of the image path"},
                                       r["first_seen"], "observed", {"status": r["sig_status"]})
                        if r["sha256"]:
                            h = add_hash(r["sha256"])
                            if h:
                                added.append(h)
                                g.edge(f, h, "has_hash", {"source": r["sha256_source"] or "unknown",
                                                          "detail": "hash measured by a scan/registration, not from the running image"},
                                       r["first_seen"], "inferred")
                if r["parent_key"]:
                    pr = db.query_one("SELECT * FROM hist_process WHERE key = ?", (r["parent_key"],))
                    pn = add_proc_row(pr) if pr else None
                    if pn:
                        added.append(pn)
                        g.edge(pn, nid, "parent_of", {"source": "hist_process", "detail": f"PPID {r['ppid']}"}, r["first_seen"],
                               "observed" if r["parent_certainty"] == "observed" else "inferred")
                for c in q("SELECT * FROM hist_process WHERE parent_key = ? ORDER BY first_seen", (key,)):
                    cn = add_proc_row(c)
                    if cn:
                        added.append(cn)
                        g.edge(nid, cn, "parent_of", {"source": "hist_process", "detail": f"PPID {c['ppid']}"}, c["first_seen"],
                               "observed" if c["parent_certainty"] == "observed" else "inferred")
                for c in q("SELECT * FROM hist_conn WHERE proc_key = ? ORDER BY last_seen DESC", (key,)):
                    cn = add_conn_row(c)
                    if cn:
                        added.append(cn)
                        g.edge(nid, cn, "owns_connection", {"source": "hist_conn"}, c["first_seen"], "observed")
            elif type_ == "file":
                for v in q("SELECT * FROM hist_file_version WHERE path_norm = ? ORDER BY last_seen DESC", (key,)):
                    h = add_hash(v["sha256"])
                    if h:
                        added.append(h)
                        g.edge(nid, h, "has_hash", {"source": v["source"], "detail": "scanner-recorded or registered hash"},
                               v["first_seen"], "observed", {"last_seen": v["last_seen"]})
                for a in q("SELECT sha256, last_verified_at FROM artifacts WHERE path_key = ? ORDER BY last_verified_at DESC", (key,)):
                    h = add_hash(a["sha256"])
                    if h:
                        added.append(h)
                        g.edge(nid, h, "has_hash", {"source": "artifact registration"}, a["last_verified_at"], "observed")
                for p in q("SELECT * FROM hist_process WHERE path_norm = ? ORDER BY last_seen DESC", (key,)):
                    pn = add_proc_row(p)
                    if pn:
                        added.append(pn)
                        g.edge(pn, nid, "image", {"source": "hist_process"}, p["first_seen"], "observed")
                for it in q("SELECT * FROM hist_item WHERE path_norm = ? ORDER BY last_seen DESC", (key,)):
                    inode = add_item_row(it)
                    if inode:
                        added.append(inode)
                        g.edge(inode, nid, "references", {"source": f"sentinel.module:{it['module']}",
                                                          "detail": "scan entry names this path"}, it["first_seen"], "observed")
            elif type_ == "hash":
                for v in q("SELECT * FROM hist_file_version WHERE sha256 = ? ORDER BY last_seen DESC", (key,)):
                    f = add_file(v["path_norm"], v["path"])
                    if f:
                        added.append(f)
                        g.edge(f, nid, "has_hash", {"source": v["source"]}, v["first_seen"], "observed")
                for it in q("SELECT * FROM hist_item WHERE sha256 = ? ORDER BY last_seen DESC", (key,)):
                    inode = add_item_row(it)
                    if inode:
                        added.append(inode)
                        g.edge(inode, nid, "references_hash", {"source": f"sentinel.module:{it['module']}"}, it["first_seen"], "observed")
            elif type_ == "connection":
                c = db.query_one("SELECT * FROM hist_conn WHERE key = ?", (key,))
                if not c:
                    continue
                if c["proc_key"]:
                    pr = db.query_one("SELECT * FROM hist_process WHERE key = ?", (c["proc_key"],))
                    pn = add_proc_row(pr) if pr else None
                    if pn:
                        added.append(pn)
                        g.edge(pn, nid, "owns_connection", {"source": "hist_conn"}, c["first_seen"], "observed")
                if c["ra"] and c["ra"] not in ("0.0.0.0", "::", "*"):
                    ipn = "ip:" + c["ra"].lower()
                    if g.node(ipn, "ip", c["ra"], {"public": bool(c["public"])}):
                        added.append(ipn)
                        g.edge(nid, ipn, "remote", {"source": "hist_conn"}, c["first_seen"], "observed", {"port": c["rp"]})
                        if c["host"]:
                            dn = "domain:" + c["host"].lower()
                            if g.node(dn, "domain", c["host"], {}):
                                added.append(dn)
                                g.edge(ipn, dn, "reverse_dns", {"source": "legacy reverse DNS (PTR)",
                                                                "detail": "PTR name of the address; the process may have used another name"},
                                       c["last_seen"], "inferred")
            elif type_ == "ip":
                for c in q("SELECT * FROM hist_conn WHERE lower(ra) = ? ORDER BY last_seen DESC", (key,)):
                    cn = add_conn_row(c)
                    if cn:
                        added.append(cn)
                        g.edge(cn, nid, "remote", {"source": "hist_conn"}, c["first_seen"], "observed", {"port": c["rp"]})
            elif type_ == "domain":
                for c in q("SELECT DISTINCT lower(ra) AS ra, MIN(first_seen) AS first_seen FROM hist_conn WHERE lower(host) = ?"
                           " GROUP BY lower(ra)", (key,)):
                    ipn = "ip:" + c["ra"]
                    if g.node(ipn, "ip", c["ra"], {}):
                        added.append(ipn)
                        g.edge(ipn, nid, "reverse_dns", {"source": "legacy reverse DNS (PTR)"}, c["first_seen"], "inferred")
            elif type_ == "signer":
                for p in q("SELECT * FROM hist_process WHERE lower(signer) = ? ORDER BY last_seen DESC", (key,)):
                    if p["path_norm"]:
                        f = add_file(p["path_norm"], p["path"])
                        if f:
                            added.append(f)
                            g.edge(f, nid, "signed_by", {"source": "hist_process"}, p["first_seen"], "observed",
                                   {"status": p["sig_status"]})
            elif type_ == "item":
                mod, _, ikey = key.partition("|")
                it = db.query_one("SELECT * FROM hist_item WHERE module = ? AND key = ?", (mod, ikey))
                if it and it["path_norm"]:
                    d = loads(it["data"], {})
                    f = add_file(it["path_norm"], d.get("Image Path") or d.get("Path") or it["path_norm"])
                    if f:
                        added.append(f)
                        g.edge(nid, f, "references", {"source": f"sentinel.module:{mod}"}, it["first_seen"], "observed")
                if it and it["sha256"]:
                    h = add_hash(it["sha256"])
                    if h:
                        added.append(h)
                        g.edge(nid, h, "references_hash", {"source": f"sentinel.module:{mod}"}, it["first_seen"], "observed")
            nxt.extend(added)
        frontier = nxt
        if not frontier:
            break
    return {"schema_version": 1, "investigation_id": inv_id, "root": root, "depth": depth, "limit": limit,
            "nodes": list(g.nodes.values()), "edges": list(g.edges.values()), "truncated": g.truncated,
            "limitations": ["certainty 'inferred' marks relations derived rather than recorded; they are not facts.",
                            "Edges summarize recorded local observations and attached evidence; absence of an edge is not absence "
                            "of a relation (collection is periodic and may have gaps).",
                            "Process parentage needs both creation times; PPID values are reused by Windows."]}
