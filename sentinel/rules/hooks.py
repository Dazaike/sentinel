"""Hooks the lead wires into server.py (ledger D8) so accepted rule exceptions take effect in legacy grading.

They never change legacy detection: they run *after* ``assess_*`` / ``flag_text`` / table judging and after legacy
exclusions, and only re-label flags that an active, matching, hash-verified exception covers:

- ``rule_exception``: the flag moves from ``flags`` to ``suppressedFlags`` (with ``ruleId`` + ``exceptionId``);
- ``severity_adjustment``: the flag stays with the lowered severity; the original is in ``adjustedFlags``
  (live items) or as ``baselineSev`` on the flag dict (module flags).

``level`` is recomputed from the remaining flags and the original is kept as ``baselineLevel``. Items excluded by a
legacy user exclusion (``excluded`` set) are left untouched: exclusions take precedence. With no engine or no active
exception every function returns its input objects unchanged (byte-identical output). Inputs are never mutated: a
changed item is a shallow copy, so stored legacy results (``RES``) stay pristine. Any error inside a hook, including
engine state access (``mark_hook``/``has_active``), is logged and the input is returned unchanged (QA-08).

``apply_live`` runs on the ``live_loop`` thread, so it hashes through a ``HashBudget`` (hashing.py): only cache hits
and a few small files are hashed inline; other files are hashed by a background worker and match on a later
iteration (until then the item keeps its legacy flags). Module hooks run on request threads and hash synchronously.

Exact server.py wiring: see docs/api/rules.md ("server.py hooks").
"""
import logging

from .catalog import FAMILY_MODULE, MODULE_FAMILY, SEV, TABLE_FAMILIES, map_function_flag
from .engine import process_identity, row_identity
from .hashing import HashBudget

log = logging.getLogger("sentinel.rules.hooks")


def engine_for(app):
    """The rules engine of a built v1 App, or None (v1 down or rules package not loaded)."""
    try:
        svc = app.ctx.services.get("rules")
        return getattr(svc, "engine", None)
    except Exception:  # noqa: BLE001 - no engine means legacy grading as-is
        return None


def level(flags):
    return max((SEV.get(_pair(f)[0], -1) for f in flags), default=-1)


def _pair(f):
    if isinstance(f, dict):
        return f.get("sev"), f.get("why")
    if isinstance(f, (list, tuple)) and len(f) >= 2:
        return f[0], f[1]
    return None, None


def _relabel_pairs(flags, family, identity, engine):
    """For ``(sev, why)`` flags -> (kept, suppressed, adjusted) or None when nothing applies."""
    if identity is None or not flags:
        return None
    kept, suppressed, adjusted = [], [], []
    for f in flags:
        sev, why = _pair(f)
        rid = map_function_flag(family, sev, why)
        exc = engine.find(rid, identity) if rid else None
        if exc is None:
            kept.append(f)
        elif exc.type == "rule_exception":
            suppressed.append({"sev": sev, "why": why, "ruleId": rid, "exceptionId": exc.id})
        else:
            new = (exc.new_severity, why)
            kept.append(list(new) if isinstance(f, list) else new)
            adjusted.append({"sev": exc.new_severity, "baselineSev": sev, "why": why, "ruleId": rid, "exceptionId": exc.id})
    if not suppressed and not adjusted:
        return None
    return kept, suppressed, adjusted


def _apply_pairs(item, family, identity, engine):
    """Copy of ``item`` with relabeled flags, or ``item`` itself when nothing applies."""
    if not isinstance(item, dict) or item.get("excluded"):
        return item
    res = _relabel_pairs(item.get("flags") or [], family, identity, engine)
    if res is None:
        return item
    kept, suppressed, adjusted = res
    out = dict(item)
    out["baselineLevel"] = item.get("level", level(item.get("flags") or []))
    out["flags"] = kept
    out["level"] = level(kept)
    if suppressed:
        out["suppressedFlags"] = list(item.get("suppressedFlags") or []) + suppressed
    if adjusted:
        out["adjustedFlags"] = list(item.get("adjustedFlags") or []) + adjusted
    return out


def apply_live(procs, conns, engine):
    """``(procs, conns)`` from live_loop after grading and exclusions -> ``(procs, conns)`` with exceptions applied.

    Connections are matched through the owning process's executable. Returns the input lists themselves when no
    exception applies."""
    if engine is None:
        return procs, conns
    try:
        engine.mark_hook("live")
        if not engine.has_active():
            return procs, conns
        hasher = HashBudget(engine.hasher)
        by_pid = {p.get("pid"): p for p in procs if isinstance(p, dict)}
        new_procs = [_apply_pairs(p, "proc", process_identity(hasher, p), engine) for p in procs]
        new_conns = [_apply_pairs(c, "conn", process_identity(hasher, by_pid.get(c.get("pid"))), engine)
                     if isinstance(c, dict) else c for c in conns]
    except Exception:  # noqa: BLE001 - never break the monitoring loop; legacy grading stays as computed
        log.exception("rules live hook failed; flags left unchanged")
        return procs, conns
    if all(a is b for a, b in zip(new_procs, procs)) and all(a is b for a, b in zip(new_conns, conns)):
        return procs, conns
    return new_procs, new_conns


def _row_lookup(rows):
    by_key = {}
    for i, r in enumerate(rows):
        if isinstance(r, dict) and r.get("key"):
            by_key.setdefault(r["key"], i)
    return by_key


def apply_module(mid, result, engine):
    """A module result dict (``module_detail`` output, a stored result, or ``{"flags", "table"}``) -> copy with
    exceptions applied to table rows (autoruns, sigcheck, memory) and to the matching entries of ``flags``.

    Rows excluded by a legacy finding exclusion are skipped. If the dict has ``counts`` / ``top`` (module summary
    fields) they are recomputed from the remaining flags; ``suppressedCount`` is added. Text modules are returned
    unchanged (their findings carry no file identity)."""
    if engine is None or not isinstance(result, dict):
        return result
    try:
        engine.mark_hook("module")
        family = MODULE_FAMILY.get(mid)
        if family not in TABLE_FAMILIES or not engine.has_active():
            return result
        table = result.get("table")
        rows = table.get("rows") if isinstance(table, dict) else None
        if not rows:
            return result
        return _apply_module(mid, family, result, table, rows, engine)
    except Exception:  # noqa: BLE001
        log.exception("rules module hook failed for %s; result left unchanged", mid)
        return result


def _apply_module(mid, family, result, table, rows, engine):
    cols = table.get("columns")
    decisions = {}  # row index -> {(sev, why): (exception, rule_id)}
    new_rows = list(rows)
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or row.get("excluded"):
            continue
        ident = row_identity(engine.hasher, FAMILY_MODULE[family], row, cols)
        if ident is None:
            continue
        dec = {}
        for f in row.get("flags") or []:
            sev, why = _pair(f)
            rid = map_function_flag(family, sev, why)
            exc = engine.find(rid, ident) if rid else None
            if exc is not None:
                dec[(sev, why)] = (exc, rid)
        if dec:
            decisions[i] = dec
            new_rows[i] = _apply_pairs(row, family, ident, engine)
    if not decisions:
        return result
    out = dict(result)
    out["table"] = {**table, "rows": new_rows}
    by_key = _row_lookup(rows)
    kept, suppressed = [], list(result.get("suppressedFlags") or [])
    changed = False
    for f in result.get("flags") or []:
        if not isinstance(f, dict):
            kept.append(f)
            continue
        line = f.get("line")
        idx = line if isinstance(line, int) and 0 <= line < len(rows) and isinstance(rows[line], dict) \
            and rows[line].get("key") == f.get("text") else by_key.get(f.get("text"))
        hit = decisions.get(idx, {}).get((f.get("sev"), f.get("why"))) if idx is not None else None
        if hit is None:
            kept.append(f)
            continue
        exc, rid = hit
        changed = True
        if exc.type == "rule_exception":
            suppressed.append({**f, "ruleId": rid, "exceptionId": exc.id})
        else:
            kept.append({**f, "sev": exc.new_severity, "baselineSev": f.get("sev"), "ruleId": rid, "exceptionId": exc.id})
    if changed:
        out["flags"] = kept
        out["suppressedFlags"] = suppressed
        out["suppressedCount"] = len(suppressed)
        if "counts" in result:
            out["counts"] = {k: sum(1 for f in kept if isinstance(f, dict) and f.get("sev") == k) for k in SEV}
        if "top" in result:
            out["top"] = sorted([f for f in kept if isinstance(f, dict) and SEV.get(f.get("sev"), -1) >= 2],
                                key=lambda f: -SEV[f["sev"]])[:40]
    return out


def active_flags(mid, flags, table, engine):
    """For ``module_summary``: the visible flag list with suppressed flags removed and adjusted severities applied.
    Returns ``flags`` itself when nothing applies."""
    if engine is None or not flags:
        return flags
    res = apply_module(mid, {"flags": flags, "table": table}, engine)
    return res["flags"] if res.get("flags") is not None else flags
