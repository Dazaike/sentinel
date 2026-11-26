"""Local observation recorder: one bounded queue, one background worker, local SQLite writes only.

The hot path (``offer_live`` / ``offer_module``) is O(1): a monotonic-clock throttle and ``put_nowait`` on a
bounded queue; a full queue drops the snapshot and counts it. It never hashes files, never touches the network,
never calls AI, and never raises into the caller. The worker turns snapshots into:

- process identities (PID + creation time; PID reuse always creates a new identity), connections,
- first_seen / last_seen (last_seen writes throttled per identity: at most once per ``history.throttle_s`` unless
  something changed), change events (flags/level, legacy exclusion, rule-exception suppression, signature,
  known file hash), process end (estimated between two snapshots),
- live coverage intervals (gaps when no snapshot arrived for ``GAP_S``),
- scan results (module items, first/last seen, added/changed/removed, file hashes the scanner recorded),
- local watchlist hits.

A file hash is recorded only when it is *already known* (scanner-recorded SHA-256 from autoruns/sigcheck rows or a
registered artifact); the recorder never reads a file.
"""
import json
import logging
import queue
import re
import threading
import time
from datetime import datetime, timezone

from sentinel.foundation.util import digest, dumps, iso, loads, new_id

from .common import (clip, conn_key, epoch_of, level_of, norm_flags, norm_ts, path_norm, proc_key, sections,
                     sha_or_none)

log = logging.getLogger("sentinel.history.recorder")

QUEUE_SIZE = 16
MIN_INTERVAL_S = 1.0
GAP_S = 30.0
MAX_TABLE_ITEMS = 20000
MAX_TEXT_ITEMS = 5000
MAX_EVENTS_PER_SCAN = 500
STATE_CAP = 50000
HASH_TTL_S = 300.0
ERROR_EVENT_EVERY_S = 60.0
AUTORUN_CATEGORY = (("service", re.compile(r"(?i)service")), ("driver", re.compile(r"(?i)driver")),
                    ("scheduled_task", re.compile(r"(?i)task")))
TEXT_CATEGORY = (("service", re.compile(r"(?i)service|driver")), ("scheduled_task", re.compile(r"(?i)task")))
VOLATILE_COLUMNS = {"memory": {"PID"}}


def _cells(columns, row):
    cells = row.get("cells") or []
    return {str(c): (str(cells[i]) if i < len(cells) and cells[i] is not None else "") for i, c in enumerate(columns or [])}


def _row_key(mid, row, cells_list):
    if row.get("key"):
        return str(row["key"])[:300]
    if mid == "memory" and len(cells_list) > 8:
        return f"{cells_list[1]} {cells_list[8]}"[:300]
    return " | ".join(str(x) for x in cells_list[:3] if x)[:300]


def extract_items(mid, result):
    """Scan result -> ``(items, truncated)``. Items: ``{key, category, data, path, sha256, signer, level, flags}``."""
    items, truncated = [], False
    table = result.get("table") if isinstance(result, dict) else None
    flags = [f for f in (result.get("flags") or []) if isinstance(f, dict)] if isinstance(result, dict) else []
    if isinstance(table, dict) and isinstance(table.get("rows"), list):
        cols = [str(c) for c in table.get("columns") or []]
        volatile = VOLATILE_COLUMNS.get(mid, set())
        for row in table["rows"]:
            if not isinstance(row, dict):
                continue
            if len(items) >= MAX_TABLE_ITEMS:
                truncated = True
                break
            cells = _cells(cols, row)
            key = _row_key(mid, row, row.get("cells") or [])
            fl = norm_flags(row.get("flags")) + norm_flags(row.get("excludedFlags"))
            path = sha = signer = None
            category = mid
            if mid == "autoruns":
                path, sha, signer = cells.get("Image Path"), sha_or_none(cells.get("SHA-256")), cells.get("Signer")
                cat = cells.get("Category", "")
                category = next((c for c, rx in AUTORUN_CATEGORY if rx.search(cat)), "autorun")
            elif mid == "sigcheck":
                path, sha, signer = cells.get("Path"), sha_or_none(cells.get("SHA256")), cells.get("Publisher")
                category = "signature"
            elif mid == "memory":
                path = cells.get("Path")
                category = "memory"
            data = {k: clip(v, 1000) for k, v in cells.items() if k not in volatile}
            items.append({"key": key, "category": category, "data": data, "path": path or None, "sha256": sha,
                          "signer": signer or None, "level": level_of(fl), "flags": sorted(fl)})
        return items, truncated
    text = result.get("text") if isinstance(result, dict) else ""
    if mid.startswith("msert"):
        for f in flags[:MAX_TEXT_ITEMS]:
            items.append({"key": clip(f.get("text") or "", 300), "category": "msert", "data": {"line": clip(f.get("text"), 300)},
                          "path": None, "sha256": None, "signer": None, "level": level_of(norm_flags([f])),
                          "flags": norm_flags([f])})
        return items, len(flags) > MAX_TEXT_ITEMS
    by_text = {}
    for f in flags:
        by_text.setdefault((f.get("section") or "", (f.get("text") or "").strip()[:300]), []).append(f)
    pairs = sections(text, MAX_TEXT_ITEMS + 1)
    if len(pairs) > MAX_TEXT_ITEMS:
        pairs, truncated = pairs[:MAX_TEXT_ITEMS], True
    seen = set()
    for section, line in pairs:
        key = f"{section} | {line}"[:400]
        if key in seen:
            continue
        seen.add(key)
        category = next((c for c, rx in TEXT_CATEGORY if rx.search(section)), mid)
        fl = norm_flags(by_text.get((section, line), []))
        items.append({"key": key, "category": category, "data": {"section": section, "line": line}, "path": None,
                      "sha256": None, "signer": None, "level": level_of(fl), "flags": fl})
    return items, truncated


class _Stopped(Exception):
    """Raised inside the worker when ``stop()`` was requested mid-batch; the open transaction rolls back."""


class Recorder:
    def __init__(self, ctx, *, queue_size=QUEUE_SIZE, min_interval_s=MIN_INTERVAL_S, start=True):
        self.ctx = ctx
        self.q = queue.Queue(maxsize=queue_size)
        self.min_interval_s = min_interval_s
        self._last_accept = -1e18
        self.stats = {"live_calls": 0, "module_calls": 0, "error_calls": 0, "accepted": 0, "dropped_full": 0,
                      "dropped_throttled": 0, "processed": 0, "errors": 0, "last_error": None, "last_processed_at": None,
                      "last_batch_ms": None, "first_live_call_at": None, "queue_capacity": queue_size}
        self._stop = threading.Event()
        self._thread = None
        self._procs = {}       # key -> state
        self._prev_keys = set()
        self._conns = {}       # key -> state
        self._cov = {}         # source -> [row id, end epoch]
        self._hash = {}        # path_norm -> (sha, source, cached_at)
        self._watch = None     # compiled watchlists
        self.watch_version = 0
        self._last_error_event = {}
        self._lock = threading.Lock()
        if start:
            self.start()

    # ------------------------------------------------------------------ hot path (called from server.py threads)

    def offer_live(self, procs, conns, ts):
        """Hand a graded snapshot to the worker. Never blocks, never raises; returns True if queued."""
        st = self.stats
        st["live_calls"] += 1
        now = time.monotonic()
        if now - self._last_accept < self.min_interval_s:
            st["dropped_throttled"] += 1
            return False
        try:
            self.q.put_nowait(("live", procs, conns, ts))
        except queue.Full:
            st["dropped_full"] += 1
            return False
        self._last_accept = now
        st["accepted"] += 1
        if st["first_live_call_at"] is None:
            st["first_live_call_at"] = time.time()
        return True

    def offer_module(self, mid, result, source="hook"):
        self.stats["module_calls"] += 1
        try:
            self.q.put_nowait(("module", mid, result, source))
        except queue.Full:
            self.stats["dropped_full"] += 1
            return False
        return True

    def offer_error(self, source, message):
        self.stats["error_calls"] += 1
        try:
            self.q.put_nowait(("error", source, str(message)[:300], time.time()))
        except queue.Full:
            self.stats["dropped_full"] += 1
            return False
        return True

    # ------------------------------------------------------------------ worker

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="sentinel-history-recorder", daemon=True)
        self._thread.start()

    def stop(self, timeout=10.0):
        """Signal the worker and join it (bounded). A batch in progress aborts at its next row and rolls back, so the worker
        stops touching the database before this returns. Returns True if the worker is no longer running."""
        self._stop.set()
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout)
        return not (t and t.is_alive())

    @property
    def alive(self):
        return bool(self._thread and self._thread.is_alive())

    def _checkpoint(self):
        """Abort the worker's current batch once stop() was requested (no-op on other threads)."""
        if self._stop.is_set() and threading.current_thread() is self._thread:
            raise _Stopped()

    def _reset_state(self):
        # An aborted batch rolled back its rows; drop the in-memory state it may have advanced (reloaded from the DB later).
        self._cov.clear()
        self._procs.clear()
        self._conns.clear()
        self._hash.clear()
        self._prev_keys = set()

    def _run(self):
        try:
            while not self._stop.is_set():
                try:
                    item = self.q.get(timeout=0.25)
                except queue.Empty:
                    continue
                self.process(item)
        finally:
            try:
                self.ctx.db.close_thread()
            except Exception:  # noqa: BLE001
                pass

    def drain(self, timeout=5.0):
        """Tests/diagnostics: wait until everything queued so far has been processed."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.q.unfinished_tasks == 0:
                return True
            time.sleep(0.01)
        return False

    def process(self, item):
        t0 = time.perf_counter()
        try:
            with self._lock:
                self._checkpoint()
                if item[0] == "live":
                    self._process_live(item[1], item[2], item[3])
                elif item[0] == "module":
                    self.process_module(item[1], item[2], item[3])
                elif item[0] == "error":
                    self._process_error(item[1], item[2], item[3])
            self.stats["processed"] += 1
        except _Stopped:
            with self._lock:
                self._reset_state()
            log.debug("history recorder stopped; %s batch discarded", item[0])
        except Exception as e:  # noqa: BLE001 - the recorder must never die
            self.stats["errors"] += 1
            self.stats["last_error"] = f"{type(e).__name__}"
            log.warning("history recorder failed on %s: %s", item[0], type(e).__name__, exc_info=True)
        finally:
            self.stats["last_batch_ms"] = round((time.perf_counter() - t0) * 1000, 3)
            self.stats["last_processed_at"] = iso(self.ctx.clock.now())
            try:
                self.ctx.db.close_thread()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.q.task_done()
            except ValueError:
                pass

    # ------------------------------------------------------------------ settings / helpers

    def _setting(self, key, default):
        try:
            return self.ctx.settings.get(key)
        except Exception:  # noqa: BLE001
            return default

    def _event(self, conn, kind, *, at, quality, subject_type, subject_key, summary, data, source, pid=None, proc_created=None,
               pnorm=None, sha=None):
        conn.execute("INSERT INTO hist_event(id, at, at_quality, recorded_at, kind, source, subject_type, subject_key, pid,"
                     " proc_created, path_norm, sha256, summary, data, digest) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (new_id("hev"), at, quality if at else "missing", iso(self.ctx.clock.now()), kind, source, subject_type,
                      subject_key, pid, proc_created, pnorm, sha, clip(summary, 500), dumps(data),
                      digest({"kind": kind, "subject": subject_key, "data": data})))

    def _coverage(self, conn, source, at, at_epoch, *, gap_s=GAP_S, start=None):
        """Extend the source's current coverage interval or open a new one (recording a gap event)."""
        cur = self._cov.get(source)
        if cur is None:
            r = conn.execute("SELECT id, end FROM hist_coverage WHERE source = ? ORDER BY id DESC LIMIT 1", (source,)).fetchone()
            cur = [r[0], epoch_of(r[1]), r[1]] if r else None
        s_at = start or at
        s_epoch = epoch_of(s_at) if start else at_epoch
        if cur and cur[1] is not None and s_epoch - cur[1] <= gap_s:
            if at_epoch >= cur[1]:
                conn.execute("UPDATE hist_coverage SET end = ?, ticks = ticks + 1 WHERE id = ?", (at, cur[0]))
                cur = [cur[0], at_epoch, at]
            else:
                conn.execute("UPDATE hist_coverage SET ticks = ticks + 1 WHERE id = ?", (cur[0],))
        else:
            rid = conn.execute("INSERT INTO hist_coverage(source, start, end, ticks) VALUES (?,?,?,1)", (source, s_at, at)).lastrowid
            if cur and cur[1] is not None and s_epoch > cur[1]:
                self._event(conn, "monitor.gap", at=cur[2], quality="collected", subject_type="monitor", subject_key=source,
                            summary=f"No {source} observations recorded between {cur[2]} and {s_at}",
                            data={"source": source, "from": cur[2], "to": s_at, "seconds": round(s_epoch - cur[1], 3),
                                  "reason": "no snapshot recorded (Sentinel stopped, collector stalled, or snapshots dropped)"},
                            source="sentinel.history")
            cur = [rid, at_epoch, at]
        self._cov[source] = cur

    def known_hash(self, conn, pnorm):
        """SHA-256 already known for a path (scanner-recorded or registered artifact). Never reads the file."""
        if not pnorm:
            return None, None
        hit = self._hash.get(pnorm)
        now = time.monotonic()
        if hit and now - hit[2] < HASH_TTL_S:
            return hit[0], hit[1]
        r = conn.execute("SELECT sha256, source, last_seen FROM hist_file_version WHERE path_norm = ? ORDER BY last_seen DESC LIMIT 1",
                         (pnorm,)).fetchone()
        a = conn.execute("SELECT sha256, last_verified_at FROM artifacts WHERE path_key = ? AND status = 'valid'"
                         " ORDER BY last_verified_at DESC LIMIT 1", (pnorm,)).fetchone()
        best = None
        if r:
            best = (r[0], r[1], r[2])
        if a and (best is None or a[1] > best[2]):
            best = (a[0], "artifact", a[1])
        val = (best[0], best[1], now) if best else (None, None, now)
        if len(self._hash) > STATE_CAP:
            self._hash.clear()
        self._hash[pnorm] = val
        return val[0], val[1]

    def _file_version(self, conn, path, sha, source, at, *, signer=None, sig_status=None):
        pn = path_norm(path)
        if not pn or not sha:
            return
        prev = conn.execute("SELECT sha256, last_seen FROM hist_file_version WHERE path_norm = ? ORDER BY last_seen DESC LIMIT 1",
                            (pn,)).fetchone()
        cur = conn.execute("UPDATE hist_file_version SET last_seen = MAX(last_seen, ?), seen_count = seen_count + 1,"
                           " signer = COALESCE(?, signer), sig_status = COALESCE(?, sig_status) WHERE path_norm = ? AND sha256 = ?",
                           (at, signer, sig_status, pn, sha))
        if cur.rowcount == 0:
            conn.execute("INSERT INTO hist_file_version(path_norm, path, sha256, source, signer, sig_status, first_seen, last_seen)"
                         " VALUES (?,?,?,?,?,?,?,?)", (pn, path, sha, source, signer, sig_status, at, at))
            if prev and prev[0] != sha:
                self._event(conn, "file.hash_changed", at=at, quality="collected", subject_type="file", subject_key=pn,
                            summary=f"File hash changed: {clip(path, 200)}",
                            data={"path": path, "from": prev[0], "to": sha, "previous_last_seen": prev[1], "source": source},
                            source=source, pnorm=pn, sha=sha)
            self._hash.pop(pn, None)
        self._watch_check(conn, at, "file", f"{pn}|{sha}", {"sha256": sha, "path": pn, "signer": signer},
                          f"File {clip(path, 200)}", {"path": path, "sha256": sha, "source": source})

    # ------------------------------------------------------------------ watchlists

    def invalidate_watchlists(self):
        self.watch_version += 1
        self._watch = None

    def _compiled_watch(self, conn):
        if self._watch is None:
            rows = conn.execute("SELECT id, kind, value_norm FROM hist_watchlist WHERE deleted_at IS NULL").fetchall()
            w = {"exact": {}, "host_suffix": []}
            for wid, kind, val in rows:
                if kind == "host" and val.startswith("*."):
                    w["host_suffix"].append((val[1:], wid))
                else:
                    w["exact"].setdefault((kind, val), []).append(wid)
            self._watch = w
        return self._watch

    def _watch_check(self, conn, at, subject_type, subject_key, attrs, summary, data, retroactive=False):
        w = self._compiled_watch(conn)
        if not w["exact"] and not w["host_suffix"]:
            return 0
        hits = []
        for kind, val in attrs.items():
            if val is None or val == "":
                continue
            v = str(val).lower()
            for wid in w["exact"].get((kind, v), []):
                hits.append((wid, kind))
            if kind == "host":
                for suffix, wid in w["host_suffix"]:
                    if v.endswith(suffix) and v != suffix[1:]:
                        hits.append((wid, kind))
        n = 0
        for wid, kind in hits:
            cur = conn.execute("INSERT OR IGNORE INTO hist_watch_hit(id, watchlist_id, at, subject_type, subject_key, summary, data,"
                               " retroactive) VALUES (?,?,?,?,?,?,?,?)",
                               (new_id("whit"), wid, at or iso(self.ctx.clock.now()), subject_type, subject_key, clip(summary, 300),
                                dumps({**data, "matched": kind}), int(retroactive)))
            n += cur.rowcount
        return n

    # ------------------------------------------------------------------ live snapshots

    def _process_live(self, procs, conns, ts):
        if not self._setting("history.recording_enabled", True):
            return
        if isinstance(ts, (int, float)) and ts > 0:
            at, quality, at_e = norm_ts(ts)[0], "collected", float(ts)
        else:
            now = self.ctx.clock.now()
            at, quality, at_e = iso(now), "estimated", now.timestamp()
        throttle = float(self._setting("history.throttle_s", 60))
        db = self.ctx.db
        with db.transaction() as conn:
            self._coverage(conn, "live", at, at_e)
            index = {}
            for p in procs or []:
                if isinstance(p, dict) and isinstance(p.get("pid"), int) and not isinstance(p.get("pid"), bool):
                    key, qual = proc_key(p["pid"], p.get("start"), p.get("name"), p.get("path"))
                    created, _ = norm_ts(p.get("start")) if p.get("start") else (None, None)
                    index[p["pid"]] = (key, qual, created, p)
            keys_now = set()
            for pid, (key, qual, created, p) in index.items():
                self._checkpoint()
                keys_now.add(key)
                self._process_proc(conn, key, qual, created, p, index, at, quality, at_e, throttle)
            for key in self._prev_keys - keys_now:
                self._checkpoint()
                st = self._procs.get(key)
                if not st:
                    continue
                conn.execute("UPDATE hist_process SET last_seen = ?, ended_at = ? WHERE key = ?", (st["last_at"], at, key))
                self._event(conn, "process.ended", at=at, quality="estimated", subject_type="process", subject_key=key,
                            summary=f"{st['name'] or '?'} (PID {st['pid']}) no longer observed",
                            data={"last_seen": st["last_at"], "not_seen_at": at, "between": [st["last_at"], at]},
                            source="sentinel.live", pid=st["pid"], proc_created=st["created"], pnorm=st["pnorm"], sha=st["sha"])
                self._procs.pop(key, None)
            self._prev_keys = keys_now
            for c in conns or []:
                self._checkpoint()
                if isinstance(c, dict):
                    self._process_conn(conn, c, index, at, quality, at_e, throttle)
            if len(self._procs) > STATE_CAP:
                self._procs = {k: v for k, v in self._procs.items() if k in keys_now}
            if len(self._conns) > STATE_CAP:
                self._conns = {k: v for k, v in self._conns.items() if v["last_e"] >= at_e - 3600}

    def _process_proc(self, conn, key, qual, created, p, index, at, quality, at_e, throttle):
        pid, name, path = p["pid"], p.get("name"), p.get("path")
        pn = path_norm(path)
        sig = dict(p["sig"]) if isinstance(p.get("sig"), dict) else {}
        sig["signer"] = sig.get("signer") or None
        flags = norm_flags(p.get("flags"))
        excl_flags = norm_flags(p.get("excludedFlags"))
        excluded = p.get("excluded") if isinstance(p.get("excluded"), dict) else None
        suppressed = norm_flags(p.get("suppressedFlags"))
        level = p.get("level") if isinstance(p.get("level"), int) else level_of(flags)
        sha, sha_src = self.known_hash(conn, pn)
        excl_id = excluded.get("id") if excluded else None
        excl_json = dumps({"exclusion": excluded, "flags": excl_flags}) if excluded else None
        fp = {"level": level, "flags": flags, "excl": excl_id, "suppressed": suppressed, "sig": sig.get("status"),
              "signer": sig.get("signer"), "sha": sha}
        st = self._procs.get(key)
        if st is None:
            row = conn.execute("SELECT level, flags, excluded, suppressed, sig_status, signer, sha256, last_seen FROM hist_process"
                               " WHERE key = ?", (key,)).fetchone()
            if row is None:
                parent_key, certainty = self._parent(conn, p, created, index)
                prev = conn.execute("SELECT key, name, last_seen FROM hist_process WHERE pid = ? AND key <> ? ORDER BY last_seen DESC"
                                    " LIMIT 1", (pid, key)).fetchone()
                conn.execute("INSERT INTO hist_process(key, pid, created, created_utc, identity_quality, name, path, path_norm, ppid,"
                             " parent_key, parent_certainty, sha256, sha256_source, sig_status, signer, level, flags, excluded,"
                             " suppressed, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (key, pid, p.get("start"), created, qual, clip(name, 260), clip(path, 1024), pn, p.get("ppid"),
                              parent_key, certainty, sha, sha_src, sig.get("status"), clip(sig.get("signer"), 300), level,
                              dumps(flags), excl_json, dumps(suppressed), at, at))
                data = {"name": name, "path": path, "created": created, "identity_quality": qual, "ppid": p.get("ppid"),
                        "parent_key": parent_key, "parent_certainty": certainty, "sha256": sha, "sha256_source": sha_src,
                        "signature": {"status": sig.get("status"), "signer": sig.get("signer")}, "level": level,
                        "flags": flags, "excluded": excluded, "excluded_flags": excl_flags, "suppressed_flags": suppressed}
                if prev:
                    data["pid_previously_used_by"] = {"key": prev[0], "name": prev[1], "last_seen": prev[2]}
                summ = f"{name or '?'} (PID {pid}) first observed"
                if prev:
                    summ += " - PID reused (different process)"
                self._event(conn, "process.first_seen", at=at, quality=quality, subject_type="process", subject_key=key,
                            summary=summ, data=data, source="sentinel.live", pid=pid, proc_created=p.get("start"), pnorm=pn, sha=sha)
                self._watch_check(conn, at, "process", key, {"sha256": sha, "path": pn, "name": (name or "").lower(),
                                                             "signer": sig.get("signer")},
                                  f"{name or '?'} (PID {pid})", {"pid": pid, "created": created, "path": path})
                self._procs[key] = {"fp": fp, "last_write_e": at_e, "pending": 0, "pid": pid, "name": name, "created": p.get("start"),
                                    "pnorm": pn, "sha": sha, "last_at": at}
                return
            else:
                old = {"level": row[0], "flags": loads(row[1], []),
                       "excl": ((loads(row[2]) or {}).get("exclusion") or {}).get("id") if row[2] else None, "suppressed": loads(row[3], []),
                       "sig": row[4], "signer": row[5], "sha": row[6]}
                st = {"fp": old, "last_write_e": epoch_of(row[7]) or 0, "pending": 0}
            st.update(pid=pid, name=name, created=p.get("start"), pnorm=pn)
            self._procs[key] = st
        changed = self._changes(conn, key, st["fp"], fp, p, at, quality, pn, sha)
        st["sha"] = sha
        st["pending"] += 1
        if changed:
            conn.execute("UPDATE hist_process SET level = ?, flags = ?, excluded = ?, suppressed = ?, sig_status = ?, signer = ?,"
                         " sha256 = COALESCE(?, sha256), sha256_source = COALESCE(?, sha256_source), last_seen = ?,"
                         " seen_count = seen_count + ?, ended_at = NULL WHERE key = ?",
                         (level, dumps(flags), excl_json, dumps(suppressed), sig.get("status"),
                          clip(sig.get("signer"), 300), sha, sha_src, at, st["pending"], key))
            st["fp"], st["last_write_e"], st["pending"] = fp, at_e, 0
        elif at_e - st["last_write_e"] >= throttle:
            conn.execute("UPDATE hist_process SET last_seen = ?, seen_count = seen_count + ?, ended_at = NULL WHERE key = ?",
                         (at, st["pending"], key))
            st["last_write_e"], st["pending"] = at_e, 0
        st["last_at"] = at

    def _parent(self, conn, p, created, index):
        ppid = p.get("ppid")
        if not isinstance(ppid, int) or ppid <= 0:
            return None, None
        par = index.get(ppid)
        if par:
            pkey, pqual, pcreated, _ = par
            if created and pcreated and pcreated <= created and pqual == "pid_created":
                return pkey, "observed"
            if created and pcreated and pcreated > created:
                return None, "ppid_reused"  # the current holder of the PPID started after the child: not its parent
            return pkey, "inferred"
        if created:
            r = conn.execute("SELECT key FROM hist_process WHERE pid = ? AND identity_quality = 'pid_created' AND created_utc <= ?"
                             " AND last_seen >= ? ORDER BY created_utc DESC LIMIT 1", (ppid, created, created)).fetchone()
            if r:
                return r[0], "inferred"
        return None, "unknown"

    def _changes(self, conn, key, old, new, p, at, quality, pn, sha):
        evs = []
        if old["flags"] != new["flags"] or old["level"] != new["level"]:
            o, n = {tuple(f) for f in old["flags"]}, {tuple(f) for f in new["flags"]}
            evs.append(("process.flags_changed", f"Grading changed: level {old['level']} -> {new['level']}",
                        {"from_level": old["level"], "to_level": new["level"], "added": sorted(map(list, n - o)),
                         "removed": sorted(map(list, o - n))}))
        if old["excl"] != new["excl"]:
            what = ("exclusion no longer applies (removed or expired)" if old["excl"] and not new["excl"]
                    else "exclusion applied" if new["excl"] else "exclusion changed")
            evs.append(("process.exclusion_changed", f"Legacy {what}", {"from": old["excl"], "to": new["excl"],
                                                                      "excluded": p.get("excluded")}))
        if old["suppressed"] != new["suppressed"]:
            evs.append(("process.rule_exception_changed", "Rule-exception suppression changed",
                        {"from": old["suppressed"], "to": new["suppressed"]}))
        if old["sig"] != new["sig"] or old["signer"] != new["signer"]:
            evs.append(("process.signature_changed", f"Signature {old['sig']} -> {new['sig']}",
                        {"from": {"status": old["sig"], "signer": old["signer"]}, "to": {"status": new["sig"], "signer": new["signer"]}}))
        if new["sha"] and old["sha"] != new["sha"]:
            kind = "process.hash_changed" if old["sha"] else "process.hash_learned"
            evs.append((kind, "Known file hash for the image path changed" if old["sha"] else "File hash for the image path became known",
                        {"from": old["sha"], "to": new["sha"],
                         "note": "Hash recorded by a scan or artifact registration for this path; not measured from the running image."}))
        for kind, summary, data in evs:
            self._event(conn, kind, at=at, quality=quality, subject_type="process", subject_key=key,
                        summary=f"{p.get('name') or '?'} (PID {p['pid']}): {summary}", data=data, source="sentinel.live",
                        pid=p["pid"], proc_created=p.get("start"), pnorm=pn, sha=new["sha"])
        return bool(evs)

    def _process_conn(self, conn, c, index, at, quality, at_e, throttle):
        pid = c.get("pid")
        owner = index.get(pid) if isinstance(pid, int) else None
        pk = owner[0] if owner else None
        key = conn_key(pk, pid, c.get("proto"), c.get("la"), c.get("lp"), c.get("ra"), c.get("rp"))
        flags = norm_flags(c.get("flags"))
        excl_flags = norm_flags(c.get("excludedFlags"))
        excluded = c.get("excluded") if isinstance(c.get("excluded"), dict) else None
        fp = {"state": c.get("st"), "flags": norm_flags(c.get("flags")), "excl": excluded.get("id") if excluded else None,
              "host": c.get("host") or None}
        st = self._conns.get(key)
        if st is None:
            row = conn.execute("SELECT state, flags, excluded, host, last_seen FROM hist_conn WHERE key = ?", (key,)).fetchone()
            if row is None:
                conn.execute("INSERT INTO hist_conn(key, proc_key, pid, proto, la, lp, ra, rp, host, state, public, level, flags, excluded,"
                             " first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (key, pk, pid, c.get("proto"), c.get("la"), c.get("lp"), c.get("ra"), c.get("rp"), clip(c.get("host"), 255),
                              c.get("st"), int(bool(c.get("public"))), c.get("level"), dumps(flags),
                              dumps({"exclusion": excluded, "flags": excl_flags}) if excluded else None,
                              at, at))
                label = f"{c.get('name') or '?'} {c.get('proto')} {c.get('la')}:{c.get('lp')} -> {c.get('ra') or '*'}:{c.get('rp')}"
                self._event(conn, "connection.first_seen", at=at, quality=quality, subject_type="connection", subject_key=key,
                            summary=f"Connection first observed: {label} ({c.get('st')})",
                            data={"proc_key": pk, "owner_known": bool(owner), "proto": c.get("proto"), "la": c.get("la"), "lp": c.get("lp"),
                                  "ra": c.get("ra"), "rp": c.get("rp"), "host": c.get("host") or None, "state": c.get("st"),
                                  "public": bool(c.get("public")), "flags": fp["flags"], "excluded": excluded},
                            source="sentinel.live", pid=pid if isinstance(pid, int) else None,
                            proc_created=owner[3].get("start") if owner else None)
                self._watch_check(conn, at, "connection", key, {"ip": (c.get("ra") or "").lower(), "host": (c.get("host") or "").lower(),
                                                                "port": c.get("rp") if c.get("st") != "Listen" else c.get("lp")},
                                  label, {"pid": pid, "proc_key": pk, "ra": c.get("ra"), "rp": c.get("rp"), "host": c.get("host")})
                self._conns[key] = {"fp": fp, "last_write_e": at_e, "last_e": at_e}
                return
            st = {"fp": {"state": row[0], "flags": loads(row[1], []),
                         "excl": ((loads(row[2]) or {}).get("exclusion") or {}).get("id") if row[2] else None,
                         "host": row[3]}, "last_write_e": epoch_of(row[4]) or 0, "last_e": at_e}
            self._conns[key] = st
        st["last_e"] = at_e
        old = st["fp"]
        changes = {}
        if old["state"] != fp["state"]:
            changes["state"] = [old["state"], fp["state"]]
        if old["flags"] != fp["flags"]:
            changes["flags"] = [old["flags"], fp["flags"]]
        if old["excl"] != fp["excl"]:
            changes["exclusion"] = [old["excl"], fp["excl"]]
        if fp["host"] and old["host"] != fp["host"]:
            changes["host"] = [old["host"], fp["host"]]
        if changes:
            self._event(conn, "connection.changed", at=at, quality=quality, subject_type="connection", subject_key=key,
                        summary=f"Connection changed ({', '.join(sorted(changes))}): {c.get('ra') or '*'}:{c.get('rp')}",
                        data={"changes": changes, "proc_key": pk}, source="sentinel.live",
                        pid=pid if isinstance(pid, int) else None, proc_created=owner[3].get("start") if owner else None)
            conn.execute("UPDATE hist_conn SET state = ?, flags = ?, excluded = ?, host = COALESCE(?, host), level = ?, last_seen = ?,"
                         " seen_count = seen_count + 1 WHERE key = ?",
                         (c.get("st"), dumps(flags), dumps({"exclusion": excluded, "flags": excl_flags}) if excluded else None,
                          clip(c.get("host"), 255) or None,
                          c.get("level"), at, key))
            st["fp"], st["last_write_e"] = fp, at_e
            if "host" in changes:
                self._watch_check(conn, at, "connection", key, {"host": (fp["host"] or "").lower()}, f"{fp['host']}",
                                  {"pid": pid, "proc_key": pk, "ra": c.get("ra"), "host": fp["host"]})
        elif at_e - st["last_write_e"] >= throttle:
            conn.execute("UPDATE hist_conn SET last_seen = ?, seen_count = seen_count + 1 WHERE key = ?", (at, key))
            st["last_write_e"] = at_e

    def _process_error(self, source, message, ts):
        at = norm_ts(ts)[0]
        with self.ctx.db.transaction() as conn:
            row = conn.execute("SELECT id FROM hist_coverage WHERE source = ? ORDER BY id DESC LIMIT 1", (source,)).fetchone()
            if row:
                conn.execute("UPDATE hist_coverage SET errors = errors + 1, last_error = ? WHERE id = ?", (message, row[0]))
            else:
                conn.execute("INSERT INTO hist_coverage(source, start, end, ticks, errors, last_error) VALUES (?,?,?,0,1,?)",
                             (source, at, at, message))
                self._cov.pop(source, None)
            last = self._last_error_event.get(source, 0)
            if ts - last >= ERROR_EVENT_EVERY_S:
                self._last_error_event[source] = ts
                self._event(conn, "monitor.error", at=at, quality="collected", subject_type="monitor", subject_key=source,
                            summary=f"{source} collector reported an error", data={"source": source, "error": message},
                            source="sentinel.history")

    # ------------------------------------------------------------------ scan results

    def process_module(self, mid, result, source="hook"):
        """Record one finished module result (idempotent: the same result is recorded once)."""
        if not isinstance(result, dict) or result.get("status") not in ("done", "error"):
            return None
        finished, fnote = norm_ts(result.get("finished"))
        started, _ = norm_ts(result.get("started"))
        items, truncated = extract_items(mid, result) if result.get("status") == "done" else ([], False)
        flags = [f for f in result.get("flags") or [] if isinstance(f, dict)]
        counts = {k: sum(1 for f in flags if f.get("sev") == k) for k in ("high", "med", "low", "info")}
        dig = digest({"module": mid, "status": result.get("status"), "finished": result.get("finished"), "error": result.get("error"),
                      "items": [[i["key"], digest(i["data"]), i["flags"]] for i in items], "flags": counts})
        now = iso(self.ctx.clock.now())
        at = finished or now
        scan_id = new_id("hscan")
        with self.ctx.db.transaction() as conn:
            cur = conn.execute("INSERT OR IGNORE INTO hist_scan(id, module, status, started, finished, finished_raw, error, ran_elevated,"
                               " flag_counts, item_count, items_truncated, digest, source, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (scan_id, mid, result.get("status"), started, finished, clip(result.get("finished"), 64),
                                clip(result.get("error"), 500), None if result.get("ranElevated", result.get("elevated")) is None
                                else int(bool(result.get("ranElevated", result.get("elevated")))), dumps(counts), len(items),
                                int(truncated), dig, source, now))
            if cur.rowcount == 0:
                return None
            if started and finished:
                self._coverage(conn, f"module:{mid}", finished, epoch_of(finished), gap_s=float("inf"), start=started)
            ok = result.get("status") == "done"
            self._event(conn, "scan.completed" if ok else "scan.failed", at=finished, quality="observed" if fnote is None else "collected",
                        subject_type="scan", subject_key=f"module:{mid}",
                        summary=f"Scan {mid} {'completed' if ok else 'failed'}: {len(items)} item(s), "
                                f"{counts['high']} high / {counts['med']} med / {counts['low']} low",
                        data={"module": mid, "scan_id": scan_id, "status": result.get("status"), "started": started, "finished": finished,
                              "timestamp_note": fnote, "error": clip(result.get("error"), 500), "items": len(items),
                              "items_truncated": truncated, "flag_counts": counts}, source=f"sentinel.module:{mid}")
            if not ok:
                return scan_id
            had_prior = conn.execute("SELECT COUNT(*) FROM hist_scan WHERE module = ? AND id <> ? AND status = 'done'",
                                     (mid, scan_id)).fetchone()[0] > 0
            budget = [MAX_EVENTS_PER_SCAN]
            suppressed = {"added": 0, "changed": 0, "removed": 0}

            def ev(kind, item_key, summary, data, pn=None, sha=None):
                if budget[0] <= 0:
                    suppressed[kind.split(".")[1]] += 1
                    return
                budget[0] -= 1
                self._event(conn, kind, at=at, quality="collected", subject_type="item", subject_key=f"{mid}|{item_key}",
                            summary=summary, data=data, source=f"sentinel.module:{mid}", pnorm=pn, sha=sha)

            keys = set()
            for it in items:
                self._checkpoint()
                keys.add(it["key"])
                idig = digest({"data": it["data"], "flags": it["flags"]})
                pn = path_norm(it["path"])
                row = conn.execute("SELECT digest, data, flags FROM hist_item WHERE module = ? AND key = ?", (mid, it["key"])).fetchone()
                if row is None:
                    conn.execute("INSERT INTO hist_item(module, key, category, data, digest, path_norm, sha256, signer, level, flags,"
                                 " first_seen, last_seen, last_scan_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                 (mid, it["key"], it["category"], dumps(it["data"]), idig, pn, it["sha256"], clip(it["signer"], 300),
                                  it["level"], dumps(it["flags"]), at, at, scan_id))
                    if had_prior:
                        ev("item.added", it["key"], f"{mid}: new {it['category']} entry {clip(it['key'], 160)}",
                           {"category": it["category"], "key": it["key"], "data": it["data"], "flags": it["flags"]}, pn, it["sha256"])
                else:
                    if row[0] != idig:
                        old = loads(row[1], {})
                        fields = sorted(k for k in set(old) | set(it["data"]) if old.get(k) != it["data"].get(k))
                        ev("item.changed", it["key"], f"{mid}: {it['category']} entry changed ({', '.join(fields[:6]) or 'flags'})",
                           {"category": it["category"], "key": it["key"], "fields": fields,
                            "before": {k: old.get(k) for k in fields}, "after": {k: it["data"].get(k) for k in fields},
                            "flags_before": loads(row[2], []), "flags_after": it["flags"]}, pn, it["sha256"])
                    conn.execute("UPDATE hist_item SET category = ?, data = ?, digest = ?, path_norm = ?, sha256 = ?, signer = ?,"
                                 " level = ?, flags = ?, last_seen = ?, last_scan_id = ? WHERE module = ? AND key = ?",
                                 (it["category"], dumps(it["data"]), idig, pn, it["sha256"], clip(it["signer"], 300), it["level"],
                                  dumps(it["flags"]), at, scan_id, mid, it["key"]))
                if it["sha256"] and it["path"]:
                    self._file_version(conn, it["path"], it["sha256"], f"sentinel.module:{mid}", at, signer=it["signer"])
                if it["level"] >= 0 or it["sha256"] or it["signer"]:
                    self._watch_check(conn, at, "item", f"{mid}|{it['key']}", {"sha256": it["sha256"], "path": pn,
                                                                                "signer": it["signer"]},
                                      f"{mid}: {clip(it['key'], 160)}", {"module": mid, "key": it["key"]})
            if not truncated:
                gone = conn.execute("SELECT key, category, data FROM hist_item WHERE module = ? AND (last_scan_id IS NULL OR last_scan_id <> ?)"
                                    " AND last_seen <= ?", (mid, scan_id, at)).fetchall()
                for key, category, data in gone:
                    self._checkpoint()
                    if key in keys:
                        continue
                    ev("item.removed", key, f"{mid}: {category} entry no longer reported: {clip(key, 160)}",
                       {"category": category, "key": key, "data": loads(data, {})})
                    conn.execute("UPDATE hist_item SET last_scan_id = ? WHERE module = ? AND key = ?", ("removed:" + scan_id, mid, key))
            if any(suppressed.values()):
                self._event(conn, "scan.events_capped", at=at, quality="collected", subject_type="scan", subject_key=f"module:{mid}",
                            summary=f"{sum(suppressed.values())} further item event(s) for {mid} were not recorded individually",
                            data={"module": mid, "scan_id": scan_id, "not_recorded": suppressed, "cap": MAX_EVENTS_PER_SCAN},
                            source="sentinel.history")
        return scan_id

    def sync_modules(self):
        """Lazy path: record any finished module result not recorded yet (reads ``ctx.legacy.module_raw``). Local only."""
        recorded = 0
        try:
            mids = self.ctx.legacy.module_ids()
        except Exception:  # noqa: BLE001 - legacy not attached
            return 0
        for mid in mids:
            try:
                raw = self.ctx.legacy.module_raw(mid)
            except Exception:  # noqa: BLE001
                continue
            if not raw or raw.get("status") not in ("done", "error"):
                continue
            fin = norm_ts(raw.get("finished"))[0]
            if fin and self.ctx.db.scalar("SELECT 1 FROM hist_scan WHERE module = ? AND finished = ? AND status = ?",
                                          (mid, fin, raw.get("status"))):
                continue
            with self._lock:
                if self.process_module(mid, raw, "module_raw"):
                    recorded += 1
        return recorded

    def retro_watch(self, wid, kind, value_norm, *, window_days=30, cap=1000):
        """Match a new watchlist entry against already-recorded observations (marked ``retroactive``)."""
        since = iso(datetime.fromtimestamp(self.ctx.clock.now().timestamp() - window_days * 86400, timezone.utc))
        with self._lock, self.ctx.db.transaction() as conn:
            self._watch = None
            n = 0
            if kind in ("sha256", "path", "name", "signer"):
                col = {"sha256": "sha256", "path": "path_norm", "name": "lower(name)", "signer": "lower(signer)"}[kind]
                for key, pid, name, path, created, last in conn.execute(
                        f"SELECT key, pid, name, path, created_utc, last_seen FROM hist_process WHERE {col} = ? AND last_seen >= ?"
                        " ORDER BY last_seen DESC LIMIT ?", (value_norm, since, cap)).fetchall():
                    n += self._watch_check(conn, last, "process", key, {kind: value_norm}, f"{name or '?'} (PID {pid})",
                                           {"pid": pid, "created": created, "path": path}, retroactive=True)
                if kind != "name":
                    icol = {"sha256": "sha256", "path": "path_norm", "signer": "lower(signer)"}[kind]
                    for mod, key, last in conn.execute(f"SELECT module, key, last_seen FROM hist_item WHERE {icol} = ? AND last_seen >= ?"
                                                       " LIMIT ?", (value_norm, since, cap)).fetchall():
                        n += self._watch_check(conn, last, "item", f"{mod}|{key}", {kind: value_norm}, f"{mod}: {clip(key, 160)}",
                                               {"module": mod, "key": key}, retroactive=True)
            else:
                col = {"ip": "lower(ra)", "host": "lower(host)", "port": "rp"}[kind]
                if kind == "host" and value_norm.startswith("*."):
                    where, arg = "lower(host) LIKE ? ESCAPE '\\'", "%" + value_norm[1:].replace("%", "\\%").replace("_", "\\_")
                else:
                    where, arg = f"{col} = ?", int(value_norm) if kind == "port" else value_norm
                for key, pk, pid, ra, rp, host, last in conn.execute(
                        f"SELECT key, proc_key, pid, ra, rp, host, last_seen FROM hist_conn WHERE {where} AND last_seen >= ? LIMIT ?",
                        (arg, since, cap)).fetchall():
                    n += self._watch_check(conn, last, "connection", key, {"ip": (ra or "").lower(), "host": (host or "").lower(),
                                                                           "port": rp},
                                           f"{ra}:{rp} {host or ''}".strip(), {"pid": pid, "proc_key": pk, "ra": ra, "rp": rp,
                                                                              "host": host}, retroactive=True)
            return n


def dump_stats(rec):
    s = dict(rec.stats)
    s["queue_size"] = rec.q.qsize()
    s["worker_alive"] = rec.alive
    s["min_interval_s"] = rec.min_interval_s
    return json.loads(json.dumps(s))
