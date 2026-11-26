"""Bounded background jobs: separate light/heavy worker pools with bounded queues, stages, nullable progress,
cooperative cancellation, per-job timeouts, partial results, sequenced events and restart reconciliation.

Jobs never resume automatically: on startup every non-terminal job becomes ``interrupted``.
"""
import logging
import queue
import threading
from dataclasses import dataclass
from typing import Callable, Optional

from .db import is_lock_error
from .errors import ApiError, NotFound, QueueFull
from .schema import check_schema, ensure
from .util import SCHEMA_VERSION, dumps, iso, loads, new_id

log = logging.getLogger("sentinel.jobs")

STATES = ("queued", "preflight", "awaiting_approval", "running", "cancel_requested",
          "cancelled", "partial", "completed", "failed", "interrupted", "blocked")
TERMINAL = frozenset({"cancelled", "partial", "completed", "failed", "interrupted", "blocked"})
ACTIVE = ("queued", "preflight", "awaiting_approval", "running", "cancel_requested")
RUNNING = ("preflight", "running", "cancel_requested")
BLOCKING_CODES = {"feature_unavailable", "approval_required", "approval_invalid", "budget_exceeded", "outbound_blocked", "artifact_changed"}
REAP_INTERVAL_S = 2.0  # retry period for a terminal state that could not be persisted (database locked)
POOLS = ("light", "heavy")


class JobCancelled(Exception):
    """Raised by ``JobContext.check()`` after the user requested cancellation."""


class JobTimeout(Exception):
    """Raised by ``JobContext.check()`` after the job's timeout elapsed."""


class JobBlocked(Exception):
    """Raise from a job to end it in state ``blocked`` (policy/feature gate, not a crash)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


@dataclass
class JobType:
    name: str
    run: Callable  # run(job: JobContext) -> dict | None (the job result)
    pool: str = "light"
    timeout_s: float = 300.0
    params_schema: Optional[dict] = None
    preflight: Optional[Callable] = None  # preflight(job) -> None; raise JobBlocked to block
    estimate: Optional[Callable] = None  # estimate(params) -> dict | None, returned with the 202 response
    description: str = ""


class JobContext:
    """Handle passed to a running job. All methods are thread-safe and cheap enough to call often."""

    def __init__(self, manager, job_id, job_type, params):
        self._m, self.job_id, self.type, self.params = manager, job_id, job_type, params
        self.app = manager.app
        self._partial_marked = None
        self._refs = []

    @property
    def cancelled(self):
        return self.job_id in self._m._cancel

    @property
    def timed_out(self):
        return self.job_id in self._m._timed_out

    def check(self):
        """Cooperative cancellation point: raise JobTimeout/JobCancelled when the job must stop."""
        if self.timed_out:
            raise JobTimeout()
        if self.cancelled:
            raise JobCancelled()

    def stage(self, name, progress=None, message=None):
        """Enter a named stage. ``progress`` is None (unknown) or a measured fraction 0..1 - never a guess."""
        self._m._update_progress(self.job_id, stage=name, progress=progress, message=message, event="stage")

    def progress(self, value, message=None):
        self._m._update_progress(self.job_id, progress=value, message=message, event="progress")

    def log(self, message, **data):
        msg = str(message)[:2000]
        if self._m.redactor:
            msg = self._m.redactor.text(msg)[0]
        self._m._event_only(self.job_id, "log", {"message": msg, **data})

    def partial(self, data):
        """Persist partial results now; they survive cancel/timeout/failure (``job.partial``)."""
        self._m._set_partial(self.job_id, data)

    def mark_partial(self, reason):
        """Finish as ``partial`` instead of ``completed`` even if run() returns normally."""
        self._partial_marked = str(reason)[:500]

    def add_result_ref(self, kind, ref_id):
        self._refs.append({"kind": kind, "id": ref_id})
        self._m._set_refs(self.job_id, self._refs)


class JobManager:
    def __init__(self, db, clock, audit, *, light_workers=2, heavy_workers=1, light_queue=32, heavy_queue=4,
                 redactor=None, app=None):
        self.db, self.clock, self.audit, self.redactor, self.app = db, clock, audit, redactor, app
        self._types = {}
        self._workers = {"light": light_workers, "heavy": heavy_workers}
        self._queues = {"light": queue.Queue(light_queue), "heavy": queue.Queue(heavy_queue)}
        self._cancel, self._timed_out = set(), set()
        self._running = {}
        self._timers = {}
        self._reapers = {}  # job id -> Timer retrying a terminal state the database refused (locked)
        self._cond = threading.Condition()
        self._gen = 0
        self._submit_lock = threading.Lock()
        self._stopping = threading.Event()
        self._threads = []

    # -- registry

    def register(self, job_type):
        if job_type.pool not in POOLS:
            raise ValueError(f"unknown pool {job_type.pool!r}")
        if job_type.name in self._types:
            raise ValueError(f"job type {job_type.name!r} already registered")
        if job_type.params_schema is not None:
            check_schema(job_type.params_schema)
        self._types[job_type.name] = job_type

    def types(self):
        return [{"name": t.name, "pool": t.pool, "timeout_s": t.timeout_s, "description": t.description}
                for t in sorted(self._types.values(), key=lambda t: t.name)]

    # -- lifecycle

    def start(self):
        for pool in POOLS:
            for i in range(self._workers[pool]):
                t = threading.Thread(target=self._worker, args=(pool,), name=f"sentinel-job-{pool}-{i}", daemon=True)
                t.start()
                self._threads.append(t)

    def shutdown(self, timeout=5.0):
        """Stop workers. Running jobs are asked to cancel; anything still unfinished is reconciled next start."""
        self._stopping.set()
        self._cancel.update(self._running)
        for pool in POOLS:
            for _ in range(self._workers[pool]):
                try:
                    self._queues[pool].put_nowait(None)  # wake an idle worker; a full queue wakes them anyway
                except queue.Full:
                    break
        for t in self._threads:
            t.join(timeout / max(len(self._threads), 1))
        for timer in list(self._timers.values()):
            timer.cancel()
        for timer in list(self._reapers.values()):
            timer.cancel()  # unfinished jobs are reconciled to interrupted on the next start

    def reconcile(self):
        """Startup: every non-terminal job becomes ``interrupted``. Nothing is resumed or re-queued."""
        rows = self.db.query(f"SELECT id, state FROM jobs WHERE state IN ({','.join('?' * len(ACTIVE))})", ACTIVE)
        err = {"code": "interrupted", "message": "Sentinel restarted before this job finished; it was not resumed."}
        done = []
        for r in rows:
            with self.db.transaction() as conn:
                now = iso(self.clock.now())
                n = conn.execute("UPDATE jobs SET state='interrupted', error=?, finished_at=?, updated_at=? WHERE id=? AND state=?",
                                 (dumps(err), now, now, r["id"], r["state"])).rowcount
                if n:
                    self._event(conn, r["id"], "state", {"state": "interrupted", "previous": r["state"]})
                    done.append(r["id"])
        for jid in done:
            self.audit.record("job", "job.interrupted", target=jid, details={"reason": "restart"})
        self._notify()
        return done

    # -- public API

    def submit(self, type_name, params=None, *, investigation_id=None, timeout_s=None, actor="user", request_id=None):
        """Queue a job; returns ``(job, estimate)``. Raises queue_full (429) when the pool's queue is full."""
        jt = self._types.get(type_name)
        if jt is None:
            raise NotFound(f"job type {type_name}")
        params = params or {}
        if jt.params_schema is not None:
            ensure(params, jt.params_schema, "invalid job params")
        timeout = float(timeout_s or jt.timeout_s)
        if self._stopping.is_set():
            raise ApiError("feature_unavailable", "job manager is shutting down")
        estimate = jt.estimate(params) if jt.estimate else None
        jid = new_id("job")
        with self._submit_lock:
            q = self._queues[jt.pool]
            if q.full():
                raise QueueFull(jt.pool)
            now = iso(self.clock.now())
            with self.db.transaction() as conn:
                conn.execute("INSERT INTO jobs(id, schema_version, type, pool, state, stage, progress, params, result, partial,"
                             " result_refs, error, investigation_id, timeout_s, created_at, updated_at)"
                             " VALUES (?,?,?,?,?,NULL,NULL,?,NULL,NULL,'[]',NULL,?,?,?,?)",
                             (jid, SCHEMA_VERSION, jt.name, jt.pool, "queued", dumps(params), investigation_id, timeout, now, now))
                self._event(conn, jid, "state", {"state": "queued"})
            q.put_nowait(jid)
        self.audit.record("job", "job.submit", actor=actor, target=jid, request_id=request_id, details={"type": jt.name, "pool": jt.pool})
        self._notify()
        return self.get(jid), estimate

    def get(self, job_id, *, include_result=True):
        r = self.db.query_one("SELECT * FROM jobs WHERE id = ?", (job_id,))
        if not r:
            raise NotFound("job")
        return self._out(r, include_result)

    def list(self, *, state=None, type=None, investigation_id=None, limit=50, offset=0):
        where, params = [], []
        for col, val in (("state", state), ("type", type), ("investigation_id", investigation_id)):
            if val is not None:
                where.append(f"{col} = ?")
                params.append(val)
        w = (" WHERE " + " AND ".join(where)) if where else ""
        total = self.db.scalar(f"SELECT COUNT(*) FROM jobs{w}", params)
        rows = self.db.query(f"SELECT * FROM jobs{w} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._out(r, False) for r in rows], total

    def events(self, job_id, *, after=0, limit=200):
        self.get(job_id, include_result=False)
        rows = self.db.query("SELECT seq, at, type, data FROM job_events WHERE job_id = ? AND seq > ? ORDER BY seq LIMIT ?",
                             (job_id, after, limit))
        return [{"seq": r["seq"], "at": r["at"], "type": r["type"], "data": loads(r["data"], {})} for r in rows]

    def wait_events(self, job_id, *, after=0, timeout=15.0):
        """Block until events newer than ``after`` exist or ``timeout`` elapses; returns them (maybe [])."""
        import time as _t
        deadline = _t.monotonic() + timeout
        while True:
            with self._cond:
                gen = self._gen
            evs = self.events(job_id, after=after)
            left = deadline - _t.monotonic()
            if evs or left <= 0:
                return evs
            with self._cond:
                if self._gen == gen:
                    self._cond.wait(left)

    def wait(self, job_id, timeout=10.0):
        """Block until the job is terminal (or timeout); returns the job."""
        import time as _t
        deadline = _t.monotonic() + timeout
        while True:
            with self._cond:
                gen = self._gen
            job = self.get(job_id)
            left = deadline - _t.monotonic()
            if job["state"] in TERMINAL or left <= 0:
                return job
            with self._cond:
                if self._gen == gen:
                    self._cond.wait(min(left, 0.5))

    def cancel(self, job_id, *, actor="user", request_id=None):
        """queued/awaiting_approval -> cancelled at once; preflight/running -> cancel_requested (cooperative)."""
        job = self.get(job_id, include_result=False)
        if job["state"] in TERMINAL:
            raise ApiError("conflict", f"job is already {job['state']}", details={"state": job["state"]})
        now = iso(self.clock.now())
        with self.db.transaction() as conn:
            n = conn.execute("UPDATE jobs SET state='cancelled', finished_at=?, updated_at=?, error=? WHERE id=? AND state IN ('queued','awaiting_approval')",
                             (now, now, dumps({"code": "cancelled", "message": "Cancelled before it started."}), job_id)).rowcount
            if n:
                self._event(conn, job_id, "state", {"state": "cancelled"})
            else:
                n = conn.execute("UPDATE jobs SET state='cancel_requested', updated_at=? WHERE id=? AND state IN ('preflight','running')",
                                 (now, job_id)).rowcount
                if n:
                    self._event(conn, job_id, "state", {"state": "cancel_requested"})
        self._cancel.add(job_id)
        self.audit.record("job", "job.cancel", actor=actor, target=job_id, request_id=request_id)
        self._notify()
        return self.get(job_id, include_result=False)

    def stats(self):
        return {p: {"workers": self._workers[p], "queued": self._queues[p].qsize(), "queue_capacity": self._queues[p].maxsize,
                    "running": sum(1 for c in self._running.values() if c.type.pool == p)} for p in POOLS}

    # -- worker

    def _worker(self, pool):
        q = self._queues[pool]
        while not self._stopping.is_set():
            jid = q.get()
            try:
                if jid is None or self._stopping.is_set():
                    break
                self._execute(jid)
            except Exception:  # noqa: BLE001 - a worker must survive any job
                log.exception("job worker error")
            finally:
                self.db.close_thread()

    def _transition(self, job_id, frm, to, **fields):
        def tx():
            now = iso(self.clock.now())
            sets = ["state = ?", "updated_at = ?"] + [f"{k} = ?" for k in fields]
            with self.db.transaction() as conn:
                n = conn.execute(f"UPDATE jobs SET {', '.join(sets)} WHERE id = ? AND state IN ({','.join('?' * len(frm))})",
                                 [to, now, *fields.values(), job_id, *frm]).rowcount
                if n:
                    self._event(conn, job_id, "state", {"state": to})
            return n
        n = self.db.retry_locked(tx, stop=self._stopping)
        self._notify()
        return bool(n)

    def _execute(self, jid):
        row = self.db.query_one("SELECT * FROM jobs WHERE id = ?", (jid,))
        if not row or row["state"] != "queued":
            return
        jt = self._types.get(row["type"])
        if jt is None:
            self._settle(jid, "failed", error={"code": "internal", "message": "job type is no longer registered"})
            return
        jc = JobContext(self, jid, jt, loads(row["params"], {}))
        first = "preflight" if jt.preflight else "running"
        try:
            started = self._transition(jid, ("queued",), first, started_at=iso(self.clock.now()))
        except Exception as e:  # noqa: BLE001 - the job must still reach a terminal state
            log.warning("job %s could not start: %s", jid, type(e).__name__)
            self._settle(jid, "failed", error={"code": "internal", "message": "The job could not be started (database busy)."})
            return
        if not started:
            return
        self._running[jid] = jc
        timer = threading.Timer(row["timeout_s"], self._on_timeout, (jid,))
        timer.daemon = True
        self._timers[jid] = timer
        timer.start()
        outcome = None
        try:
            try:
                if jt.preflight:
                    jt.preflight(jc)
                    jc.check()
                    if not self._transition(jid, ("preflight",), "running"):
                        jc.check()
                result = jt.run(jc)
                if jc._partial_marked:
                    outcome = ("partial", result, {"code": "partial", "message": jc._partial_marked})
                else:
                    outcome = ("completed", result, None)
            except JobCancelled:
                outcome = ("cancelled", None, {"code": "cancelled", "message": "Cancelled by user."})
            except JobTimeout:
                outcome = None  # _on_timeout finishes the job
            except JobBlocked as e:
                outcome = ("blocked", None, {"code": e.code, "message": e.message})
            except ApiError as e:
                outcome = ("blocked" if e.code in BLOCKING_CODES else "failed", None, e.to_dict())
            except Exception as e:  # noqa: BLE001 - _finish redacts the message
                outcome = ("failed", None, {"code": "internal", "message": f"{type(e).__name__}: {e}"})
            finally:
                self._running.pop(jid, None)
            # The timeout timer stays armed until the outcome is persisted (or handed to a reaper by _settle).
            if outcome:
                state, result, error = outcome
                if jc.timed_out or self._settle(jid, state, result=result, error=error) is False:
                    self._event_only(jid, "late_result_discarded", {"state": state})
        finally:
            timer.cancel()
            self._timers.pop(jid, None)
            self._cancel.discard(jid)
            self._timed_out.discard(jid)

    def _on_timeout(self, jid):
        try:
            if jid not in self._timers:  # the job's outcome was already persisted
                return
            self._timed_out.add(jid)
            self._cancel.add(jid)
            has_partial = self.db.retry_locked(self.db.scalar, "SELECT partial IS NOT NULL FROM jobs WHERE id = ?", (jid,),
                                               stop=self._stopping)
            self._settle(jid, "partial" if has_partial else "failed",
                         error={"code": "timeout", "message": "Job exceeded its time limit."})
        except Exception:  # noqa: BLE001 - timer thread
            log.exception("job %s timeout handling failed", jid)
        finally:
            self.db.close_thread()

    def _settle(self, jid, state, *, result=None, error=None):
        """Persist a terminal state. Returns True (persisted), False (job was already terminal) or None (the database
        stayed locked past the retry budget: a reaper timer keeps retrying until it lands or the manager stops; an
        unfinished job is reconciled to ``interrupted`` on the next start)."""
        try:
            return self._finish(jid, state, result=result, error=error)
        except Exception as e:  # noqa: BLE001
            if not is_lock_error(e):
                log.warning("job %s: terminal state %s could not be stored (%s)", jid, state, type(e).__name__)
                state, result = "failed", None
                error = {"code": "internal", "message": "The job result could not be stored."}
                try:
                    return self._finish(jid, state, error=error)
                except Exception as e2:  # noqa: BLE001
                    if not is_lock_error(e2):
                        log.exception("job %s could not be finished", jid)
                        return None
            self._reap_later(jid, state, result, error)
            return None

    def _reap_later(self, jid, state, result, error):
        if self._stopping.is_set():
            return
        log.warning("job %s: database busy; terminal state %s deferred", jid, state)
        t = threading.Timer(REAP_INTERVAL_S, self._reap, (jid, state, result, error))
        t.daemon = True
        self._reapers[jid] = t
        t.start()

    def _reap(self, jid, state, result, error):
        try:
            self._reapers.pop(jid, None)
            self._settle(jid, state, result=result, error=error)  # re-arms itself while the database stays locked
        except Exception:  # noqa: BLE001 - timer thread
            log.exception("job %s reaper failed", jid)
        finally:
            self.db.close_thread()

    def _safe_error(self, error):
        """job.error is returned by the API and stored: never raw secrets (Bearer tokens, keys, paths, identities)."""
        if not error:
            return error
        out = dict(error)
        msg = out.get("message")
        if isinstance(msg, str):
            out["message"] = (self.redactor.text(msg[:4000])[0] if self.redactor else msg)[:500]
        if out.get("details") and self.redactor:
            out["details"] = self.redactor.redact(out["details"])[0]
        return out

    def _finish(self, jid, state, *, result=None, error=None):
        """Persist a terminal state (retrying while the database is locked); raises after the retry budget."""
        error = self._safe_error(error)
        res = dumps(result) if result is not None else None
        err = dumps(error) if error else None

        def tx():
            now = iso(self.clock.now())
            with self.db.transaction() as conn:
                n = conn.execute("UPDATE jobs SET state=?, result=?, error=?, finished_at=?, updated_at=? WHERE id=? AND state IN "
                                 "('queued','preflight','running','cancel_requested')", (state, res, err, now, now, jid)).rowcount
                if n:
                    self._event(conn, jid, "state", {"state": state, **({"error": error} if error else {})})
            return n
        n = self.db.retry_locked(tx, stop=self._stopping)
        if n:
            try:
                self.db.retry_locked(self.audit.record, "job", f"job.{state}", target=jid,
                                     outcome="ok" if state == "completed" else state,
                                     details={"error_code": (error or {}).get("code")}, stop=self._stopping)
            except Exception as e:  # noqa: BLE001 - the state is persisted; a lost audit line must not undo it
                log.warning("job %s: audit record failed (%s)", jid, type(e).__name__)
        self._notify()
        return bool(n)

    # -- persistence helpers

    def _event(self, conn, job_id, type_, data):
        seq = conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM job_events WHERE job_id = ?", (job_id,)).fetchone()[0]
        conn.execute("INSERT INTO job_events(job_id, seq, at, type, data) VALUES (?,?,?,?,?)",
                     (job_id, seq, iso(self.clock.now()), type_, dumps(data)))
        return seq

    def _event_only(self, job_id, type_, data):
        def tx():
            with self.db.transaction() as conn:
                self._event(conn, job_id, type_, data)
        self.db.retry_locked(tx, stop=self._stopping)
        self._notify()

    def _update_progress(self, job_id, *, stage=None, progress=None, message=None, event):
        if progress is not None and not (isinstance(progress, (int, float)) and not isinstance(progress, bool) and 0 <= progress <= 1):
            raise ValueError("progress must be None or a measured fraction between 0 and 1")

        def tx():
            now = iso(self.clock.now())
            with self.db.transaction() as conn:
                if stage is not None:
                    conn.execute("UPDATE jobs SET stage=?, progress=?, updated_at=? WHERE id=?", (stage, progress, now, job_id))
                else:
                    conn.execute("UPDATE jobs SET progress=?, updated_at=? WHERE id=?", (progress, now, job_id))
                data = {"progress": progress}
                if stage is not None:
                    data["stage"] = stage
                if message:
                    data["message"] = str(message)[:500]
                self._event(conn, job_id, event, data)
        self.db.retry_locked(tx, stop=self._stopping)
        self._notify()

    def _set_partial(self, job_id, data):
        def tx():
            with self.db.transaction() as conn:
                conn.execute("UPDATE jobs SET partial=?, updated_at=? WHERE id=?", (dumps(data), iso(self.clock.now()), job_id))
                self._event(conn, job_id, "partial", {"keys": sorted(data)[:50] if isinstance(data, dict) else None})
        self.db.retry_locked(tx, stop=self._stopping)
        self._notify()

    def _set_refs(self, job_id, refs):
        def tx():
            with self.db.transaction() as conn:
                conn.execute("UPDATE jobs SET result_refs=?, updated_at=? WHERE id=?", (dumps(refs), iso(self.clock.now()), job_id))
                self._event(conn, job_id, "result_ref", refs[-1])
        self.db.retry_locked(tx, stop=self._stopping)
        self._notify()

    def _notify(self):
        with self._cond:
            self._gen += 1
            self._cond.notify_all()

    def _out(self, r, include_result):
        out = {"schema_version": r["schema_version"], "id": r["id"], "type": r["type"], "pool": r["pool"], "state": r["state"],
               "stage": r["stage"], "progress": r["progress"], "error": loads(r["error"]),
               "result_refs": loads(r["result_refs"], []), "cancel_requested": r["state"] == "cancel_requested" or (
                   r["id"] in self._cancel and r["state"] not in TERMINAL),
               "investigation_id": r["investigation_id"], "params": loads(r["params"], {}), "timeout_s": r["timeout_s"],
               "created_at": r["created_at"], "started_at": r["started_at"], "finished_at": r["finished_at"],
               "updated_at": r["updated_at"], "limitations": []}
        if r["progress"] is None and r["state"] not in TERMINAL:
            out["limitations"].append("Progress is not measurable for this stage.")
        if include_result:
            out["result"] = loads(r["result"])
            out["partial"] = loads(r["partial"])
        return out
