"""Fixtures for history tests: synthetic, harmless data only (no real samples, no network, no subprocess)."""
import contextlib
from unittest import mock

import sentinel.history as history
from sentinel.foundation import policy
from tests.support import AppEnv, FakeLegacyBridge, ManualClock, fake_connection, fake_process

SHA_A = "a" * 63 + "1"
SHA_B = "b" * 63 + "2"


@contextlib.contextmanager
def history_env(*, packages=None, legacy=None, clock=None, **kw):
    """AppEnv with the history package. ``history.storage_cleanup`` is a foundation action on main; on older bases it
    is defined here (tests only) so the package's binder can register."""
    acts = dict(policy.DEFAULT_ACTIONS)
    acts.setdefault("history.storage_cleanup", ("history", True, True, False, ""))
    with mock.patch.object(policy, "DEFAULT_ACTIONS", acts):
        env = AppEnv(packages=packages or [history], legacy=legacy or FakeLegacyBridge(), clock=clock or ManualClock(), **kw)
        env.__enter__()
    try:
        yield env
    finally:
        env.__exit__(None, None, None)


def rec(env):
    return env.ctx.services["history"].recorder


def feed(env, procs, conns=(), *, advance=3, ts=None):
    """Process one live snapshot synchronously at the ManualClock time (+advance seconds first)."""
    clock = env.ctx.clock
    if advance:
        clock.advance(advance)
    t = clock.now().timestamp() if ts is None else ts
    rec(env).process(("live", [dict(p) for p in procs], [dict(c) for c in conns], t))


def approve(env, action, target, params=None):
    r = env.client.post("/approvals", {"action": action, "target": target, "params": params or {}, "confirm": True})
    assert r.status == 201, (r.status, r.json())
    return r.json()["approval"]["id"]


def proc(pid=4242, start="2026-01-01T00:00:00.0000000+00:00", **kw):
    return fake_process(pid=pid, start=start, **kw)


def conn(pid=4242, **kw):
    return fake_connection(pid=pid, **kw)
