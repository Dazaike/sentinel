"""Shared test fixtures (Agent 1). Import from here in every package's tests.

- ``AppEnv``: real v1 app on a temp data dir + in-process 127.0.0.1 server + ``TestClient``.
- ``FakeLegacyBridge``, ``fake_process``, ``fake_connection``: legacy monitor state without server.py.
- ``FakeResolver``, ``FakeTransport``: outbound seams; nothing ever reaches the network.
- ``ManualClock``: deterministic time for expiry tests.
- ``LegacyServer`` (tests.support.legacy_server): the real legacy server.py on a temp results dir.
"""
from tests.support.app import AppEnv, TestClient
from tests.support.fakes import FakeLegacyBridge, FakeResolver, FakeTransport, ManualClock, fake_connection, fake_process

__all__ = ["AppEnv", "TestClient", "FakeLegacyBridge", "FakeResolver", "FakeTransport", "ManualClock",
           "fake_connection", "fake_process"]
