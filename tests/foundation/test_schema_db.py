import os
import shutil
import sqlite3
import tempfile
import threading
import unittest

from sentinel.foundation.db import Database, MigrationError
from sentinel.foundation.evidence import EvidenceRepo
from sentinel.foundation.schema import check_schema, ensure, validate
from sentinel.foundation.errors import ValidationFailed
from sentinel.foundation.util import canonical_json, digest, iso, parse_iso
from tests.support import AppEnv, ManualClock

SCHEMA = {
    "type": "object", "required": ["name", "n"], "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "minLength": 2, "maxLength": 5, "pattern": "^[a-z]+$"},
        "n": {"type": "integer", "minimum": 1, "maximum": 3},
        "kind": {"enum": ["a", "b"]},
        "tags": {"type": "array", "maxItems": 2, "items": {"type": "string"}},
        "opt": {"type": ["string", "null"]},
        "any": {"anyOf": [{"type": "integer"}, {"type": "string", "maxLength": 1}]},
        "flag": {"const": True},
    },
}


class SchemaTests(unittest.TestCase):
    def codes(self, v):
        return sorted((e["path"], e["code"]) for e in validate(v, SCHEMA))

    def test_valid(self):
        self.assertEqual(validate({"name": "ab", "n": 2, "kind": "a", "tags": ["x"], "opt": None, "any": "z", "flag": True}, SCHEMA), [])

    def test_errors(self):
        self.assertEqual(self.codes({"n": True}), [("$.n", "type"), ("$.name", "required")])
        self.assertEqual(self.codes({"name": "ABCDEFG", "n": 9, "x": 1}),
                         [("$.n", "maximum"), ("$.name", "max_length"), ("$.name", "pattern"), ("$.x", "additional_property")])
        self.assertEqual(self.codes({"name": "ab", "n": 1, "kind": "c", "tags": ["a", "b", "c"], "any": "zz", "flag": 1}),
                         [("$.any", "any_of"), ("$.flag", "const"), ("$.kind", "enum"), ("$.tags", "max_items")])
        self.assertEqual(self.codes({"name": "ab", "n": 1, "tags": [1]}), [("$.tags[0]", "type")])
        self.assertEqual(self.codes([]), [("$", "type")])

    def test_ensure_raises_typed(self):
        with self.assertRaises(ValidationFailed) as cm:
            ensure({}, SCHEMA)
        self.assertEqual(cm.exception.code, "validation_failed")
        self.assertEqual(cm.exception.status, 422)

    def test_unsupported_keywords_rejected(self):
        with self.assertRaises(ValueError):
            check_schema({"type": "object", "oneOf": []})
        with self.assertRaises(ValueError):
            check_schema({"type": "strng"})

    def test_deep_nesting_is_bounded(self):
        v, s = {}, {"type": "object"}
        cur = v
        for _ in range(100):
            cur["a"] = {}
            cur = cur["a"]
            s = {"type": "object", "properties": {"a": s}}
        self.assertIn("too_deep", [e["code"] for e in validate(v, s)])

    def test_canonical_digest_and_time(self):
        self.assertEqual(canonical_json({"b": 1, "a": [1, "é"]}), '{"a":[1,"é"],"b":1}'.encode())
        self.assertEqual(digest({"a": 1, "b": 2}), digest({"b": 2, "a": 1}))
        with self.assertRaises(ValueError):
            canonical_json({"x": float("nan")})
        t = parse_iso("2026-01-01T00:00:00.000Z")
        self.assertEqual(iso(t), "2026-01-01T00:00:00.000Z")


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-db-"))
        self.db = Database.in_dir(self.dir)

    def tearDown(self):
        self.db.close_all()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_wal_and_foreign_keys(self):
        self.assertEqual(self.db.scalar("PRAGMA journal_mode"), "wal")
        self.assertEqual(self.db.scalar("PRAGMA foreign_keys"), 1)

    def test_migrations_ordered_recorded_and_backed_up(self):
        m1 = [(2, "two", "CREATE TABLE t2(x INTEGER REFERENCES t1(id));"), (1, "one", "CREATE TABLE t1(id INTEGER PRIMARY KEY);")]
        self.assertEqual(self.db.migrate(m1), [1, 2])
        self.assertEqual(self.db.migrate(m1), [])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "backups")))  # fresh DB: nothing to back up
        self.assertEqual(self.db.migrate(m1 + [(3, "three", "CREATE TABLE t3(y);")]), [3])
        backups = os.listdir(os.path.join(self.dir, "backups"))
        self.assertEqual(len(backups), 1)
        self.assertRegex(backups[0], r"^sentinel-\d{8}T\d{6}Z-v2\.db$")
        b = sqlite3.connect(os.path.join(self.dir, "backups", backups[0]))
        self.assertEqual(b.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0], 2)
        b.close()
        self.assertEqual(self.db.schema_version(), 3)

    def test_failed_migration_rolls_back(self):
        bad = [(1, "bad", "CREATE TABLE ok1(x); CREATE TABLE ok1(x);")]
        with self.assertRaises(MigrationError):
            self.db.migrate(bad)
        self.assertIsNone(self.db.scalar("SELECT name FROM sqlite_master WHERE name='ok1'"))
        self.assertEqual(self.db.schema_version(), 0)
        skipped = []
        self.assertEqual(self.db.migrate(bad, on_error=lambda v, n, e: skipped.append(v) or True), [])
        self.assertEqual(skipped, [1])

    def test_duplicate_and_renamed_versions_rejected(self):
        with self.assertRaises(MigrationError):
            self.db.migrate([(1, "a", "SELECT 1;"), (1, "b", "SELECT 1;")])
        self.db.migrate([(5, "five", "SELECT 1;")])
        with self.assertRaises(MigrationError):
            self.db.migrate([(5, "other", "SELECT 1;")])

    def test_transaction_rollback_and_nesting(self):
        self.db.execute("CREATE TABLE t(x)")
        with self.assertRaises(RuntimeError):
            with self.db.transaction() as c:
                c.execute("INSERT INTO t VALUES (1)")
                with self.db.transaction() as c2:
                    c2.execute("INSERT INTO t VALUES (2)")
                raise RuntimeError("boom")
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM t"), 0)
        with self.db.transaction() as c:
            c.execute("INSERT INTO t VALUES (1)")
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM t"), 1)

    def test_one_pruned_backup_per_upgrade(self):
        m1 = [(1, "one", "CREATE TABLE t1(id);")]
        m2 = [(2, "two", "CREATE TABLE t2(id);")]
        bdir = os.path.join(self.dir, "backups")
        self.assertIsNone(self.db.backup_before_upgrade([m1, m2]))  # fresh database: nothing to back up
        self.db.migrate(m1, backup=False)
        self.assertIsNone(self.db.backup_before_upgrade([m1]))  # nothing pending
        self.assertFalse(os.path.exists(bdir))
        os.makedirs(bdir)
        for i in range(5):
            open(os.path.join(bdir, f"sentinel-2020010{i}T000000Z-v1.db"), "wb").close()
        p = self.db.backup_before_upgrade([m1, m2])
        self.assertEqual(sorted(os.listdir(bdir)), sorted(["sentinel-20200103T000000Z-v1.db", "sentinel-20200104T000000Z-v1.db",
                                                           os.path.basename(p)]))
        self.assertEqual(self.db.migrate(m2, backup=False), [2])
        self.assertEqual(len(os.listdir(bdir)), 3)

    def test_prune_never_deletes_the_new_backup(self):
        """QA-43: existing backups stamped later than now (clock moved back) are pruned before the copy just written."""
        m1 = [(1, "one", "CREATE TABLE t1(id);")]
        m2 = [(2, "two", "CREATE TABLE t2(id);")]
        bdir = os.path.join(self.dir, "backups")
        self.db.migrate(m1, backup=False)
        os.makedirs(bdir)
        future = [f"sentinel-2099010{i}T000000Z-v1.db" for i in range(4)]
        for n in future:
            open(os.path.join(bdir, n), "wb").close()
        p = self.db.backup_before_upgrade([m2], keep=3)
        self.assertEqual(sorted(os.listdir(bdir)), sorted(future[-2:] + [os.path.basename(p)]))
        p = self.db.backup_before_upgrade([m2], keep=1)
        self.assertEqual(os.listdir(bdir), [os.path.basename(p)])

    def test_close_all_never_closes_a_connection_in_use(self):
        self.db.execute("CREATE TABLE t(x)")
        inside, release, errors = threading.Event(), threading.Event(), []

        def worker():
            try:
                with self.db.transaction() as c:
                    c.execute("INSERT INTO t VALUES (1)")
                    inside.set()
                    release.wait(5)
                    c.execute("INSERT INTO t VALUES (2)")
                self.db.execute("INSERT INTO t VALUES (3)")  # reconnects transparently after close_all
            except Exception as e:  # noqa: BLE001
                errors.append(e)
            finally:
                self.db.close_thread()

        t = threading.Thread(target=worker)
        t.start()
        self.assertTrue(inside.wait(5))
        self.db.close_all(timeout=0.05)  # the worker is mid-transaction: its connection is left to it
        release.set()
        t.join(5)
        self.assertEqual(errors, [])
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM t"), 3)

    def test_retry_locked_waits_out_a_short_lock(self):
        db = Database(os.path.join(self.dir, "r.db"), busy_timeout_ms=50)
        db.execute("CREATE TABLE t(x)")
        ext = sqlite3.connect(db.path, isolation_level=None, check_same_thread=False)

        def write():
            with db.transaction() as c:
                c.execute("INSERT INTO t VALUES (1)")
        try:
            ext.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                db.retry_locked(write, budget_s=0.2)
            timer = threading.Timer(0.4, ext.execute, ("COMMIT",))
            timer.start()
            db.retry_locked(write, budget_s=5)
            timer.join()
            self.assertEqual(db.scalar("SELECT COUNT(*) FROM t"), 1)
            self.assertFalse(db.connect().in_transaction)  # a failed BEGIN/COMMIT never leaves a transaction open
        finally:
            ext.close()
            db.close_all()


class ConcurrencyTests(unittest.TestCase):
    def test_concurrent_writes_do_not_corrupt(self):
        with AppEnv(serve=False) as env:
            ctx = env.ctx
            inv = ctx.investigations.create({"type": "process", "pid": 4242})
            errors, threads_n, per = [], 12, 20

            def worker(i):
                try:
                    for j in range(per):
                        ctx.evidence.add(kind="observation.process", source="test", trust_class="user_assertion",
                                         data={"t": i, "j": j}, investigation_id=inv["id"])
                        ctx.settings.set("network.outbound_enabled", bool(j % 2))
                        ctx.investigations.update(inv["id"], notes=f"{i}-{j}")
                        ctx.audit.record("system", "test.write", details={"i": i, "j": j})
                except Exception as e:  # noqa: BLE001
                    errors.append(e)
                finally:
                    ctx.db.close_thread()

            ts = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(60)
            self.assertEqual(errors, [])
            items, total = ctx.evidence.list(investigation_id=inv["id"], limit=1000)
            self.assertEqual(total, threads_n * per + 1)
            self.assertTrue(all(e["digest"] == digest(e["data"]) for e in items))
            self.assertEqual(len({(e["data"].get("t"), e["data"].get("j")) for e in items[1:]}), threads_n * per)
            self.assertEqual(ctx.settings.revision(), threads_n * per)
            self.assertEqual(ctx.investigations.get(inv["id"])["revision"], 1 + threads_n * per)
            self.assertEqual(ctx.db.scalar("SELECT COUNT(*) FROM audit WHERE action='test.write'"), threads_n * per)
            self.assertEqual(ctx.db.scalar("PRAGMA integrity_check"), "ok")

    def test_evidence_and_audit_are_immutable(self):
        with AppEnv(serve=False) as env:
            ctx = env.ctx
            ev = ctx.evidence.add(kind="observation.process", source="t", trust_class="machine_observation", data={"a": 1})
            with self.assertRaises(sqlite3.DatabaseError):
                ctx.db.execute("UPDATE evidence SET data='{}' WHERE id=?", (ev["id"],))
            with self.assertRaises(sqlite3.DatabaseError):
                ctx.db.execute("DELETE FROM evidence")
            ctx.audit.record("system", "x")
            with self.assertRaises(sqlite3.DatabaseError):
                ctx.db.execute("DELETE FROM audit")
            with self.assertRaises(sqlite3.DatabaseError):
                ctx.db.execute("UPDATE audit SET outcome='x'")

    def test_supersede(self):
        with AppEnv(serve=False, clock=ManualClock()) as env:
            ev = EvidenceRepo(env.ctx.db, env.ctx.clock)
            inv = env.ctx.investigations.create({"type": "process", "pid": 4242})
            a = ev.add(kind="static.summary", source="t", trust_class="machine_observation", data={"v": 1}, investigation_id=inv["id"])
            before = ev.bundle_digest(inv["id"])
            b = ev.add(kind="static.summary", source="t", trust_class="machine_observation", data={"v": 2},
                       investigation_id=inv["id"], supersedes=a["id"])
            self.assertEqual(ev.get(a["id"])["superseded_by"], b["id"])
            self.assertNotEqual(ev.bundle_digest(inv["id"]), before)
            with self.assertRaises(Exception) as cm:
                ev.add(kind="static.summary", source="t", trust_class="machine_observation", data={"v": 3},
                       investigation_id=inv["id"], supersedes=a["id"])
            self.assertEqual(cm.exception.code, "conflict")
            items, _ = ev.list(investigation_id=inv["id"], include_superseded=False)
            self.assertNotIn(a["id"], [i["id"] for i in items])
            with self.assertRaises(ValidationFailed):
                ev.add(kind="Bad Kind", source="t", trust_class="machine_observation", data={})
            with self.assertRaises(ValidationFailed):
                ev.add(kind="a.b", source="t", trust_class="gospel", data={})


if __name__ == "__main__":
    unittest.main()
