import os
import shutil
import sqlite3
import tempfile
import unittest

import sentinel.triage as tr
from sentinel.app import build_app
from sentinel.foundation.context import AppConfig
from tests.support import AppEnv
from tests.support.fakes import FakeLegacyBridge


class MigrationTests(unittest.TestCase):
    def test_existing_database_is_upgraded_in_place_and_keeps_its_investigations(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel-mig-"))
        self.addCleanup(shutil.rmtree, d, True)
        # 1. a database made before the triage package existed, holding a process investigation and its evidence
        with AppEnv(packages=[], data_dir=d, serve=False) as env:
            inv = env.ctx.investigations.create({"type": "process", "pid": 4242})
        with self.assertRaises(sqlite3.IntegrityError):  # the old CHECK refuses the new types
            con = sqlite3.connect(os.path.join(d, "sentinel.db"))
            con.execute("INSERT INTO investigations VALUES ('i',1,'search','t','l',NULL,0,'{}','open','',1,'x','x')")
        con.close()
        # 2. start again with the triage package: migrated, old rows intact, new types accepted
        with AppEnv(packages=[tr], data_dir=d, serve=False) as env:
            self.assertTrue(all(p["ok"] for p in env.ctx.packages), env.ctx.packages)
            self.assertEqual(env.ctx.investigations.get(inv["id"])["target"]["type"], "process")
            self.assertEqual(len(env.ctx.investigations.get(inv["id"])["evidence_refs"]), 1)
            created = env.ctx.investigations.create({"type": "search", "query": "chrome_update.exe"})
            self.assertEqual(created["target"]["type"], "search")
            self.assertEqual(env.ctx.db.scalar("PRAGMA integrity_check"), "ok")
            self.assertEqual(env.ctx.db.query("PRAGMA foreign_key_check"), [])
            with self.assertRaises(sqlite3.IntegrityError):  # still a closed list
                with env.ctx.db.transaction() as conn:
                    conn.execute("INSERT INTO investigations VALUES ('i',1,'bogus','t','l',NULL,0,'{}','open','',1,'x','x')")
        # 3. a third start applies nothing again
        with AppEnv(packages=[tr], data_dir=d, serve=False) as env:
            self.assertEqual(env.ctx.db.scalar("SELECT COUNT(*) FROM schema_migrations WHERE version = 800"), 1)


if __name__ == "__main__":
    unittest.main()
