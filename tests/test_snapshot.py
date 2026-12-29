from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from database.db_manager import DBManager
from database.snapshot import copy_database


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_restore_wal_and_refuse_overwrite(self):
        live, archive, restore = [self.root / name for name in ("live", "backup", "restored")]
        db = DBManager(str(live))
        self.addCleanup(db.conn.close)
        db.conn.execute("PRAGMA journal_mode=WAL")
        db.insert_sys_metrics(12, 14, 15)
        db.insert_alert("HIGH", "fixture", "", "", "review", "", 0)
        copy_database(live, archive)
        db.insert_sys_metrics(82, 40, 35)
        with self.assertRaises(FileExistsError):
            copy_database(live, archive)
        copy_database(archive, restore)
        recovered = DBManager(str(restore))
        self.addCleanup(recovered.conn.close)
        self.assertEqual([r[1] for r in recovered.get_latest_sys_metrics(2)], [12])
        self.assertEqual(recovered.query("SELECT count(*) FROM alerts")[0][0], 1)

    def test_bad_source_leaves_no_backup(self):
        source, target = self.root / "empty", self.root / "backup"
        with self.assertRaises(FileNotFoundError):
            copy_database(source, target)
        sqlite3.connect(source).close()
        with self.assertRaises(ValueError):
            copy_database(source, target)
        self.assertFalse(target.exists())
