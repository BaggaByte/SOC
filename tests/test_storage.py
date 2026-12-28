import unittest
from concurrent.futures import ThreadPoolExecutor
from database.db_manager import DBManager


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.db = DBManager(":memory:")
        self.addCleanup(self.db.conn.close)

    def test_recent_first(self):
        for n in range(5):
            self.db.insert_sys_metrics(n, 2, 3)
        self.assertEqual([r[1] for r in self.db.get_latest_sys_metrics(2)], [4, 3])
        with self.assertRaises(ValueError):
            self.db.get_latest_sys_metrics(-1)

    def test_concurrency(self):
        def record(n):
            self.db.insert_sys_metrics(n, 0, 0)
            self.db.insert_alert("low", "fixture", "", "", "reviewer's note", "", 0)
            self.db.get_latest_sys_metrics()
        with ThreadPoolExecutor(6) as pool:
            list(pool.map(record, range(100)))
        self.assertEqual(len(self.db.get_latest_sys_metrics(100)), 100)
        self.assertEqual(self.db.query("SELECT count(*) FROM alerts")[0][0], 100)
