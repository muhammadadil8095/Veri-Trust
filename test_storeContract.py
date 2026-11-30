"""Behavioural contract every store backend must satisfy.

Always runs against SQLite. Runs against PostgreSQL too when VERITRUST_PG_DSN is set."""
import os
import unittest

from store import Store, open_store


class Contract:
    def make(self):
        raise NotImplementedError

    def setUp(self):
        self.s = self.make()
        self.kind = "t" + os.urandom(4).hex()      # isolates runs on a shared database

    def test_put_get_overwrite(self):
        self.s.put(self.kind, "a", {"x": 1})
        self.s.put(self.kind, "a", {"x": 2}, ts=5.0)
        self.assertEqual(self.s.get(self.kind, "a"), {"x": 2})
        self.assertIsNone(self.s.get(self.kind, "missing"))

    def test_insert_new_is_atomic_uniqueness(self):
        self.assertTrue(self.s.insert_new(self.kind, "a", {"v": 1}))
        self.assertFalse(self.s.insert_new(self.kind, "a", {"v": 2}))
        self.assertEqual(self.s.get(self.kind, "a"), {"v": 1})

    def test_all_sorted_by_id(self):
        for i in ("b", "a", "c"):
            self.s.put(self.kind, i, {"i": i})
        self.assertEqual([i for i, _ in self.s.all(self.kind)], ["a", "b", "c"])

    def test_delete_older_than(self):
        self.s.put(self.kind, "old", {}, ts=1.0)
        self.s.put(self.kind, "new", {}, ts=100.0)
        self.s.delete_older_than(self.kind, 50.0)
        self.assertEqual([i for i, _ in self.s.all(self.kind)], ["new"])

    def test_counter_increments(self):
        name = "c" + os.urandom(4).hex()
        self.assertEqual([self.s.next_counter(name) for _ in range(3)], [1, 2, 3])

    def test_unicode_and_nested_json(self):
        obj = {"नाम": "आशा", "n": [1, {"k": None}]}
        self.s.put(self.kind, "u", obj)
        self.assertEqual(self.s.get(self.kind, "u"), obj)


class SqliteContract(Contract, unittest.TestCase):
    def make(self):
        return Store()


@unittest.skipUnless(os.environ.get("VERITRUST_PG_DSN"), "set VERITRUST_PG_DSN to test PostgreSQL")
class PostgresContract(Contract, unittest.TestCase):
    def make(self):
        return open_store(os.environ["VERITRUST_PG_DSN"])


if __name__ == "__main__":
    unittest.main()
