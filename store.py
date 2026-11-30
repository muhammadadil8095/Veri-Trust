"""SQLite persistence: a small JSON document store (stdlib only).

One table, (kind, id) -> JSON. Entities are JSON-safe (bytes as hex). All access is
serialised by a lock so the Flask threaded server cannot interleave writes.
Secrets (TOTP seeds, document contents) are encrypted by the caller before they
reach this layer; the store never sees plaintext documents.
"""

import json
import sqlite3
import threading


class Store:
    def __init__(self, path=":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS kv ("
                " kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL,"
                " ts REAL NOT NULL DEFAULT 0, PRIMARY KEY (kind, id))")
            self._db.commit()

    def put(self, kind, ident, obj, ts=0.0):
        with self._lock:
            self._db.execute(
                "INSERT INTO kv (kind, id, data, ts) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(kind, id) DO UPDATE SET data=excluded.data, ts=excluded.ts",
                (kind, str(ident), json.dumps(obj, sort_keys=True), ts))
            self._db.commit()

    def insert_new(self, kind, ident, obj, ts=0.0):
        """Insert only if absent; returns False if the key already exists."""
        with self._lock:
            try:
                self._db.execute("INSERT INTO kv (kind, id, data, ts) VALUES (?, ?, ?, ?)",
                                 (kind, str(ident), json.dumps(obj, sort_keys=True), ts))
                self._db.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def get(self, kind, ident):
        with self._lock:
            row = self._db.execute("SELECT data FROM kv WHERE kind=? AND id=?",
                                   (kind, str(ident))).fetchone()
        return json.loads(row[0]) if row else None

    def all(self, kind):
        with self._lock:
            rows = self._db.execute("SELECT id, data FROM kv WHERE kind=? ORDER BY id",
                                    (kind,)).fetchall()
        return [(i, json.loads(d)) for i, d in rows]

    def delete_older_than(self, kind, ts):
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE kind=? AND ts < ?", (kind, ts))
            self._db.commit()

    def next_counter(self, name):
        with self._lock:
            row = self._db.execute("SELECT data FROM kv WHERE kind='counter' AND id=?",
                                   (name,)).fetchone()
            value = (json.loads(row[0]) if row else 0) + 1
            self._db.execute(
                "INSERT INTO kv (kind, id, data, ts) VALUES ('counter', ?, ?, 0) "
                "ON CONFLICT(kind, id) DO UPDATE SET data=excluded.data",
                (name, json.dumps(value)))
            self._db.commit()
        return value

    def raw_dump(self):
        """Everything as text, used by tests to prove secrets are not stored in clear."""
        with self._lock:
            return "\n".join(f"{k}|{i}|{d}" for k, i, d in
                             self._db.execute("SELECT kind, id, data FROM kv"))


def open_store(target):
    """Choose a backend from a path or URL: postgresql://... -> PostgreSQL, else SQLite."""
    if isinstance(target, str) and target.startswith(("postgresql://", "postgres://")):
        from store_postgres import PostgresStore
        return PostgresStore(target)
    return Store(target)
