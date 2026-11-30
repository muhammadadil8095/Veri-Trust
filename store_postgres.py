"""PostgreSQL backend with the same interface as store.Store.

STATUS: written to the Store contract but NOT executed in the build environment (no
PostgreSQL server or driver was available). Run `VERITRUST_PG_DSN=postgresql://... 
python3 -m unittest test_storeContract` against your database before relying on it.

Requires: pip install "psycopg[binary]"   (psycopg 3)
Select it with:  VERITRUST_DB=postgresql://user:pass@host/dbname
"""

import json
import threading


class PostgresStore:
    def __init__(self, dsn):
        import psycopg                      # imported lazily: optional dependency
        self._db = psycopg.connect(dsn, autocommit=True)
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS kv ("
                " kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL,"
                " ts DOUBLE PRECISION NOT NULL DEFAULT 0, PRIMARY KEY (kind, id))")

    def put(self, kind, ident, obj, ts=0.0):
        with self._lock:
            self._db.execute(
                "INSERT INTO kv (kind, id, data, ts) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (kind, id) DO UPDATE SET data = EXCLUDED.data, ts = EXCLUDED.ts",
                (kind, str(ident), json.dumps(obj, sort_keys=True), ts))

    def insert_new(self, kind, ident, obj, ts=0.0):
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO kv (kind, id, data, ts) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (kind, id) DO NOTHING",
                (kind, str(ident), json.dumps(obj, sort_keys=True), ts))
            return cur.rowcount == 1

    def get(self, kind, ident):
        with self._lock:
            row = self._db.execute("SELECT data FROM kv WHERE kind=%s AND id=%s",
                                   (kind, str(ident))).fetchone()
        return json.loads(row[0]) if row else None

    def all(self, kind):
        with self._lock:
            rows = self._db.execute("SELECT id, data FROM kv WHERE kind=%s ORDER BY id",
                                    (kind,)).fetchall()
        return [(i, json.loads(d)) for i, d in rows]

    def delete_older_than(self, kind, ts):
        with self._lock:
            self._db.execute("DELETE FROM kv WHERE kind=%s AND ts < %s", (kind, ts))

    def next_counter(self, name):
        with self._lock:
            row = self._db.execute(
                "INSERT INTO kv (kind, id, data, ts) VALUES ('counter', %s, '1', 0) "
                "ON CONFLICT (kind, id) DO UPDATE SET data = (kv.data::int + 1)::text "
                "RETURNING data", (name,)).fetchone()
        return int(row[0])

    def raw_dump(self):
        with self._lock:
            rows = self._db.execute("SELECT kind, id, data FROM kv").fetchall()
        return "\n".join(f"{k}|{i}|{d}" for k, i, d in rows)
