"""Bounded lifecycle regressions without retaining historical tombstone rows."""
import base64
import concurrent.futures
from contextlib import closing
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from services.secure_rendezvous.store import RendezvousError, RendezvousStore


class RendezvousLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / 'rendezvous.db'
        self.store = RendezvousStore(self.path)
        self.digest = bytes([1]) * 32
        self.now = int(time.time())

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def test_constant_rng_and_restart_cannot_reissue_retired_routes_or_tokens(self):
        with patch('services.secure_rendezvous.store.secrets.token_bytes', side_effect=lambda size: bytes([3]) * size):
            first = self.store.create(self.digest)
            self.store.delete(first.route, first.creator_token)
            self.store.close()
            self.store = RendezvousStore(self.path)
            second = self.store.create(self.digest)
        self.assertNotEqual(first.route, second.route)
        for token in (first.creator_token, first.peer_token):
            with self.assertRaises(RendezvousError):
                self.store.put(first.route, token, self.digest, b'old')
        self.assertEqual(self.store._db.execute('SELECT count(*) FROM rooms').fetchone()[0], 1)

    def test_many_create_delete_rounds_keep_database_and_history_bounded(self):
        old = None
        for _ in range(4200):
            room = self.store.create(self.digest)
            old = old or room
            self.store.delete(room.route, room.creator_token)
        self.store._db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        self.assertEqual(self.store._db.execute('SELECT count(*) FROM rooms').fetchone()[0], 0)
        tables = {row[0] for row in self.store._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn('burned_routes', tables)
        self.assertLess(self.path.stat().st_size, 128 * 1024)
        with self.assertRaises(RendezvousError):
            self.store.get(old.route, old.creator_token, self.digest)

    def test_expired_rooms_and_clock_rollback_stay_closed_across_restart(self):
        room = self.store.create(self.digest, ttl=1)
        with patch('services.secure_rendezvous.store.time.time', return_value=self.now + 200):
            with self.assertRaises(RendezvousError):
                self.store.get(room.route, room.creator_token, self.digest)
        self.store.close()
        self.store = RendezvousStore(self.path)
        with patch('services.secure_rendezvous.store.time.time', return_value=self.now):
            with self.assertRaises(RendezvousError):
                self.store.put(room.route, room.peer_token, self.digest, b'late')
            fresh = self.store.create(self.digest)
        self.assertGreater(fresh.expires, self.now + 200)
        self.assertNotEqual(room.route, fresh.route)

    def test_parallel_allocations_have_distinct_durable_addresses(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            rooms = list(pool.map(lambda _: self.store.create(self.digest), range(24)))
        self.assertEqual(len({room.route for room in rooms}), 24)
        self.store.close()
        self.store = RendezvousStore(self.path)
        self.assertNotIn(self.store.create(self.digest).route, {room.route for room in rooms})

    def test_unknown_old_schema_fails_before_mutation(self):
        other = Path(self.directory.name) / 'old.db'
        db = sqlite3.connect(other)
        db.execute('CREATE TABLE rooms(route_digest BLOB)')
        db.commit()
        db.close()
        with self.assertRaises(ValueError):
            RendezvousStore(other)

    def test_failed_commit_rolls_back_success_and_rejection_without_replay(self):
        db = self.store._db
        for mode in ("WAL", "DELETE"):
            db.execute(f"PRAGMA journal_mode={mode}")
            db.execute("PRAGMA busy_timeout=0")
            for binding in (self.digest, b""):
                with self.subTest(mode=mode, rejected=not binding):
                    before = db.execute("SELECT count(*) FROM rooms").fetchone()
                    with closing(sqlite3.connect(self.path)) as reader:
                        if mode == "DELETE":
                            reader.execute("BEGIN")
                            reader.execute("SELECT * FROM rooms").fetchall()
                        else:
                            db.set_authorizer(lambda op, arg, *_: sqlite3.SQLITE_DENY
                                              if op == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT"
                                              else sqlite3.SQLITE_OK)
                        try:
                            with self.assertRaises(sqlite3.DatabaseError):
                                self.store.create(binding)
                        finally:
                            db.set_authorizer(None)
                    self.assertFalse(db.in_transaction)
                    self.assertEqual(db.execute("SELECT count(*) FROM rooms").fetchone(), before)
                    self.store.create(self.digest)
                    self.store.create(self.digest)
                    self.assertEqual(db.execute("SELECT count(*) FROM rooms").fetchone()[0], before[0] + 2)

    def test_failed_rollback_disables_connection_and_preserves_commit_error(self):
        db = self.store._db
        attempts = []

        def deny_end(op, arg, *_):
            if op == sqlite3.SQLITE_TRANSACTION and arg in ("COMMIT", "ROLLBACK"):
                attempts.append(arg)
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        db.set_authorizer(deny_end)
        with self.assertRaises(sqlite3.DatabaseError) as failure:
            self.store.create(self.digest)
        self.assertEqual(failure.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)
        self.assertEqual(attempts, ["COMMIT", "ROLLBACK"])
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")
        with closing(RendezvousStore(self.path)) as reopened:
            self.assertEqual(reopened._db.execute("SELECT count(*) FROM rooms").fetchone(), (0,))

        self.store.check_health()
        self.store.create(self.digest, 1)
        self.store.create(self.digest, 120)
        for invalid in (True, False):
            with self.assertRaises(RendezvousError):
                self.store.create(self.digest, invalid)

    def test_failed_schema_setup_releases_write_lock_immediately(self):
        other = self.path.with_name("incomplete.db")
        with closing(sqlite3.connect(other)) as db:
            db.execute("CREATE TABLE allocation_state(id INTEGER PRIMARY KEY)")
        # Keep the traceback (and partially initialized store) alive during the probe.
        try:
            RendezvousStore(other)
        except sqlite3.OperationalError:
            with closing(sqlite3.connect(other, timeout=0)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                self.assertIsNone(writer.execute("SELECT 1 FROM sqlite_master WHERE name='rooms'").fetchone())
        else:
            self.fail("incomplete allocation state accepted")


if __name__ == '__main__':
    unittest.main()
