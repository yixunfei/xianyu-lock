"""Bounded lifecycle regressions without retaining historical tombstone rows."""
import base64
import concurrent.futures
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


if __name__ == '__main__':
    unittest.main()
