import base64
import concurrent.futures
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from online_card_store import OnlineCardStore, MAX_BYTES
from online_card_test_support import solve_body
from protocol import RequestError, _parse_headers


def encoded(count, value):
    return base64.urlsafe_b64encode(bytes([value]) * count).decode().rstrip("=")


class OnlineCardTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "online.db"
        self.now = int(time.time())
        self.store = OnlineCardStore(self.path)
        self.route = encoded(16, 1)
        self.token = encoded(32, 2)
        self.metadata = {"routes": [self.route], "expires": self.now + 100}
        self.address = f'{self.metadata["expires"]}/{self.route}'
        self.work = patch("online_card_work.BASE_DIFFICULTY", 4)
        self.work.start()
        self.body = solve_body(self.store, self.metadata, self.token)

    def tearDown(self):
        self.work.stop()
        self.directory.cleanup()

    def test_provision_is_atomic_idempotent_and_never_resurrects(self):
        self.assertEqual(self.store.provision(self.body, self.token)[0], 204)
        self.assertEqual(self.store.provision(self.body, self.token)[0], 204)
        self.assertEqual(self.store.provision(self.body, encoded(32, 3))[0], 403)
        self.assertEqual(self.store.transact("PUT", self.address, "", b"sealed")[0], 201)
        self.assertEqual(self.store.transact("PUT", self.address, "", b"changed")[0], 412)
        reopened = OnlineCardStore(self.path)
        self.assertEqual(reopened.transact("GET", self.address, self.token, b""), (200, b"sealed"))
        self.assertEqual(reopened.transact("DELETE", self.address, self.token, b"")[0], 204)
        self.assertEqual(reopened.provision(self.body, self.token)[0], 204)
        self.assertEqual(reopened.transact("GET", self.address, self.token, b"")[0], 410)
        self.assertEqual(reopened.transact("PUT", self.address, "", b"sealed")[0], 410)

    def test_work_binds_owner_routes_expiry_and_has_no_challenge_rows(self):
        original = json.loads(self.body)
        for changes in ({"routes": [encoded(16, 4)]}, {"expires": self.now + 101},
                        {"nonce": "0" * 15 + "G"}, {"challenge": "A" * 76}):
            changed = json.dumps({**original, **changes}).encode()
            self.assertEqual(self.store.provision(changed, self.token)[0], 403)
        with patch("online_card_store.time.time", return_value=self.now + 121):
            self.assertIn(self.store.provision(self.body, self.token)[0], (400, 403))
        with closing(self.store.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM entries").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM metadata").fetchone()[0], 1)

    def test_unauthorized_read_delete_and_capacity_fail_closed(self):
        self.assertEqual(self.store.provision(self.body, self.token)[0], 204)
        for method in ("GET", "DELETE"):
            self.assertEqual(self.store.transact(method, self.address, encoded(32, 3), b"")[0], 403)
        other = solve_body(self.store, {"routes": [encoded(16, 4)], "expires": self.now + 100}, self.token)
        with patch("online_card_store.MAX_RESERVED", MAX_BYTES):
            self.assertEqual(self.store.provision(other, self.token)[0], 429)

    def test_concurrent_writers_have_one_winner(self):
        self.store.provision(self.body, self.token)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda value: self.store.transact("PUT", self.address, "", bytes([value]))[0], range(4)))
        self.assertEqual(sorted(results), [201, 412, 412, 412])

    def test_http_surface_requires_expiring_address_and_owner(self):
        suffix = f"/public-card/v1/entries/{self.address}"
        raw = f"GET {suffix} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
        with self.assertRaises(RequestError):
            _parse_headers(raw)
        raw = f"GET {suffix} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {self.token}\r\n\r\n".encode()
        self.assertEqual(_parse_headers(raw)[4], ("object", self.token))
        for path in (suffix + "?x=1", suffix + "/", suffix + "%2f",
                     f"/public-card/v1/entries/{self.route}",
                     f"/public-card/v1/entries/0{self.metadata['expires']}/{self.route}"):
            with self.assertRaises(RequestError):
                _parse_headers(raw.replace(suffix.encode(), path.encode()))

    def test_expiry_gc_restarts_and_clock_rollback_never_revive_old_address(self):
        self.store.provision(self.body, self.token)
        future = self.now + 200
        with patch("online_card_store.time.time", return_value=future):
            self.assertEqual(self.store.transact("GET", self.address, self.token, b"")[0], 410)
        reopened = OnlineCardStore(self.path)
        with patch("online_card_store.time.time", return_value=self.now):
            self.assertEqual(reopened.provision(self.body, self.token)[0], 400)
            self.assertEqual(reopened.transact("PUT", self.address, "", b"late")[0], 410)
            fresh = {"routes": [self.route], "expires": future + 100}
            proof = solve_body(reopened, fresh, self.token)
            self.assertEqual(reopened.provision(proof, self.token)[0], 204)
            self.assertEqual(reopened.transact("PUT", self.address, "", b"late")[0], 410)
            self.assertEqual(reopened.transact("PUT", f'{fresh["expires"]}/{self.route}', "", b"fresh")[0], 201)

    def test_many_expiry_rounds_reclaim_cumulative_quota_and_database_pages(self):
        # Exercise more than the former lifetime total; reduced work keeps the
        # stress oracle about storage capacity, not a CPU benchmark.
        for period in range(520):
            now = self.now + period * 61
            with patch("online_card_store.time.time", return_value=now):
                routes = [base64.urlsafe_b64encode((period * 8 + index + 1).to_bytes(16, "big")).decode().rstrip("=")
                          for index in range(8)]
                metadata = {"routes": routes, "expires": now + 60}
                proof = solve_body(self.store, metadata, self.token)
                self.assertEqual(self.store.provision(proof, self.token)[0], 204)
        with closing(self.store.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM entries").fetchone()[0], 8)
            self.assertLess(db.execute("PRAGMA page_count").fetchone()[0], 32)
        self.assertLess(self.path.stat().st_size, 128 * 1024)

    def test_real_deployed_work_difficulty_is_verified(self):
        self.work.stop()
        proof = solve_body(self.store, self.metadata, self.token)
        self.assertEqual(self.store.provision(proof, self.token)[0], 204)
        forged = json.loads(proof)
        forged["nonce"] = "0" * 16
        # Any fixed nonce may coincidentally solve; find one that does not.
        while self.store.provision(json.dumps(forged).encode(), self.token)[0] == 204:
            forged["nonce"] = f'{int(forged["nonce"], 16) + 1:016x}'
        self.assertEqual(self.store.provision(json.dumps(forged).encode(), self.token)[0], 403)

    def test_expiry_and_bad_provisioning_cannot_allocate(self):
        for value in ({"routes": [self.route] * 2, "expires": self.now + 100},
                      {"routes": [self.route], "expires": True},
                      {"routes": [self.route], "expires": self.now + 86401}):
            with patch("online_card_store.time.time", return_value=self.now):
                self.assertEqual(self.store.challenge(json.dumps(value).encode(), self.token)[0], 400)


if __name__ == "__main__":
    unittest.main()
