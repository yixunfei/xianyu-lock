from __future__ import annotations

from contextlib import closing
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from attachments import provision_attachment
from store import CiphertextStore


class AttachmentRoutesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "objects.sqlite3"
        self.store = CiphertextStore(self.path)

    def tearDown(self):
        self.directory.cleanup()

    def test_exact_chunk_geometry_and_repeatable_get(self):
        descriptor = provision_attachment(self.store, "01" * 16, 131073, 65536, 60)
        self.assertEqual(descriptor["chunkBytes"], 65536)
        self.assertEqual(len(set(descriptor["routes"])), 3)
        for index, route in enumerate(descriptor["routes"]):
            size = 65552 if index < 2 else 17
            chunk = bytes([index]) * size
            self.assertEqual(self.store.transact("PUT", route, chunk[:-1])[0], 400)
            self.assertEqual(self.store.transact("PUT", route, chunk)[0], 201)
            self.assertEqual(self.store.transact("GET", route), (200, chunk))
            self.assertEqual(CiphertextStore(self.path).transact("GET", route), (200, chunk))
            self.assertEqual(self.store.transact("PUT", route, chunk)[0], 412)

    def test_minimum_only_applies_to_multiple_chunks(self):
        self.assertEqual(len(provision_attachment(self.store, "01" * 16, 7, 7, 60)["routes"]), 1)
        with self.assertRaises(ValueError):
            provision_attachment(self.store, "01" * 16, 65536, 65535, 60)

    def test_capacity_failure_leaves_no_partial_allocation(self):
        with patch("store.MAX_STORED_BYTES", 20):
            with self.assertRaises(ValueError):
                self.store.provision_batch([19, 17], 60)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM slots").fetchone()[0], 0)

    def test_expiry_reclaims_bytes_without_reactivating_old_route(self):
        with patch("store.MAX_STORED_BYTES", 4):
            route = self.store.provision(4, 60)
            with closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
                connection.execute("UPDATE slots SET expires = 0")
            new = self.store.provision(4, 60)
        self.assertNotEqual(new, route)
        self.assertEqual(self.store.transact("PUT", route, b"abcd")[0], 410)
        self.assertEqual(self.store.transact("PUT", new, b"abcd")[0], 201)

    def test_invalid_or_unbounded_geometry_never_allocates(self):
        for identity, length, chunk in (("00" * 16, 1, 1), ("01" * 16, 0, 1),
                                        ("01" * 16, 4097, 1), ("01" * 16, 1, 262089)):
            with self.assertRaises(ValueError):
                provision_attachment(self.store, identity, length, chunk, 60)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM slots").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
