"""Regression tests for the F-010 deployment tooling."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier
import os
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

DEPLOY = Path(__file__).resolve().parent
SERVICES = DEPLOY.parent
sys.path.insert(0, str(DEPLOY))

from backup_store import backup
from restore_store import restore


class TlsGenerationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.certificate = root / "cert.pem"
        self.key = root / "key.pem"

    def tearDown(self):
        self.directory.cleanup()

    def _generate(self, bits: int = 2048):
        import generate_selfsigned_tls as generator
        p, q, d, e = generator._generate_rsa_key(bits)
        key_der = generator._rsa_private_key_der(p, q, d, e)
        cert_der = generator._certificate("cvt-local.test", ["cvt-local.test"], ["127.0.0.1"], key_der, 30)
        self.certificate.write_text(generator._pem("CERTIFICATE", cert_der), encoding="ascii")
        self.key.write_text(generator._pem("PRIVATE KEY", generator._pkcs8_wrap(key_der)), encoding="ascii")
        return generator

    def test_generated_pair_loads_and_chains(self):
        self._generate()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate, self.key)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(self.certificate)
        # A load failure or signature mismatch raises above; the SAN check below
        # proves the certificate carries the requested hostname.
        peercert = ssl._ssl._test_decode_cert(str(self.certificate))
        names = tuple(entry[1] for entry in peercert.get("subjectAltName", ()))
        self.assertIn("cvt-local.test", names)
        self.assertIn("127.0.0.1", names)

    def test_miller_rabin_rejects_composites(self):
        import generate_selfsigned_tls as generator
        self.assertFalse(generator._miller_rabin(561 * 1105, 8))  # Carmichael product
        self.assertTrue(generator._miller_rabin(104729, 8))  # known prime


class BackupRestoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.source = root / "live.sqlite3"
        self.snap = root / "snap.sqlite3"
        self.restored = root / "restored.sqlite3"
        connection = sqlite3.connect(self.source)
        connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        connection.execute("INSERT INTO t VALUES (1, zeroblob(128))")
        connection.commit()
        connection.close()

    def tearDown(self):
        self.directory.cleanup()

    def test_backup_produces_consistent_copy(self):
        backup(self.source, self.snap)
        connection = sqlite3.connect(self.snap)
        self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(connection.execute("SELECT count(*) FROM t").fetchone()[0], 1)
        connection.close()

    def test_concurrent_backups_publish_exactly_once(self):
        start = Barrier(2)
        def attempt():
            start.wait()
            try:
                backup(self.source, self.snap)
                return True
            except SystemExit:
                return False
        with ThreadPoolExecutor(max_workers=2) as executor:
            attempts = [executor.submit(attempt) for _ in range(2)]
            self.assertCountEqual([task.result() for task in attempts], [True, False])
        self.assertEqual(list(self.snap.parent.glob(".cvt-backup-*")), [])
        with closing(sqlite3.connect(self.snap)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM t").fetchone(), (1,))

    def test_backup_refuses_overwrite(self):
        backup(self.source, self.snap)
        with self.assertRaises(SystemExit):
            backup(self.source, self.snap)

    def test_restore_clears_stale_wal(self):
        backup(self.source, self.snap)
        wal = Path(str(self.restored) + "-wal")
        wal.write_bytes(b"stale")
        restore(self.snap, self.restored)
        self.assertFalse(wal.exists())
        connection = sqlite3.connect(self.restored)
        self.assertEqual(connection.execute("SELECT count(*) FROM t").fetchone()[0], 1)
        connection.close()

    def test_restore_rejects_corrupt_backup(self):
        self.snap.write_bytes(b"not a database")
        with self.assertRaises(SystemExit):
            restore(self.snap, self.restored)

    def test_restore_rejects_schema_mismatch_and_keeps_target(self):
        backup(self.source, self.snap)
        connection = sqlite3.connect(self.restored)
        connection.execute("CREATE TABLE other (id INTEGER PRIMARY KEY)")
        connection.commit()
        connection.close()
        original = self.restored.read_bytes()
        with self.assertRaises(SystemExit):
            restore(self.snap, self.restored)
        self.assertEqual(self.restored.read_bytes(), original)

    def test_restore_keeps_pre_restore_rollback_copy(self):
        backup(self.source, self.snap)
        connection = sqlite3.connect(self.restored)
        connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        connection.execute("INSERT INTO t VALUES (2, zeroblob(64))")
        connection.commit()
        connection.close()
        restore(self.snap, self.restored)
        rollback = Path(f"{self.restored}.pre-restore")
        self.assertTrue(rollback.exists())
        rollback_connection = sqlite3.connect(rollback)
        self.assertEqual(
            rollback_connection.execute("SELECT id FROM t").fetchone()[0], 2
        )
        rollback_connection.close()

    def test_restore_preserves_inputs_across_rollback_and_interrupted_retry(self):
        backup(self.source, self.snap)
        restore(self.snap, self.restored)
        with closing(sqlite3.connect(self.restored)) as db:
            db.execute("UPDATE t SET id=2")
            db.commit()
        restore(self.snap, self.restored)
        rollback = Path(f"{self.restored}.pre-restore")
        originals = {p: p.read_bytes() for p in (self.snap, rollback)}
        with patch("restore_store.os.replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                restore(rollback, self.restored)
        snapshots = list(self.restored.parent.glob("*.pre-restore*"))
        self.assertEqual(len(snapshots), 2)
        originals.update({p: p.read_bytes() for p in snapshots if p not in originals})
        restore(rollback, self.restored)
        restore(rollback, self.restored)
        self.assertEqual(len(list(self.restored.parent.glob("*.pre-restore*"))), 4)
        for path, content in originals.items():
            self.assertEqual(path.read_bytes(), content)
        with closing(sqlite3.connect(self.restored)) as db:
            self.assertEqual(db.execute("SELECT id FROM t").fetchall(), [(2,)])

    def test_restore_rejects_hard_link_to_input_or_sidecar(self):
        backup(self.source, self.snap)
        original = self.snap.read_bytes()
        for destination in (self.restored, Path(f"{self.restored}-wal")):
            os.link(self.snap, destination)
            with self.assertRaises(SystemExit):
                restore(self.snap, self.restored)
            self.assertEqual(destination.read_bytes(), original)
            destination.unlink()

    def test_restore_rollback_snapshot_includes_committed_wal_transactions(self):
        backup(self.source, self.snap)
        connection = sqlite3.connect(self.restored)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB)")
        connection.execute("INSERT INTO t VALUES (2, zeroblob(64))")
        connection.commit()
        connection.close()

        crash_writer = (
            "import os, sqlite3, sys; "
            "db = sqlite3.connect(sys.argv[1]); "
            "db.execute('PRAGMA wal_autocheckpoint=0'); "
            "db.execute('INSERT INTO t VALUES (3, zeroblob(32))'); "
            "db.commit(); os._exit(0)"
        )
        subprocess.run([sys.executable, "-c", crash_writer, str(self.restored)], check=True)
        self.assertTrue(Path(f"{self.restored}-wal").exists())

        restore(self.snap, self.restored)

        rollback = sqlite3.connect(f"{self.restored}.pre-restore")
        self.assertEqual(rollback.execute("SELECT id FROM t ORDER BY id").fetchall(), [(2,), (3,)])
        rollback.close()

    def test_restore_retires_all_snapshot_capabilities_without_changing_backup(self):
        sys.path.insert(0, str(SERVICES / "secure_ciphertext_service"))
        import base64
        import json
        import time
        from online_card_store import OnlineCardStore
        sys.path.insert(0, str(SERVICES / "secure_ciphertext_service/tests"))
        from online_card_test_support import solve_body
        route = base64.urlsafe_b64encode(bytes([1]) * 16).decode().rstrip("=")
        token = base64.urlsafe_b64encode(bytes([2]) * 32).decode().rstrip("=")
        online = OnlineCardStore(self.source)
        expires = int(time.time()) + 100
        address = f"{expires}/{route}"
        body = solve_body(online, {"routes": [route], "expires": expires}, token)
        self.assertEqual(online.provision(body, token)[0], 204)
        backup(self.source, self.snap)
        original = self.snap.read_bytes()
        restore(self.snap, self.restored)
        restored = OnlineCardStore(self.restored)
        self.assertEqual(restored.transact("PUT", address, "", b"return")[0], 410)
        self.assertEqual(restored.provision(body, token)[0], 503)
        metadata = json.dumps({"routes": [route], "expires": expires}).encode()
        self.assertEqual(restored.challenge(metadata, token)[0], 503)
        self.assertEqual(restored.transact("GET", address, token, b"")[0], 410)
        self.assertEqual(self.snap.read_bytes(), original)

    def test_online_restore_quarantines_routes_created_after_snapshot(self):
        sys.path.insert(0, str(SERVICES / "secure_ciphertext_service"))
        sys.path.insert(0, str(SERVICES / "secure_ciphertext_service/tests"))
        import base64
        import json
        import time
        from online_card_store import OnlineCardStore
        from online_card_test_support import solve_body
        now = int(time.time())
        token = base64.urlsafe_b64encode(bytes([2]) * 32).decode().rstrip("=")
        route = base64.urlsafe_b64encode(bytes([4]) * 16).decode().rstrip("=")
        store = OnlineCardStore(self.source)
        backup(self.source, self.snap)
        metadata = {"routes": [route], "expires": now + 86400}
        proof = solve_body(store, metadata, token)
        self.assertEqual(store.provision(proof, token)[0], 204)
        address = f"{metadata['expires']}/{route}"
        with patch("restore_store.time.time", return_value=now):
            restore(self.snap, self.restored)
        restored = OnlineCardStore(self.restored)
        self.assertEqual(restored.transact("PUT", address, "", b"stale")[0], 404)
        self.assertEqual(restored.provision(proof, token)[0], 503)
        self.assertEqual(restored.challenge(json.dumps(metadata).encode(), token)[0], 503)
        with patch("online_card_store.time.time", return_value=now + 86401):
            self.assertEqual(restored.transact("PUT", address, "", b"stale")[0], 410)
            metadata["expires"] = now + 86500
            fresh = solve_body(restored, metadata, token)
            self.assertEqual(restored.provision(fresh, token)[0], 204)
        # Durable time floor also prevents wall-clock rollback reviving it.
        self.assertEqual(OnlineCardStore(self.restored).transact("PUT", address, "", b"stale")[0], 410)


if __name__ == "__main__":
    unittest.main()
