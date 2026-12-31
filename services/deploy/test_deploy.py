"""Regression tests for the F-010 deployment tooling."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stdout
from datetime import datetime
from io import StringIO
from threading import Barrier
import base64
import json
import os
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

DEPLOY = Path(__file__).resolve().parent
SERVICES = DEPLOY.parent
sys.path.insert(0, str(DEPLOY))
sys.path.insert(0, str(SERVICES))
sys.path.insert(0, str(SERVICES / "secure_ciphertext_service"))

from store import CiphertextStore, MAX_LIFETIME_SECONDS
from relay_store import RelayStore, MAX_LIFETIME as RELAY_TTL
from online_card_store import OnlineCardStore, MAX_LIFETIME as CARD_TTL
from secure_rendezvous.store import RendezvousStore, MAX_TTL

from backup_store import backup
from restore_store import restore


class ProbeContractTests(unittest.TestCase):
    def test_bootstrap_and_legacy_routes(self):
        from proxy_smoke import mailbox_route
        route = base64.urlsafe_b64encode(bytes(range(16))).decode().rstrip("=")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "route"
            for data in (route, json.dumps({"version": 1, "route": route, "bytes": 8})):
                target.write_text(data, encoding="ascii")
                self.assertEqual(mailbox_route(target), route)
            target.write_text(json.dumps({"version": True, "route": route, "bytes": 8}))
            with self.assertRaises(ValueError):
                mailbox_route(target)

    def test_failed_status_cannot_pass_in_optimized_python(self):
        code = """
import deploy_smoke as smoke
import ssl
smoke._context = lambda _: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
smoke._status = lambda *args: 500
smoke.main()
"""
        for flags in ([], ["-O"]):
            run = subprocess.run([sys.executable, *flags, "-c", code, "--certificate", "unused"],
                                 cwd=DEPLOY, capture_output=True, timeout=15)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(b"rendezvous=500 ciphertext=500", run.stderr)
            self.assertNotIn(b"204", run.stdout)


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
        self._mailbox(self.source, 1, 128)

    @staticmethod
    def _mailbox(path, row, size):
        CiphertextStore(path)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("INSERT INTO slots(rowid,route,size,expires,state,body) "
                       "VALUES (?,randomblob(32),?,0,1,zeroblob(?))", (row, size, size))

    def tearDown(self):
        self.directory.cleanup()

    def test_restore_rejects_orphaned_hot_journal_before_publication(self):
        CiphertextStore(self.restored)
        for path, expiry in ((self.source, 11), (self.restored, 22)):
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("DELETE FROM slots")
                db.executemany("INSERT INTO slots VALUES (randomblob(32),4096,?,1,zeroblob(4096))",
                               [(expiry,)] * 100)
        backup(self.source, self.snap)
        writer = (
            "import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1]); "
            "db.execute('PRAGMA journal_mode=DELETE'); db.execute('PRAGMA cache_size=4'); "
            "db.execute('BEGIN IMMEDIATE'); db.execute('UPDATE slots SET expires=33'); os._exit(0)"
        )
        subprocess.run([sys.executable, "-c", writer, str(self.restored)], check=True, timeout=10)
        journal = Path(f"{self.restored}-journal")
        original = journal.read_bytes()
        self.assertGreater(len(original), 512)
        self.assertNotEqual(original[:8], bytes(8))
        self.restored.rename(self.restored.with_suffix(".old"))
        with self.assertRaisesRegex(SystemExit, "journal"):
            restore(self.snap, self.restored)
        self.assertFalse(self.restored.exists())
        self.assertEqual(journal.read_bytes(), original)
        journal.rename(journal.with_suffix(".old-journal"))
        restore(self.snap, self.restored)
        with closing(sqlite3.connect(self.restored)) as db:
            self.assertEqual(db.execute("SELECT expires,state,body FROM slots").fetchall(), [(11, 2, None)] * 100)

    def test_rejects_empty_unknown_incomplete_or_wrong_version_snapshots(self):
        for case in ("zero", "empty", "foreign", "incomplete", "version"):
            with self.subTest(case=case):
                bad = self.source.with_name(case + ".sqlite3")
                bad.touch()
                if case == "version":
                    CiphertextStore(bad)
                if case != "zero":
                    with closing(sqlite3.connect(bad)) as db:
                        db.execute("PRAGMA user_version=2" if case == "version" else "PRAGMA user_version=1")
                        if case == "foreign":
                            db.execute("CREATE TABLE other(id INTEGER)")
                        if case == "incomplete":
                            db.execute("CREATE TABLE slots(state INTEGER,body BLOB)")
                for action in (backup, restore):
                    target = bad.with_suffix("." + action.__name__)
                    with self.assertRaisesRegex(SystemExit, "schema"):
                        action(bad, target)
                    self.assertFalse(target.exists())
                self.assertEqual(list(bad.parent.glob(".cvt-*")), [])

    @staticmethod
    def _initialize(factory, path):
        service = factory(path)
        if isinstance(service, RendezvousStore):
            service.close()

    def test_empty_initialized_service_stores_are_valid(self):
        for factory in (CiphertextStore, RelayStore, OnlineCardStore, RendezvousStore):
            with self.subTest(store=factory.__name__):
                path = self.source.with_name(factory.__name__ + ".sqlite3")
                self._initialize(factory, path)
                snapshot = path.with_suffix(".backup")
                target = path.with_suffix(".restored")
                backup(path, snapshot)
                restore(snapshot, target)
                self._initialize(factory, target)
                with closing(sqlite3.connect(target)) as db:
                    self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_failed_store_setup_closes_connections_immediately(self):
        connect = sqlite3.connect
        opened = []

        def capture(*args, **kwargs):
            kwargs["timeout"] = 0
            db = connect(*args, **kwargs)
            opened.append(db)  # Keep a reference so GC cannot mask a leaked handle.
            return db

        for factory in (CiphertextStore, RelayStore, OnlineCardStore, RendezvousStore):
            for fault in ("corrupt", "locked"):
                with self.subTest(store=factory.__name__, fault=fault):
                    path = self.source.with_name(f"{factory.__name__}-{fault}.db")
                    if fault == "corrupt":
                        path.write_bytes(b"invalid database")
                    try:
                        with closing(connect(path)) as blocker:
                            if fault == "locked":
                                blocker.execute("BEGIN EXCLUSIVE")
                            with patch.object(sqlite3, "connect", side_effect=capture):
                                with self.assertRaises(sqlite3.DatabaseError):
                                    factory(path)
                        self.assertEqual(len(opened), 1)
                        with self.assertRaises(sqlite3.ProgrammingError):
                            opened[0].execute("SELECT 1")
                        if sys.platform == "win32":
                            import _winapi
                            handle = _winapi.CreateFile(str(path), _winapi.GENERIC_READ, 0, 0,
                                                       _winapi.OPEN_EXISTING, 0, 0)
                            _winapi.CloseHandle(handle)
                    finally:
                        while opened:
                            opened.pop().close()

    def test_restored_mailbox_reopens_with_compatible_column_changes(self):
        for variant in ("nullable", "default", "reordered", "legacy"):
            with self.subTest(variant=variant):
                path = self.source.with_name(f"{variant}.sqlite3")
                CiphertextStore(path)
                with closing(sqlite3.connect(path)) as db, db:
                    if variant == "nullable":
                        db.execute("ALTER TABLE service_clock ADD COLUMN note TEXT")
                    elif variant == "default":
                        db.execute("ALTER TABLE service_clock ADD COLUMN note TEXT NOT NULL DEFAULT 'ok'")
                    else:
                        db.execute("DROP TABLE service_clock")
                        if variant == "reordered":
                            db.execute("CREATE TABLE service_clock (floor INTEGER NOT NULL, id INTEGER PRIMARY KEY)")
                    db.execute("ALTER TABLE slots ADD COLUMN note TEXT")
                snap = path.with_suffix(".snapshot")
                target = path.with_suffix(".target")
                CiphertextStore(target)
                backup(path, snap)
                restore(snap, target)
                reopened = CiphertextStore(target)
                fixed = base64.urlsafe_b64encode(bytes([1]) * 16).decode().rstrip("=")
                self.assertEqual(reopened.provision_fixed(fixed, 4, 60), fixed)
                route = reopened.provision(4, 60)
                self.assertEqual(reopened.transact("PUT", route, b"test")[0], 201)
                self.assertEqual(CiphertextStore(target).transact("GET", route), (200, b"test"))
                with closing(sqlite3.connect(target)) as db:
                    self.assertEqual(db.execute("SELECT id FROM service_clock").fetchall(), [(1,)])

    def test_restored_mailbox_expiry_preserves_live_bodies_and_limits_each_batch(self):
        for variant in ("default", "shared_rowid", "null_rowid", "without_rowid"):
            with self.subTest(variant=variant):
                path = self.source.with_name(f"{variant}.sqlite3")
                CiphertextStore(path)
                with closing(sqlite3.connect(path)) as db, db:
                    if variant == "shared_rowid":
                        db.execute("ALTER TABLE slots ADD COLUMN rowid INTEGER NOT NULL DEFAULT 0")
                    elif variant == "null_rowid":
                        db.execute("ALTER TABLE slots ADD COLUMN rowid INTEGER")
                    elif variant == "without_rowid":
                        schema = db.execute("SELECT sql FROM sqlite_master WHERE name='slots'").fetchone()[0]
                        db.execute("DROP TABLE slots")
                        db.execute(schema + " WITHOUT ROWID")
                snapshot = path.with_suffix(".backup")
                backup(path, snapshot)
                for trigger, limit in (("fixed", 256), ("batch", 256), ("sweep", 32)):
                    with self.subTest(trigger=trigger):
                        target = path.with_suffix(f".{trigger}")
                        restore(snapshot, target)
                        self._check_expiry_batch(CiphertextStore(target), trigger, limit)

    def _check_expiry_batch(self, store, trigger, limit):
        # All routes are issued after restore, which deliberately retires old capabilities.
        with patch("store.time.time", return_value=int(time.time()) + 60) as clock:
            expired = store.provision_batch([4] * (limit + 1), 1)
            with closing(sqlite3.connect(store.path)) as db, db:
                db.execute("UPDATE slots SET state=1, body=zeroblob(size) WHERE state=0")
            live = store.provision(4, 60)
            self.assertEqual(store.transact("PUT", live, b"live"), (201, b""))
            clock.return_value += 2
            if trigger == "fixed":
                store.provision_fixed("AQ" + "A" * 20, 4, 60)
            elif trigger == "batch":
                store.provision_batch([4, 4], 60)
            else:
                self.assertTrue(store.sweep_expired(budget_seconds=0))
            self.assertEqual(store.transact("GET", live), (200, b"live"))
            retired_count = "SELECT count(*) FROM slots WHERE state=2 AND body IS NULL"
            with closing(sqlite3.connect(store.path)) as db:
                self.assertEqual(db.execute(retired_count).fetchone(), (limit,))
            self.assertFalse(store.sweep_expired())
            with closing(sqlite3.connect(store.path)) as db:
                self.assertEqual(db.execute(retired_count).fetchone(), (len(expired),))
            self.assertEqual(store.transact("GET", live), (200, b"live"))
            self.assertEqual(store.transact("PUT", expired[0], b"test"), (410, b""))
            with self.assertRaises(ValueError):
                store.provision_fixed(expired[0], 4, 60)

    def test_incompatible_columns_block_backup_and_restore(self):
        clock = "CREATE TABLE service_clock (id INTEGER PRIMARY KEY, floor INTEGER NOT NULL, "
        variants = (
            ("service_clock", clock + "note TEXT NOT NULL)"),
            ("service_clock", clock + "note TEXT NOT NULL DEFAULT NULL)"),
            ("service_clock", "CREATE TABLE service_clock (id INTEGER, floor INTEGER NOT NULL)"),
            ("service_clock", "CREATE VIEW service_clock AS SELECT 1 AS id, 0 AS floor"),
            ("slots", "CREATE TABLE slots (route BLOB PRIMARY KEY, size INTEGER, expires INTEGER, "
                      "state INTEGER, body BLOB NOT NULL)"),
        )
        for index, (table, definition) in enumerate(variants):
            with self.subTest(definition=definition):
                source = self.source.with_name(f"changed-{index}.sqlite3")
                snapshot = source.with_suffix(".backup")
                target = self.source.with_name(f"old-{index}.sqlite3")
                CiphertextStore(source)
                with closing(sqlite3.connect(source)) as db:
                    db.execute(f"DROP TABLE {table}")
                    db.execute(definition)
                self._mailbox(target, 2, 32)
                original = target.read_bytes()
                for action, destination in ((backup, snapshot), (restore, target)):
                    with self.assertRaisesRegex(SystemExit, "schema"):
                        action(source, destination)
                self.assertFalse(snapshot.exists())
                self.assertEqual(target.read_bytes(), original)
                self.assertEqual(list(self.source.parent.glob("*.pre-restore*")), [])
                self.assertEqual(list(self.source.parent.glob(".cvt-*")), [])

    def test_restored_relay_and_rendezvous_accept_nullable_extensions(self):
        def encoded(length, value):
            return base64.urlsafe_b64encode(bytes([value]) * length).decode().rstrip("=")

        for factory, table in ((RelayStore, "grants"), (RendezvousStore, "allocation_state")):
            with self.subTest(table=table):
                source = self.source.with_name(f"{table}.sqlite3")
                service = factory(source)
                if isinstance(service, RendezvousStore):
                    service.close()
                with closing(sqlite3.connect(source)) as db:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN note TEXT")
                snapshot = source.with_suffix(".backup")
                target = source.with_suffix(".restored")
                backup(source, snapshot)
                restore(snapshot, target)
                reopened = factory(target)
                if isinstance(reopened, RendezvousStore):
                    with closing(reopened):
                        reopened.create(bytes([1]) * 32)
                else:
                    reopened.provision(sender_binding=encoded(32, 1), recipient_binding=encoded(32, 2),
                                       generation=encoded(16, 3), size=4, lifetime=300)

    def test_restored_rooms_ignore_offer_and_flag_defaults(self):
        source = self.source.with_name("rooms.sqlite3")
        self._initialize(RendezvousStore, source)
        self._initialize(RendezvousStore, self.restored)
        with closing(sqlite3.connect(source)) as db:
            schema = db.execute("SELECT sql FROM sqlite_master WHERE name='rooms'").fetchone()[0]
            db.execute("DROP TABLE rooms")
            db.execute(schema.replace("DEFAULT 0", "DEFAULT 1").replace("_offer BLOB", "_offer BLOB DEFAULT X''"))
        backup(source, self.snap)
        restore(self.snap, self.restored)
        with closing(RendezvousStore(self.restored)) as store:
            binding = bytes(range(32))
            room = store.create(binding)
            store.put(room.route, room.creator_token, binding, b"creator")
            store.put(room.route, room.peer_token, binding, b"peer")
            self.assertEqual(store.get(room.route, room.creator_token, binding), b"peer")
            self.assertEqual(store.get(room.route, room.peer_token, binding), b"creator")

    def test_numeric_columns_must_preserve_integer_writes_even_when_empty(self):
        for factory, table, column, kind in (
            (CiphertextStore, "service_clock", "floor", "TEXT"),
            (RelayStore, "service_clock", "floor", "BLOB"),
            (RendezvousStore, "allocation_state", "next_route", "TEXT"),
            (RendezvousStore, "rooms", "creator_deleted", "TEXT"),
            (RendezvousStore, "rooms", "peer_fetched", "REAL"),
            (CiphertextStore, "slots", "size", "VARCHAR(20)"),
            (RelayStore, "grants", "expires", "DOUBLE"),
            (OnlineCardStore, "metadata", "retired_until", "TEXT"),
            (OnlineCardStore, "entries", "state", "CLOB"),
        ):
            with self.subTest(table=table, column=column):
                source = self.source.with_name(f"{factory.__name__}-{table}-{column}.db")
                target = source.with_suffix(".target")
                self._initialize(factory, source)
                self._initialize(factory, target)
                original = target.read_bytes()
                with closing(sqlite3.connect(source)) as db, db:
                    schema = db.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()[0]
                    self.assertIn(f"{column} INTEGER", schema)
                    db.execute(f"ALTER TABLE {table} RENAME TO old_table")
                    suffix = " STRICT" if kind == "BLOB" else ""
                    db.execute(schema.replace(f"{column} INTEGER", f"{column} {kind}") + suffix)
                    if table != "service_clock":
                        db.execute(f"INSERT INTO {table} SELECT * FROM old_table")
                    db.execute("DROP TABLE old_table")
                for action, destination in ((backup, source.with_suffix(".backup")), (restore, target)):
                    with self.subTest(action=action.__name__), self.assertRaisesRegex(SystemExit, "schema"):
                        action(source, destination)
                self.assertFalse(source.with_suffix(".backup").exists())
                self.assertEqual(target.read_bytes(), original)
                self.assertFalse(Path(f"{target}.pre-restore").exists())

    def test_restore_rejects_non_integer_values_in_integer_columns(self):
        with closing(sqlite3.connect(self.source)) as db, db:
            db.execute("UPDATE slots SET expires='invalid'")
        CiphertextStore(self.restored)
        original = self.restored.read_bytes()
        with self.assertRaisesRegex(SystemExit, "integer"):
            backup(self.source, self.snap)
        with self.assertRaisesRegex(SystemExit, "integer"):
            restore(self.source, self.restored)
        self.assertFalse(self.snap.exists())
        self.assertEqual(self.restored.read_bytes(), original)

    @staticmethod
    def _strict_table(path, table, column, kind):
        with closing(sqlite3.connect(path)) as db, db:
            schema = db.execute("SELECT sql FROM sqlite_master WHERE name=?", (table,)).fetchone()[0]
            declaration = f"{column} BLOB"
            if declaration not in schema:
                raise AssertionError(declaration)
            db.execute(f"DROP TABLE {table}")
            db.execute(schema.replace(declaration, f"{column} {kind}") + " STRICT")

    def test_strict_binary_columns_reject_text_before_publication(self):
        for factory, table, column in (
            (CiphertextStore, "slots", "body"),
            (RelayStore, "grants", "sender_binding"),
            (OnlineCardStore, "entries", "body"),
            (RendezvousStore, "rooms", "creator_offer"),
            (RendezvousStore, "rooms", "peer_offer"),
        ):
            with self.subTest(table=table, column=column):
                source = self.source.with_name(f"{table}-{column}.db")
                target = source.with_suffix(".target")
                self._initialize(factory, source)
                self._initialize(factory, target)
                self._strict_table(source, table, column, "TEXT")
                original = target.read_bytes()
                for action, destination in ((backup, source.with_suffix(".backup")), (restore, target)):
                    with self.subTest(action=action.__name__), self.assertRaisesRegex(SystemExit, "schema"):
                        action(source, destination)
                self.assertFalse(source.with_suffix(".backup").exists())
                self.assertEqual(target.read_bytes(), original)
                self.assertFalse(Path(f"{target}.pre-restore").exists())

    def test_restored_strict_binary_columns_round_trip_bytes(self):
        payload = b"\xff\x00example"
        for factory, table, column in ((CiphertextStore, "slots", "body"),
                                       (RendezvousStore, "rooms", "creator_offer")):
            for kind in ("BLOB", "ANY"):
                with self.subTest(table=table, kind=kind):
                    source = self.source.with_name(f"{table}-{kind}.db")
                    target = source.with_suffix(".target")
                    self._initialize(factory, source)
                    self._initialize(factory, target)
                    self._strict_table(source, table, column, kind)
                    snapshot = source.with_suffix(".backup")
                    backup(source, snapshot)
                    restore(snapshot, target)
                    if factory is CiphertextStore:
                        store = factory(target)
                        route = store.provision(len(payload), 60)
                        self.assertEqual(store.transact("PUT", route, payload)[0], 201)
                        self.assertEqual(store.transact("GET", route), (200, payload))
                    else:
                        with closing(factory(target)) as store:
                            binding = bytes(range(32))
                            room = store.create(binding)
                            store.put(room.route, room.creator_token, binding, payload)
                            self.assertEqual(store.get(room.route, room.peer_token, binding), payload)

    def test_concurrent_restore_rejected_until_replace_then_retry_keeps_each_version(self):
        import restore_store

        def clock(path):
            with closing(sqlite3.connect(path)) as db:
                return db.execute("SELECT clock_floor,retired_until FROM metadata").fetchone()

        first = self.source.with_name("newer.db")
        second = self.source.with_name("older.db")
        now = int(time.time())
        for path, floor in ((first, now + 3600), (second, now + 60), (self.restored, now)):
            OnlineCardStore(path)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE metadata SET clock_floor=?", (floor,))
        initial = clock(self.restored)
        replace = os.replace
        copy = restore_store.snapshot_database
        command = [sys.executable, "-B", str(DEPLOY / "restore_store.py"),
                   "--backup", str(second), "--target", str(self.restored)]

        def compete(target=self.restored, reason=b"restore already in progress"):
            result = subprocess.run([*command[:-1], str(target)], capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(reason, result.stderr)
            self.assertEqual(clock(self.restored), initial)

        def before_snapshot(source, destination, *, label):
            if source == self.restored:
                compete()
            state = copy(source, destination, label=label)
            if source == self.restored and os.name == "nt":
                original = source.read_bytes()
                compete(source.with_name(source.name.upper()))
                for suffix in (".", " "):
                    compete(Path(f"{source}{suffix}"), b"Windows target")
                self.assertEqual(source.read_bytes(), original)
                self.assertFalse(Path(f"{source}.pre-restore").exists())
            return state

        def before_replace(source, destination):
            compete()
            replace(source, destination)

        with (patch("restore_store.snapshot_database", side_effect=before_snapshot),
              patch("restore_store.os.replace", side_effect=before_replace)):
            restore(first, self.restored)
        newest = (now + 3600, now + 3600 + CARD_TTL)
        self.assertEqual(clock(self.restored), newest)
        subprocess.run(command, capture_output=True, timeout=10, check=True)
        self.assertEqual(clock(self.restored), newest)
        rollbacks = list(self.restored.parent.glob("*.pre-restore*"))
        self.assertCountEqual([clock(path) for path in rollbacks], [initial, newest])

    def _windows_short_name(self, target):
        import ctypes

        get_short = ctypes.WinDLL("kernel32", use_last_error=True).GetShortPathNameW
        size = get_short(str(target), None, 0)
        if not size:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_unicode_buffer(size)
        if not get_short(str(target), buffer, size):
            raise ctypes.WinError(ctypes.get_last_error())
        short = Path(buffer.value)
        if short.name.lower() == target.name.lower():
            self.skipTest("test volume does not generate 8.3 aliases")
        self.assertTrue(short.samefile(target))
        return short

    @unittest.skipUnless(os.name == "nt", "Windows 8.3 names")
    def test_short_name_restore_preserves_long_name_data_and_quarantine(self):
        target = self.source.with_name("monthly_report_store.db")
        OnlineCardStore(target)
        short = self._windows_short_name(target)
        OnlineCardStore(self.snap)
        floor = int(time.time()) + 3600
        with closing(sqlite3.connect(self.snap)) as db, db:
            db.execute("UPDATE metadata SET clock_floor=?", (floor,))
            db.execute("INSERT INTO entries(route,owner,expires,state,body) "
                       "VALUES(randomblob(32),randomblob(32),?,1,zeroblob(16))", (floor + 60,))

        result = subprocess.run(
            [sys.executable, "-B", str(DEPLOY / "restore_store.py"), "--backup", str(self.snap),
             "--target", str(short)], capture_output=True, timeout=10, encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(target.is_file())
        self.assertIn(f"restored={target};", result.stdout)
        rollback = Path(f"{target}.pre-restore")
        self.assertIn(f"rollback={rollback}", result.stdout)
        self.assertTrue(rollback.is_file())
        with closing(OnlineCardStore(target).connect()) as db:
            self.assertEqual(db.execute("SELECT expires,state,body FROM entries").fetchall(), [(floor + 60, 2, None)])
            self.assertEqual(db.execute("SELECT clock_floor,retired_until FROM metadata").fetchone(),
                             (floor, floor + CARD_TTL))
        with closing(sqlite3.connect(rollback)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM entries").fetchone(), (0,))

    @unittest.skipUnless(os.name == "nt", "Windows 8.3 names")
    def test_short_name_restore_checks_long_name_journal(self):
        target = self.source.with_name("monthly_report_store.db")
        self._mailbox(target, 2, 64)
        short = self._windows_short_name(target)
        original = target.read_bytes()
        journal = Path(f"{target}-journal")
        journal.write_bytes(b"existing journal")
        with self.assertRaisesRegex(SystemExit, "rollback journal"):
            restore(self.source, short)
        self.assertEqual(target.read_bytes(), original)
        self.assertEqual(journal.read_bytes(), b"existing journal")
        self.assertEqual(list(target.parent.glob("*.pre-restore*")), [])

    @unittest.skipUnless(os.name == "nt", "Windows 8.3 names")
    def test_long_and_short_names_share_restore_lock_in_both_directions(self):
        import restore_store

        copy = restore_store.snapshot_database
        for short_first in (False, True):
            with self.subTest(short_first=short_first):
                target = self.source.with_name(f"monthly_report_store_{short_first}.db")
                self._mailbox(target, 2, 64)
                short = self._windows_short_name(target)
                first, second = (short, target) if short_first else (target, short)
                original = target.read_bytes()
                competitors = []

                def after_snapshot(source, destination, *, label):
                    state = copy(source, destination, label=label)
                    if source.samefile(target):
                        result = subprocess.run(
                            [sys.executable, "-B", str(DEPLOY / "restore_store.py"), "--backup", str(self.source),
                             "--target", str(second)], capture_output=True, timeout=10,
                        )
                        competitors.append(result.returncode)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(b"restore already in progress", result.stderr)
                        self.assertEqual(target.read_bytes(), original)
                    return state

                with patch("restore_store.snapshot_database", side_effect=after_snapshot):
                    restore(self.source, first)
                self.assertEqual(len(competitors), 1)
                self.assertTrue(target.is_file())
                self.assertTrue(Path(f"{target}.pre-restore").is_file())

    @unittest.skipUnless(os.name == "nt", "Win32 path normalization")
    def test_windows_ambiguous_targets_cannot_bypass_journal_checks(self):
        for action in (backup, restore):
            for index, suffix in enumerate((".", " ", ". ")):
                with self.subTest(action=action.__name__, suffix=suffix):
                    target = self.source.with_name(f"{action.__name__}-{index}.db")
                    journal = Path(f"{target}-journal")
                    journal.write_bytes(b"existing journal")
                    with self.assertRaisesRegex(SystemExit, "Windows target"):
                        action(self.source, Path(f"{target}{suffix}"))
                    self.assertFalse(target.exists())
                    self.assertEqual(journal.read_bytes(), b"existing journal")
                    self.assertFalse(Path(f"{target}.pre-restore").exists())
                    self.assertEqual(list(target.parent.glob(".restore-*.lock")), [])
                    self.assertEqual(list(target.parent.glob(".cvt-*")), [])

    def test_cli_unicode_paths_match_published_files_and_rollback(self):
        def run(script, option, source, target, encoding):
            result = subprocess.run(
                [sys.executable, "-B", str(DEPLOY / script), option, str(source), "--target", str(target)],
                env={**os.environ, "PYTHONIOENCODING": encoding}, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.decode(encoding).splitlines()

        def rows(path):
            self.assertTrue(path.is_file())
            with closing(sqlite3.connect(path)) as db:
                return db.execute("SELECT rowid,state,length(body) FROM slots").fetchall()

        for encoding in ("utf-8", "cp936"):
            with self.subTest(encoding=encoding):
                root = self.source.parent / encoding
                snapshot = root / "备份\U0001f512.db"
                target = root / "恢复\U0001f512.db"
                rollback = Path(f"{target}.pre-restore")

                def displayed(path):
                    return str(path).encode(encoding, "backslashreplace").decode(encoding)

                output = run("backup_store.py", "--source", self.source, snapshot, encoding)
                self.assertEqual(rows(snapshot), [(1, 1, 128)])
                self.assertEqual(output, [f"backup={displayed(snapshot)} bytes={snapshot.stat().st_size}"])
                output = run("restore_store.py", "--backup", snapshot, target, encoding)
                self.assertEqual(rows(target), [(1, 2, None)])
                self.assertTrue(output[0].startswith(f"restored={displayed(target)};"))
                self.assertFalse(rollback.exists())
                with closing(sqlite3.connect(target)) as db, db:
                    db.execute("UPDATE slots SET rowid=2")
                output = run("restore_store.py", "--backup", snapshot, target, encoding)
                self.assertEqual(output[0], f"rollback={displayed(rollback)}")
                self.assertTrue(output[1].startswith(f"restored={displayed(target)};"))
                self.assertEqual(rows(rollback), [(2, 2, None)])
                self.assertEqual(rows(target), [(1, 2, None)])
                self.assertEqual(rows(snapshot), [(1, 1, 128)])

    def test_long_restore_names_keep_reopenable_rollback_versions(self):
        backup(self.source, self.snap)
        for length in (225, 226, 234, 247):
            with self.subTest(length=length):
                target = self.source.with_name("x" * (length - 3) + ".db")
                restore(self.snap, target)
                versions = []
                for row in (2, 3):
                    with closing(sqlite3.connect(target)) as db, db:
                        db.execute("UPDATE slots SET rowid=?", (row,))
                    output = StringIO()
                    with redirect_stdout(output):
                        restore(self.snap, target)
                    rollback = Path(output.getvalue().split("rollback=")[1].splitlines()[0])
                    self.assertLessEqual(len(rollback.name + "-journal"), 255)
                    versions.append(rollback)
                for row, rollback in enumerate(versions, start=2):
                    with closing(sqlite3.connect(rollback)) as db:
                        self.assertEqual(db.execute("SELECT rowid FROM slots").fetchall(), [(row,)])
                self.assertEqual(list(target.parent.glob(".cvt-*")), [])

    def test_publication_requires_space_for_sqlite_sidecars(self):
        target = self.source.with_name("x" * 245 + ".db")
        for action in (backup, restore):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(SystemExit, "filename"):
                action(self.source, target)
            self.assertFalse(target.exists())

    def test_snapshot_io_failure_is_not_reported_as_corruption(self):
        failure = sqlite3.OperationalError("disk I/O error")
        failure.sqlite_errorcode = sqlite3.SQLITE_IOERR_ACCESS
        failure.sqlite_errorname = "SQLITE_IOERR_ACCESS"
        with patch("sqlite_snapshot.sqlite3.connect", side_effect=failure):
            with self.assertRaisesRegex(SystemExit, "SQLITE_IOERR_ACCESS"):
                backup(self.source, self.snap)
        self.assertFalse(self.snap.exists())

    def test_restore_preserves_latest_clock_across_reopen(self):
        now = 1800000000
        for factory, table, column in (
            (CiphertextStore, "service_clock", "floor"),
            (RelayStore, "service_clock", "floor"),
            (RendezvousStore, "allocation_state", "clock_floor"),
            (OnlineCardStore, "metadata", "clock_floor"),
        ):
            for latest in ("target", "backup", "wall"):
                with self.subTest(store=factory.__name__, latest=latest):
                    source = self.source.with_name(f"{factory.__name__}-{latest}.db")
                    target = source.with_suffix(".target")
                    for path, origin in ((source, "backup"), (target, "target")):
                        self._initialize(factory, path)
                        with closing(sqlite3.connect(path)) as db, db:
                            db.execute(f"UPDATE {table} SET {column}=?", (now + 3600 if latest == origin else now,))
                    snapshot = source.with_suffix(".backup")
                    backup(source, snapshot)
                    with patch("restore_store.time.time", return_value=now + 3600 if latest == "wall" else now):
                        restore(snapshot, target)
                    with patch("time.time", return_value=now):
                        self._initialize(factory, target)
                    with closing(sqlite3.connect(target)) as db:
                        self.assertEqual(db.execute(f"SELECT {column} FROM {table}").fetchall(), [(now + 3600,)])
                        if factory is OnlineCardStore:
                            self.assertEqual(db.execute("SELECT retired_until FROM metadata").fetchone(),
                                             (now + 3600 + CARD_TTL,))

    def test_restore_installs_missing_or_empty_clock_with_target_floor(self):
        for factory in (CiphertextStore, RelayStore):
            for mode in ("missing", "empty"):
                with self.subTest(store=factory.__name__, mode=mode):
                    source = self.source.with_name(f"{factory.__name__}-{mode}.db")
                    target = source.with_suffix(".target")
                    factory(source)
                    factory(target)
                    with closing(sqlite3.connect(source)) as db, db:
                        db.execute("DROP TABLE service_clock" if mode == "missing" else "DELETE FROM service_clock")
                    with closing(sqlite3.connect(target)) as db, db:
                        db.execute("UPDATE service_clock SET floor=1800003600")
                    with patch("time.time", return_value=1800000000):
                        restore(source, target)
                        factory(target)
                    with closing(sqlite3.connect(target)) as db:
                        self.assertEqual(db.execute("SELECT id,floor FROM service_clock").fetchall(), [(1, 1800003600)])

    def test_online_restore_keeps_longer_quarantine_and_reports_first_allowed_second(self):
        now = 1800000000
        route = base64.urlsafe_b64encode(bytes([1]) * 16).decode().rstrip("=")
        token = base64.urlsafe_b64encode(bytes([2]) * 32).decode().rstrip("=")
        for latest in ("target", "backup", "new"):
            with self.subTest(latest=latest):
                source = self.source.with_name(f"card-{latest}.db")
                target = source.with_suffix(".target")
                for path, origin in ((source, "backup"), (target, "target")):
                    OnlineCardStore(path)
                    with closing(sqlite3.connect(path)) as db, db:
                        db.execute("UPDATE metadata SET clock_floor=?, retired_until=?",
                                   (now, now + CARD_TTL + 100 if latest == origin else 0))
                output = StringIO()
                with patch("time.time", return_value=now), redirect_stdout(output):
                    restore(source, target)
                stamp = output.getvalue().split("contact_card_issuance_resumes_utc=")[1].splitlines()[0]
                resume = int(datetime.fromisoformat(stamp).timestamp())
                expected = now + CARD_TTL + (0 if latest == "new" else 100) + 1
                self.assertEqual(resume, expected)
                online = OnlineCardStore(target)
                body = json.dumps({"routes": [route], "expires": resume + 60}).encode()
                for second, status in ((resume - 1, 503), (resume, 200), (resume + 1, 200)):
                    with patch("time.time", return_value=second):
                        self.assertEqual(online.challenge(body, token)[0], status)

    def test_invalid_clocks_block_backup_and_restore_before_publication(self):
        for factory, table, column, ttl in (
            (CiphertextStore, "service_clock", "floor", MAX_LIFETIME_SECONDS),
            (RelayStore, "service_clock", "floor", RELAY_TTL),
            (RendezvousStore, "allocation_state", "clock_floor", MAX_TTL),
            (OnlineCardStore, "metadata", "clock_floor", CARD_TTL + 1),
        ):
            source = self.source.with_name(factory.__name__ + ".sqlite3")
            target = source.with_suffix(".target")
            self._initialize(factory, source)
            self._initialize(factory, target)
            original = target.read_bytes()
            for value in ("bad", b"123", 1.5, -1, 253402300800 - ttl, 253402300800, 2**63 - 1):
                with self.subTest(store=factory.__name__, value=value):
                    with closing(sqlite3.connect(source)) as db, db:
                        db.execute(f"UPDATE {table} SET {column}=? WHERE id=1", (value,))
                    for action, destination in ((backup, self.snap), (restore, target)):
                        with self.subTest(action=action.__name__), self.assertRaisesRegex(SystemExit, "clock"):
                            action(source, destination)
                    self.assertFalse(self.snap.exists())
                    self.assertEqual(target.read_bytes(), original)
                    self.assertEqual(list(source.parent.glob("*.pre-restore*")), [])
                    self.assertEqual(list(source.parent.glob(".cvt-*")), [])
            with self.subTest(store=factory.__name__, boundary="last valid second"):
                with closing(sqlite3.connect(source)) as db, db:
                    db.execute(f"UPDATE {table} SET {column}=? WHERE id=1", (253402300799 - ttl,))
                snapshot = source.with_suffix(".backup")
                backup(source, snapshot)
                fresh = source.with_suffix(".fresh")
                restore(snapshot, fresh)
                self._initialize(factory, fresh)

    def test_contact_card_utc_conversion_precedes_replacement(self):
        OnlineCardStore(self.snap)
        OnlineCardStore(self.restored)
        original = self.restored.read_bytes()
        with patch("restore_store.time.time", return_value=253402300800):
            with self.assertRaisesRegex(SystemExit, "clock"):
                restore(self.snap, self.restored)
        self.assertEqual(self.restored.read_bytes(), original)
        self.assertFalse(Path(f"{self.restored}.pre-restore").exists())

        for retired_until in ("bad", 253402300799):
            with self.subTest(retired_until=retired_until):
                with closing(sqlite3.connect(self.restored)) as db, db:
                    db.execute("UPDATE metadata SET retired_until=?", (retired_until,))
                original = self.restored.read_bytes()
                with self.assertRaisesRegex(SystemExit, "clock"):
                    restore(self.snap, self.restored)
                self.assertEqual(self.restored.read_bytes(), original)
                self.assertEqual(list(self.restored.parent.glob("*.pre-restore*")), [])

    def test_locked_input_times_out_and_discards_unpublished_snapshot(self):
        with closing(sqlite3.connect(self.source)) as writer:
            writer.execute("PRAGMA journal_mode=DELETE")
            writer.execute("BEGIN EXCLUSIVE")
            for script, option in (("backup_store.py", "--source"), ("restore_store.py", "--backup")):
                with self.subTest(script=script):
                    result = subprocess.run(
                        [sys.executable, "-B", str(DEPLOY / script), option, str(self.source),
                         "--target", str(self.restored)],
                        capture_output=True, timeout=8,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(b"busy", result.stderr)
                    self.assertFalse(self.restored.exists())
                    self.assertEqual(list(self.source.parent.glob(".cvt-*")), [])
        backup(self.source, self.snap)
        restore(self.snap, self.restored)

    def test_short_lock_released_during_backup_can_complete(self):
        from threading import Event
        from time import monotonic
        busy = Event()

        def observed_time():
            busy.set()
            return monotonic()

        with closing(sqlite3.connect(self.source)) as writer:
            writer.execute("PRAGMA journal_mode=DELETE")
            writer.execute("BEGIN EXCLUSIVE")
            with ThreadPoolExecutor(max_workers=1) as pool:
                with patch("sqlite_snapshot.time.monotonic", side_effect=observed_time):
                    job = pool.submit(backup, self.source, self.snap)
                    try:
                        self.assertTrue(busy.wait(timeout=4))
                    finally:
                        writer.rollback()
                    job.result(timeout=5)
        with closing(sqlite3.connect(self.snap)) as db:
            self.assertEqual(db.execute("SELECT size FROM slots").fetchone(), (128,))

    def test_restore_rechecks_for_journal_after_snapshot(self):
        import restore_store
        original = restore_store._retire_snapshot_capabilities
        journal = Path(f"{self.restored}-journal")

        def after_snapshot(path, state):
            result = original(path, state)
            journal.write_bytes(b"late journal")
            return result

        with patch("restore_store._retire_snapshot_capabilities", side_effect=after_snapshot):
            with self.assertRaisesRegex(SystemExit, "journal"):
                restore(self.source, self.restored)
        self.assertFalse(self.restored.exists())
        self.assertEqual(journal.read_bytes(), b"late journal")
        self.assertEqual(list(self.source.parent.glob(".cvt-*")), [])

    def test_backup_produces_consistent_copy(self):
        backup(self.source, self.snap)
        connection = sqlite3.connect(self.snap)
        self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(connection.execute("SELECT rowid, length(body) FROM slots").fetchall(), [(1, 128)])
        connection.close()

    def test_backup_refuses_orphaned_sidecars_without_touching_them(self):
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                stale = Path(f"{self.snap}{suffix}")
                stale.write_bytes(b"previous database")
                with self.assertRaises(SystemExit):
                    backup(self.source, self.snap)
                self.assertFalse(self.snap.exists())
                self.assertEqual(stale.read_bytes(), b"previous database")
                stale.unlink()

    def test_backup_refuses_real_wal_left_by_another_database(self):
        self._prepare_uncheckpointed_target()
        self.restored.unlink()
        sidecars = [Path(f"{self.restored}{suffix}") for suffix in ("-wal", "-shm")]
        original = [path.read_bytes() for path in sidecars]
        with self.assertRaises(SystemExit):
            backup(self.source, self.restored)
        self.assertFalse(self.restored.exists())
        self.assertEqual([path.read_bytes() for path in sidecars], original)
        clean = self.restored.with_name("clean.sqlite3")
        backup(self.source, clean)
        with closing(sqlite3.connect(clean.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT rowid FROM slots").fetchall(), [(1,)])

    def test_backup_rechecks_target_after_snapshot(self):
        stale = Path(f"{self.snap}-wal")
        connect = sqlite3.connect

        def connect_and_add_sidecar(*args, **kwargs):
            stale.write_bytes(b"late")
            return connect(*args, **kwargs)

        with patch("sqlite_snapshot.sqlite3.connect", side_effect=connect_and_add_sidecar):
            with self.assertRaises(SystemExit):
                backup(self.source, self.snap)
        self.assertFalse(self.snap.exists())
        self.assertEqual(stale.read_bytes(), b"late")
        self.assertEqual(list(self.snap.parent.glob(".cvt-backup-*")), [])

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
            self.assertEqual(db.execute("SELECT count(*) FROM slots").fetchone(), (1,))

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
        self.assertEqual(connection.execute("SELECT count(*) FROM slots").fetchone()[0], 1)
        connection.close()

    def test_restore_includes_input_wal_and_retires_its_capabilities(self):
        backup(self.source, self.snap)
        with closing(sqlite3.connect(self.snap)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA user_version=0")
        writer = (
            "import os, sqlite3, sys; "
            "db = sqlite3.connect(sys.argv[1]); "
            "db.execute('PRAGMA wal_autocheckpoint=0'); "
            "db.execute('INSERT INTO slots VALUES (randomblob(32),16,0,1,zeroblob(16))'); "
            "db.execute('PRAGMA user_version=1'); db.commit(); os._exit(0)"
        )
        subprocess.run([sys.executable, "-c", writer, str(self.snap)], check=True)
        self.assertGreater(Path(f"{self.snap}-wal").stat().st_size, 0)
        # The schema comparison must also use the version committed in the WAL.
        CiphertextStore(self.restored)
        with closing(sqlite3.connect(self.restored)) as db:
            db.execute("PRAGMA user_version=0")
        original = self.restored.read_bytes()
        with self.assertRaisesRegex(SystemExit, "schema"):
            restore(self.snap, self.restored)
        self.assertEqual(self.restored.read_bytes(), original)
        self.assertEqual(list(self.restored.parent.glob(".cvt-restore-*")), [])
        self.restored.unlink()
        restore(self.snap, self.restored)
        for path in (self.snap, self.restored):
            with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                self.assertEqual(db.execute("SELECT rowid FROM slots ORDER BY rowid").fetchall(), [(1,), (2,)])
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (1,))
                self.assertEqual(db.execute("SELECT state, length(body) FROM slots ORDER BY rowid").fetchall(),
                                 [(1, 128), (1, 16)] if path == self.snap else [(2, None), (2, None)])

    def test_restore_rejects_corrupt_backup(self):
        self.snap.write_bytes(b"not a database")
        with self.assertRaisesRegex(SystemExit, "integrity check failed"):
            restore(self.snap, self.restored)

    def test_restore_rejects_schema_mismatch_and_keeps_target(self):
        backup(self.source, self.snap)
        RelayStore(self.restored)
        original = self.restored.read_bytes()
        with self.assertRaises(SystemExit):
            restore(self.snap, self.restored)
        self.assertEqual(self.restored.read_bytes(), original)

    def test_restore_keeps_pre_restore_rollback_copy(self):
        backup(self.source, self.snap)
        self._mailbox(self.restored, 2, 64)
        restore(self.snap, self.restored)
        rollback = Path(f"{self.restored}.pre-restore")
        self.assertTrue(rollback.exists())
        rollback_connection = sqlite3.connect(rollback)
        self.assertEqual(
            rollback_connection.execute("SELECT rowid FROM slots").fetchone()[0], 2
        )
        rollback_connection.close()

    def test_restore_preserves_inputs_across_rollback_and_interrupted_retry(self):
        backup(self.source, self.snap)
        restore(self.snap, self.restored)
        with closing(sqlite3.connect(self.restored)) as db:
            db.execute("UPDATE slots SET rowid=2")
            db.commit()
        restore(self.snap, self.restored)
        rollback = Path(f"{self.restored}.pre-restore")
        originals = {p: p.read_bytes() for p in (self.snap, rollback)}
        with patch("restore_store.os.replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                restore(rollback, self.restored)

        def rollback_files():
            return [p for p in self.restored.parent.glob("*.pre-restore*")
                    if not p.name.endswith(("-wal", "-shm", "-journal"))]

        snapshots = rollback_files()
        self.assertEqual(len(snapshots), 2)
        originals.update({p: p.read_bytes() for p in snapshots if p not in originals})
        restore(rollback, self.restored)
        restore(rollback, self.restored)
        self.assertEqual(len(rollback_files()), 4)
        for path, content in originals.items():
            self.assertEqual(path.read_bytes(), content)
        with closing(sqlite3.connect(self.restored)) as db:
            self.assertEqual(db.execute("SELECT rowid FROM slots").fetchall(), [(2,)])

    def test_restore_rejects_hard_link_to_input_or_sidecar(self):
        backup(self.source, self.snap)
        original = self.snap.read_bytes()
        for destination in (self.restored, Path(f"{self.restored}-wal")):
            os.link(self.snap, destination)
            with self.assertRaises(SystemExit):
                restore(self.snap, self.restored)
            self.assertEqual(destination.read_bytes(), original)
            destination.unlink()

    def _prepare_uncheckpointed_target(self):
        backup(self.source, self.snap)
        self._mailbox(self.restored, 2, 64)

        crash_writer = (
            "import os, sqlite3, sys; "
            "db = sqlite3.connect(sys.argv[1]); "
            "db.execute('PRAGMA wal_autocheckpoint=0'); "
            "db.execute('UPDATE service_clock SET floor=2000000000'); "
            "db.execute('INSERT INTO slots VALUES (randomblob(32),32,0,1,zeroblob(32))'); "
            "db.commit(); os._exit(0)"
        )
        subprocess.run([sys.executable, "-c", crash_writer, str(self.restored)], check=True)
        self.assertTrue(Path(f"{self.restored}-wal").exists())

    def test_failed_publication_preserves_uncheckpointed_commits_at_original_path(self):
        self._prepare_uncheckpointed_target()
        with patch("restore_store.os.replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                restore(self.snap, self.restored)
        with closing(sqlite3.connect(self.restored)) as original:
            self.assertEqual(original.execute("SELECT rowid FROM slots ORDER BY rowid").fetchall(), [(2,), (3,)])

    def test_exit_before_publication_preserves_original_and_rollback(self):
        self._prepare_uncheckpointed_target()
        crash_restore = (
            "import sys, os, restore_store; from pathlib import Path; "
            "os.replace = lambda *args: os._exit(73); "
            "restore_store.restore(Path(sys.argv[1]), Path(sys.argv[2]))"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", crash_restore, str(self.snap), str(self.restored)],
            cwd=DEPLOY, timeout=15,
        )
        self.assertEqual(result.returncode, 73)
        for path in [self.restored, Path(f"{self.restored}.pre-restore")]:
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT rowid FROM slots ORDER BY rowid").fetchall(), [(2,), (3,)])
        # Abrupt process termination must not leave the recovery path locked.
        restore(self.snap, self.restored)

    def test_active_wal_reader_prevents_publication(self):
        self._prepare_uncheckpointed_target()
        with closing(sqlite3.connect(self.restored)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT rowid FROM slots").fetchall()
            with self.assertRaisesRegex(SystemExit, "stop all database users"):
                restore(self.snap, self.restored)
        with closing(sqlite3.connect(self.restored)) as original:
            self.assertEqual(original.execute("SELECT rowid FROM slots ORDER BY rowid").fetchall(), [(2,), (3,)])

    def test_restore_rollback_snapshot_includes_committed_wal_transactions(self):
        self._prepare_uncheckpointed_target()
        with patch("time.time", return_value=1800000000):
            restore(self.snap, self.restored)
        with closing(sqlite3.connect(self.restored)) as db:
            self.assertEqual(db.execute("SELECT floor FROM service_clock").fetchone(), (2000000000,))

        rollback = sqlite3.connect(f"{self.restored}.pre-restore")
        self.assertEqual(rollback.execute("SELECT rowid FROM slots ORDER BY rowid").fetchall(), [(2,), (3,)])
        rollback.close()

    def test_restore_retires_all_snapshot_capabilities_without_changing_backup(self):
        self.source = self.source.with_name("online.sqlite3")
        import json
        import time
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
        self.source = self.source.with_name("online.sqlite3")
        sys.path.insert(0, str(SERVICES / "secure_ciphertext_service/tests"))
        import json
        import time
        from online_card_test_support import solve_body
        now = int(time.time())
        token = base64.urlsafe_b64encode(bytes([2]) * 32).decode().rstrip("=")
        route = base64.urlsafe_b64encode(bytes([4]) * 16).decode().rstrip("=")
        store = OnlineCardStore(self.source)
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("ALTER TABLE entries ADD COLUMN note TEXT")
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
