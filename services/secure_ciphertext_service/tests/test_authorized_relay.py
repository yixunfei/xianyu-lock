from __future__ import annotations

import base64
import concurrent.futures
import argparse
from contextlib import closing
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from relay_store import RelayStore, canonical
from relay_cli import provision_relay, relay_path
import test_service as network


def encoded(size, byte):
    return base64.urlsafe_b64encode(bytes([byte]) * size).decode().rstrip("=")


def provision(store, **overrides):
    return store.provision(**(dict(sender_binding=encoded(32, 1),
        recipient_binding=encoded(32, 2), generation=encoded(16, 3),
        size=4, lifetime=300) | overrides))


def transact(store, grant, method, body=b"", **overrides):
    value = dict(grant, **overrides)
    return store.transact(method, value["route"], value["token"],
        value["bindingDigest"], value["generation"], body)


class ScopedStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / "relay.db"
        self.store = RelayStore(self.path)
        self.sender, self.recipient = provision(self.store)

    def tearDown(self):
        self.directory.cleanup()

    def test_clock_rollback_after_rejected_binding_and_reopen(self):
        with patch("relay_store.time.time", return_value=4_000_000_000):
            self.assertEqual(transact(self.store, self.sender, "HEAD", bindingDigest=encoded(32, 9))[0], 403)
        with patch("relay_store.time.time", return_value=100):
            self.assertEqual(transact(RelayStore(self.path), self.sender, "PUT", b"abcd")[0], 410)

    def test_permissions_binding_and_restart(self):
        self.assertEqual(transact(self.store, self.recipient, "PUT", b"abcd")[0], 403)
        self.assertEqual(transact(self.store, self.sender, "GET")[0], 403)
        for changed in ({"token": encoded(32, 9)}, {"bindingDigest": encoded(32, 9)},
                        {"generation": encoded(16, 9)}):
            self.assertEqual(transact(self.store, self.sender, "PUT", b"abcd", **changed)[0], 403)
        self.assertEqual(transact(self.store, self.sender, "PUT", b"abc")[0], 400)
        self.assertEqual(transact(self.store, self.sender, "PUT", b"abcd")[0], 201)
        reopened = RelayStore(self.path)
        self.assertEqual(transact(reopened, self.recipient, "GET"), (200, b"abcd"))
        self.assertEqual(transact(reopened, self.sender, "PUT", b"efgh")[0], 412)

    def test_revocation_survives_restart_and_wins_against_late_put(self):
        self.assertEqual(transact(self.store, self.recipient, "DELETE")[0], 204)
        self.assertEqual(transact(RelayStore(self.path), self.sender, "PUT", b"abcd")[0], 410)
        self.assertEqual(transact(self.store, self.sender, "DELETE")[0], 204)

    def test_concurrent_writes_and_delete_cannot_resurrect_grant(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda value: transact(self.store, self.sender, "PUT", value)[0],
                                        [b"aaaa", b"bbbb", b"cccc", b"dddd"]))
        self.assertEqual(results.count(201), 1)
        self.assertEqual(results.count(412), 3)
        self.assertEqual(transact(self.store, self.sender, "DELETE")[0], 204)
        self.assertEqual(transact(self.store, self.recipient, "GET")[0], 410)

    def test_expiration_and_quotas(self):
        with patch("relay_store.time.time", return_value=self.sender["expiresAt"]):
            self.assertEqual(transact(self.store, self.sender, "PUT", b"abcd")[0], 410)
        with patch("relay_store.MAX_GRANTS", 1):
            replacement = provision(self.store)
            self.assertNotEqual(replacement[0]["route"], self.sender["route"])
        with patch("relay_store.MAX_RESERVED_BYTES", 1):
            with self.assertRaises(ValueError):
                provision(self.store)

    def test_tokens_are_distinct_hashed_and_inputs_are_bounded(self):
        self.assertNotEqual(self.sender["token"], self.recipient["token"])
        with closing(sqlite3.connect(self.path)) as connection:
            sender, recipient = connection.execute("SELECT sender, recipient FROM grants").fetchone()
            self.assertNotEqual(sender, canonical(self.sender["token"], 32))
            self.assertNotEqual(recipient, canonical(self.recipient["token"], 32))
        for changed in (dict(lifetime=601), dict(lifetime=0), dict(lifetime=True),
                        dict(size=0), dict(sender_binding="非ASCII"),
                        dict(generation=encoded(16, 0))):
            with self.assertRaises(ValueError):
                provision(self.store, **changed)


class ScopedTlsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await network.TlsTests.asyncSetUp(self)
        self.service.relay = RelayStore(Path(self.directory.name) / "relay.db")
        self.sender, self.recipient = provision(self.service.relay)

    asyncTearDown = network.TlsTests.asyncTearDown
    request = network.TlsTests.request

    def headers(self, grant):
        return (f"authorization: Bearer {grant['token']}\r\n"
                f"x-cvt-binding-digest: {grant['bindingDigest']}\r\n"
                f"x-cvt-generation: {grant['generation']}\r\n").encode()

    async def test_real_tls_scoped_put_get_delete_and_no_plain_route_bypass(self):
        status, headers, _ = await self.request("GET", "/relay/v1/status")
        self.assertEqual(status, 204)
        self.assertIn(b"x-cvt-authorized-relay-protocol: 1", headers)
        target = f"/relay/v1/objects/{self.sender['route']}"
        put_headers = b"if-none-match: *\r\ncontent-type: application/octet-stream\r\n"
        self.assertEqual((await self.request("PUT", target, b"abcd", put_headers))[0], 403)
        self.assertEqual((await self.request("PUT", target, b"abcd", put_headers + self.headers(self.sender)))[0], 201)
        self.assertEqual((await self.request("GET", target, headers=self.headers(self.sender)))[0], 403)
        self.assertEqual((await self.request("GET", target, headers=self.headers(self.recipient)))[2], b"abcd")
        self.assertEqual((await self.request("GET", f"/v1/objects/{self.sender['route']}"))[0], 404)
        self.assertEqual((await self.request("DELETE", target, headers=self.headers(self.recipient)))[0], 204)
        self.assertEqual((await self.request("GET", target, headers=self.headers(self.recipient)))[0], 410)

    async def test_duplicate_auth_and_path_aliases_do_not_consume_slot(self):
        target = f"/relay/v1/objects/{self.sender['route']}"
        headers = self.headers(self.recipient)
        for path, extra in ((target + "/", headers), (target + "?alias=1", headers),
                            (target, headers + headers), (target, b"authorization: Bearer !!!\r\n")):
            self.assertIn((await self.request("GET", path, headers=extra))[0], (400, 403, 404))
        self.assertEqual(transact(self.service.relay, self.sender, "PUT", b"abcd")[0], 201)

    async def test_head_authenticates_exact_live_scope_before_admission(self):
        target = f"/relay/v1/objects/{self.sender['route']}"
        self.assertEqual((await self.request("HEAD", target))[0], 403)
        for grant in (self.sender, self.recipient):
            status, headers, body = await self.request("HEAD", target, headers=self.headers(grant))
            self.assertEqual(status, 204)
            self.assertIn(b"x-cvt-authorized-relay-protocol: 1", headers)
            self.assertEqual(body, b"")
        invalid = dict(self.sender, bindingDigest=encoded(32, 9))
        self.assertEqual((await self.request("HEAD", target, headers=self.headers(invalid)))[0], 403)
        self.assertEqual(transact(self.service.relay, self.recipient, "DELETE")[0], 204)
        self.assertEqual((await self.request("HEAD", target, headers=self.headers(self.sender)))[0], 410)


class OfflineProvisioningTests(unittest.TestCase):
    def test_container_manifest_includes_relay_runtime_modules(self):
        dockerfile = Path(__file__).resolve().parents[1] / "Dockerfile"
        manifest = dockerfile.read_text(encoding="utf-8")
        self.assertIn("secure_ciphertext_service/relay_store.py", manifest)
        self.assertIn("secure_ciphertext_service/relay_cli.py", manifest)

    def test_cli_emits_separate_private_files_and_refuses_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = argparse.Namespace(
                store=root / "mailbox.db", output=root / "credentials",
                sender_binding=encoded(32, 1), recipient_binding=encoded(32, 2),
                generation=encoded(16, 3), bytes=4, lifetime=300)
            output = io.StringIO()
            with redirect_stdout(output):
                provision_relay(args)
            self.assertEqual(output.getvalue(), "")
            sender = json.loads((args.output / "send.json").read_text(encoding="utf-8"))
            recipient = json.loads((args.output / "receive.json").read_text(encoding="utf-8"))
            self.assertEqual((sender["permission"], recipient["permission"]), ("send", "receive"))
            store = RelayStore(relay_path(args.store))
            self.assertEqual(transact(store, sender, "PUT", b"abcd")[0], 201)
            self.assertEqual(transact(store, recipient, "GET"), (200, b"abcd"))
            with self.assertRaises(FileExistsError):
                provision_relay(args)
            self.assertFalse(args.store.exists())


if __name__ == "__main__":
    unittest.main()
