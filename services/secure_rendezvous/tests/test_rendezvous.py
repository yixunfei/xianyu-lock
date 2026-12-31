from __future__ import annotations

import json
import sys
import tempfile
import concurrent.futures
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1].parent))
from secure_rendezvous.protocol import Request, dispatch
from secure_rendezvous.store import RendezvousError, RendezvousStore


class RendezvousTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = RendezvousStore(Path(self.temp.name) / "rooms.db")

    def tearDown(self):
        if self.store is not None:
            self.store.close()
        self.temp.cleanup()

    @staticmethod
    def headers(*, content_type=b"", token=None, length=0, digest="AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"):
        values = {b"host": b"rendezvous.test", b"content-length": str(length).encode()}
        if content_type:
            values[b"content-type"] = content_type
        if token is not None:
            values[b"authorization"] = b"Bearer " + token.encode()
        if digest:
            values[b"x-cvt-binding-digest"] = digest.encode()
        return values

    def test_two_tokens_only_exchange_the_other_offer(self):
        body = json.dumps({"ttl": 60, "bindingDigest": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"}, separators=(",", ":")).encode()
        status, payload, content_type = dispatch(
            self.store,
            Request("POST", "/v1/rooms", self.headers(content_type=b"application/json", length=len(body)), body),
        )
        self.assertEqual(status, 201)
        self.assertEqual(content_type, "application/json")
        credentials = json.loads(payload)
        route = credentials["route"]
        creator = credentials["creatorToken"]
        peer = credentials["peerToken"]
        first = b"{\"signed\":\"creator\"}"
        second = b"{\"signed\":\"peer\"}"
        for invalid_type in (b"", b"application/json"):
            headers = self.headers(content_type=invalid_type, token=creator, length=len(first))
            with self.assertRaises(RendezvousError) as rejected:
                dispatch(self.store, Request("PUT", f"/v1/rooms/{route}/offer", headers, first))
            self.assertEqual(rejected.exception.status, 415)
        put = Request("PUT", f"/v1/rooms/{route}/offer", self.headers(content_type=b"application/octet-stream", token=creator, length=len(first)), first)
        self.assertEqual(dispatch(self.store, put)[0], 204)
        get = Request("GET", f"/v1/rooms/{route}/offer", self.headers(token=peer), b"")
        self.assertEqual(dispatch(self.store, get)[1], first)
        with self.assertRaises(RendezvousError) as replay:
            dispatch(self.store, get)
        self.assertEqual(replay.exception.status, 410)
        put_peer = Request("PUT", f"/v1/rooms/{route}/offer", self.headers(content_type=b"application/octet-stream", token=peer, length=len(second)), second)
        self.assertEqual(dispatch(self.store, put_peer)[0], 204)
        self.assertEqual(dispatch(self.store, Request("GET", f"/v1/rooms/{route}/offer", self.headers(token=creator), b""))[1], second)

    def test_wrong_token_and_replay_are_rejected(self):
        room = self.store.create(bytes(range(1, 33)))
        wrong_token = room.peer_token[:-1] + ("A" if room.peer_token[-1] != "A" else "B")
        with self.assertRaises(RendezvousError) as error:
            self.store.get(room.route, wrong_token, bytes(range(1, 33)))
        self.assertIn(error.exception.status, (403, 404))
        self.store.put(room.route, room.creator_token, bytes(range(1, 33)), b"offer")
        with self.assertRaises(RendezvousError) as error:
            self.store.put(room.route, room.creator_token, bytes(range(1, 33)), b"different")
        self.assertEqual(error.exception.status, 409)
        self.store.delete(room.route, room.creator_token)
        with self.assertRaises(RendezvousError) as error:
            self.store.put(room.route, room.creator_token, bytes(range(1, 33)), b"late")
        self.assertEqual(error.exception.status, 404)

    def test_binding_digest_and_cancel_bind_the_entire_room(self):
        room = self.store.create(bytes(range(1, 33)))
        with self.assertRaises(RendezvousError) as error:
            self.store.put(room.route, room.creator_token, bytes(31), b"offer")
        self.assertEqual(error.exception.status, 400)
        with self.assertRaises(RendezvousError) as error:
            self.store.put(room.route, room.creator_token, bytes([2]) * 32, b"offer")
        self.assertEqual(error.exception.status, 403)
        self.store.delete(room.route, room.creator_token)
        with self.assertRaises(RendezvousError) as error:
            self.store.put(room.route, room.peer_token, bytes(range(1, 33)), b"late")
        self.assertEqual(error.exception.status, 404)

    def test_zero_binding_digest_is_rejected_before_room_creation(self):
        body = json.dumps({"ttl": 60, "bindingDigest": "A" * 43}, separators=(",", ":")).encode()
        with self.assertRaises(RendezvousError) as error:
            dispatch(
                self.store,
                Request(
                    "POST",
                    "/v1/rooms",
                    self.headers(content_type=b"application/json", length=len(body), digest=""),
                    body,
                ),
            )
        self.assertEqual(error.exception.status, 400)

    def test_concurrent_publishers_have_one_commit(self):
        room = self.store.create(bytes(range(1, 33)))
        values = [b"one", b"two", b"three", b"four"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(
                lambda value: self._publish_result(room, value), values
            ))
        self.assertEqual(results.count(None), 1)
        self.assertEqual(sorted(result.status for result in results if result is not None), [409, 409, 409])

    def _publish_result(self, room, value):
        try:
            self.store.put(room.route, room.creator_token, bytes(range(1, 33)), value)
        except RendezvousError as error:
            return error
        return None

    def test_untrusted_offer_is_bounded_and_room_is_persisted(self):
        room = self.store.create(bytes(range(1, 33)))
        with self.assertRaises(RendezvousError) as error:
            self.store.put(room.route, room.creator_token, bytes(range(1, 33)), b"x" * 4097)
        self.assertEqual(error.exception.status, 413)
        self.store.close()
        reopened = RendezvousStore(self.store.path)
        try:
            reopened.put(room.route, room.creator_token, bytes(range(1, 33)), b"persisted")
            self.assertEqual(reopened.get(room.route, room.peer_token, bytes(range(1, 33))), b"persisted")
        finally:
            reopened.close()
            self.store = None


if __name__ == "__main__":
    unittest.main()
