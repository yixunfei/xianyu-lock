from __future__ import annotations

import http.client
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1].parent))
from secure_rendezvous.client import (
    MAX_RESPONSE_BYTES,
    RendezvousClient,
    RendezvousError,
)


class _Response:
    status = 200

    def __init__(self, payload: bytes):
        self.payload = payload
        self.requested = None
        self.closed = False

    def close(self):
        self.closed = True

    def getheader(self, name: str, default: str | None = None) -> str:
        return "application/json" if name == "content-type" else default

    def read(self, amount: int) -> bytes:
        self.requested = amount
        return self.payload


class _Connection:
    response: _Response

    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs

    def request(self, *args, **kwargs):
        self.request = (args, kwargs)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class ClientBoundaryTests(unittest.TestCase):
    def test_prefix_and_status(self):
        for prefix in ("", "/rendezvous", "/rendezvous/"):
            client = RendezvousClient("https://example.test" + prefix)
            for status in (204, 200, 302):
                connection = _Connection()
                connection.response = _Response(b"")
                connection.response.status = status
                with mock.patch("secure_rendezvous.client.http.client.HTTPSConnection", return_value=connection):
                    room = {"route": "room", "token": "dummy", "bindingDigest": "A" * 43}
                    if status == 204:
                        client.publish(room, "token", b"x")
                    else:
                        with self.assertRaises(RendezvousError):
                            client.publish(room, "token", b"x")
                self.assertTrue(connection.response.closed)
                self.assertEqual(connection.request[0][1], prefix.rstrip("/") + "/v1/rooms/room/offer")

    def test_fetch_checks_http_framing(self):
        for data, valid in (
            (b"Content-Length: 6\r\n\r\nabc", False),
            (b"Content-Length: 0\r\n\r\n", False),
            (b"Content-Length: 4097\r\n\r\n" + b"x" * 4097, False),
            (b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", True),
        ):
            sock = mock.Mock()
            sock.makefile.return_value = io.BytesIO(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n" + data)
            connection = _Connection()
            connection.response = http.client.HTTPResponse(sock)
            connection.response.begin()
            self.addCleanup(connection.response.close)
            with mock.patch("secure_rendezvous.client.http.client.HTTPSConnection", return_value=connection):
                client = RendezvousClient("https://example.test")
                room = {"route": "room", "token": "dummy", "bindingDigest": "A" * 43}
                if valid:
                    self.assertEqual(client.fetch(room, "token"), b"abc")
                else:
                    with self.assertRaises(RendezvousError):
                        client.fetch(room, "token")

    def test_plaintext_http_is_rejected_outside_loopback(self):
        client = RendezvousClient("http://example.test:8080")
        with self.assertRaises(ValueError):
            client.create("A" * 43)

    def test_loopback_http_is_allowed(self):
        response = _Response(b'{"ok":true}')
        response.status = 201
        connection = _Connection()
        connection.response = response
        with mock.patch(
            "secure_rendezvous.client.http.client.HTTPConnection",
            return_value=connection,
        ):
            result = RendezvousClient("http://127.0.0.1:8080").create("A" * 43)
        self.assertEqual(result, {"ok": True})
        self.assertEqual(response.requested, MAX_RESPONSE_BYTES + 1)

    def test_oversized_response_is_rejected(self):
        response = _Response(b"x" * (MAX_RESPONSE_BYTES + 1))
        response.status = 201
        connection = _Connection()
        connection.response = response
        with mock.patch(
            "secure_rendezvous.client.http.client.HTTPConnection",
            return_value=connection,
        ):
            with self.assertRaises(RendezvousError):
                RendezvousClient("http://127.0.0.1:8080").create("A" * 43)

    def test_host_header_excludes_userinfo_and_formats_ipv6_authority(self):
        for base_url, expected_host in (
            ("https://user:secret@example.test:8443", "example.test:8443"),
            ("https://[2001:db8::1]:9443", "[2001:db8::1]:9443"),
        ):
            response = _Response(b"ok")
            connection = _Connection()
            connection.response = response
            with self.subTest(base_url=base_url), mock.patch(
                "secure_rendezvous.client.http.client.HTTPSConnection",
                return_value=connection,
            ):
                RendezvousClient(base_url)._request("GET", "/v1/status")
            self.assertEqual(connection.request[1]["headers"]["Host"], expected_host)

    def test_invalid_port_is_rejected_before_opening_connection(self):
        with mock.patch("secure_rendezvous.client.http.client.HTTPConnection") as connect:
            with self.assertRaisesRegex(ValueError, "invalid host or port"):
                RendezvousClient("http://127.0.0.1:70000")._request("GET", "/v1/status")
        connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
