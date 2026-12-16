"""Framing, routing and resource invariants for the public TLS edge."""

import argparse
import asyncio
import unittest
from unittest.mock import patch

from services.deploy.proxy_http import HttpFramingError, build_request, parse_request, read_response
from services.deploy.reverse_proxy import (
    ClientRequestTimeout, TokenBucketLimiter, ProxyConfig, ProxyService, parse_routes,
)


class HttpBoundaries(unittest.TestCase):
    def test_ambiguous_and_invalid_requests_are_rejected(self):
        for extra in (
            b"Content-Length: -1", b"Content-Length: +1", b"Content-Length: 01",
            b"Content-Length: 1\r\nContent-Length: 0", b"Content-Length: 1048577",
            b"Transfer-Encoding: chunked", b"Content-Encoding: gzip", b"Expect: 100-continue",
            b"bad header: value", b"X-Test: value\x00", b"Host: other",
        ):
            with self.subTest(header=extra), self.assertRaises(HttpFramingError):
                parse_request(b"PUT /mailbox/v1/objects/test HTTP/1.1\r\nHost: test\r\n"
                              + extra + b"\r\n\r\n")

    def test_alias_targets_and_body_on_read_requests_are_rejected(self):
        for target in ("//mailbox/v1", "/mailbox/../relay/v1", "/mailbox/%2e/v1",
                       "/mailbox/v1?x=1", "/mailbox/v1#x", "/mailbox\\v1"):
            with self.subTest(target=target), self.assertRaises(HttpFramingError):
                parse_request(f"GET {target} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
        with self.assertRaises(HttpFramingError):
            parse_request(b"GET /health HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\n\r\n")

    def test_forwarding_strips_connection_nominated_and_routing_headers(self):
        forwarded = build_request("PUT", "/v1/test", "HTTP/1.1", [
            (b"connection", b"x-remove"), (b"x-remove", b"secret"),
            (b"host", b"spoofed"), (b"x-forwarded-for", b"spoofed"),
            (b"x-cvt-relay-token", b"fixture-token"), (b"content-length", b"100"),
        ], b"bytes", "upstream", 8443)
        self.assertNotIn(b"spoofed", forwarded)
        self.assertNotIn(b"secret", forwarded)
        self.assertIn(b"Host: upstream:8443", forwarded)
        self.assertIn(b"x-cvt-relay-token: fixture-token", forwarded)
        self.assertEqual(forwarded.count(b"Content-Length:"), 1)
        self.assertIn(b"Content-Length: 5", forwarded)


class ResponseBoundaries(unittest.IsolatedAsyncioTestCase):
    async def test_truncated_oversized_and_compressed_responses_are_rejected(self):
        for raw in (
            b"HTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\nab",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Encoding: gzip\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx",
        ):
            reader = asyncio.StreamReader()
            reader.feed_data(raw)
            reader.feed_eof()
            with self.subTest(response=raw), self.assertRaises((HttpFramingError, asyncio.IncompleteReadError)):
                await read_response(reader, "GET")

    async def test_head_keeps_object_length_without_reading_a_body(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 204 Result\r\nContent-Length: 0\r\nX-Cvt-Authorized-Relay-Protocol: 1\r\n\r\n")
        reader.feed_eof()
        result = await read_response(reader, "HEAD")
        self.assertIn(b"x-cvt-authorized-relay-protocol: 1", result)

    async def test_header_and_body_have_a_total_budget(self):
        service = make_service()
        with patch("services.deploy.reverse_proxy.HEADER_TIMEOUT", 0.02):
            with self.assertRaises(ClientRequestTimeout):
                await service._read_request(asyncio.StreamReader())
        reader = asyncio.StreamReader()
        reader.feed_data(b"PUT /mailbox/v1/objects/test HTTP/1.1\r\nHost: test\r\nContent-Length: 8\r\n\r\nx")
        with patch("services.deploy.reverse_proxy.BODY_TIMEOUT", 0.02):
            with self.assertRaises(ClientRequestTimeout):
                await service._read_request(reader)


def make_service():
    args = argparse.Namespace(rendezvous_host="rendezvous", rendezvous_port=9443,
                              rendezvous_pin_sha256="a" * 64, mailbox_host="ciphertext",
                              mailbox_port=8443, mailbox_pin_sha256="b" * 64)
    return ProxyService(ProxyConfig("127.0.0.1", 443, "unused", "unused", parse_routes(args)))


class ProxyRateLimitResponse(unittest.IsolatedAsyncioTestCase):
    async def test_rate_limit_response_includes_retry_after(self):
        service = make_service()
        client_ip = "192.0.2.10"
        for _ in range(service._config.rate_limit_max):
            self.assertTrue(service._limiter.admit(client_ip))

        writer = _CaptureWriter((client_ip, 12345))
        await service.handle(asyncio.StreamReader(), writer)

        self.assertIn(b"HTTP/1.1 429 Too Many Requests\r\n", writer.response)
        retry_after = next(
            line for line in writer.response.split(b"\r\n")
            if line.lower().startswith(b"retry-after:")
        )
        self.assertGreaterEqual(int(retry_after.split(b":", 1)[1].strip()), 1)


class _CaptureWriter:
    def __init__(self, peer):
        self.peer = peer
        self.response = bytearray()

    def get_extra_info(self, name):
        return self.peer if name == "peername" else None

    def write(self, data):
        self.response.extend(data)

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


class AdmissionBoundaries(unittest.TestCase):
    def test_full_identity_table_evicts_least_recently_used_bucket(self):
        now = [10.0]
        limiter = TokenBucketLimiter(2, 60, maximum_identities=2, clock=lambda: now[0])
        self.assertTrue(limiter.admit("one"))
        self.assertTrue(limiter.admit("two"))
        self.assertTrue(limiter.admit("one"))
        self.assertTrue(limiter.admit("three"))
        self.assertNotIn("two", limiter._buckets)
        self.assertEqual(len(limiter._buckets), 2)
        self.assertTrue(limiter.admit("two"))
        self.assertNotIn("one", limiter._buckets)

    def test_token_bucket_smooths_fixed_window_boundary_burst(self):
        now = [59.0]
        limiter = TokenBucketLimiter(2, 60, clock=lambda: now[0])
        self.assertTrue(limiter.admit("client"))
        self.assertTrue(limiter.admit("client"))
        self.assertFalse(limiter.admit("client"))
        now[0] = 61.0
        self.assertFalse(limiter.admit("client"))
        self.assertEqual(limiter.retry_after("client"), 28)
        now[0] = 90.0
        self.assertTrue(limiter.admit("client"))

    def test_only_each_native_surface_is_routed(self):
        service = make_service()
        for public, native in (("/mailbox/v1/status", "/v1/status"),
                               ("/rendezvous/v1/status", "/v1/status"),
                               ("/relay/v1/status", "/relay/v1/status")):
            self.assertEqual(service._route_for(public)[1], native)
        for path in ("/relay/relay/v1/status", "/mailbox/relay/v1/status", "/relay/", "/rendezvousx/v1/status"):
            self.assertIsNone(service._route_for(path))

    def test_invalid_pins_and_limits_fail_before_listening(self):
        for maximum, window in ((0, 60), (60, float("nan")), (60, 0), (10001, 60)):
            with self.assertRaises(ValueError):
                TokenBucketLimiter(maximum, window)
        service = make_service()
        from dataclasses import replace
        with self.assertRaises(ValueError):
            replace(service._config.routes[0], upstream_pin_sha256="${RENDEZVOUS_PIN}")


if __name__ == "__main__":
    unittest.main()
