"""Pinned TLS smoke for all three public routes; uses disposable fixture data.

Mailbox and relay capabilities must be provisioned in the actual service store
and supplied as private files. No credential is printed or sent in an argument.
This exercises transport behavior, never MLS admission or message delivery.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
from contextlib import closing
import json
import secrets
import ssl
import time
from pathlib import Path

FIXTURE_BODY = b"smoke-ok"


class Probe:
    def __init__(self, host: str, port: int, certificate: Path):
        self.host, self.port = host, port
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(certificate)
        self.deadline = time.monotonic() + 120
        self.checks = []

    def request(self, method, path, *, expected, body=None, headers=None):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Deployment probe exceeded total budget")
        connection = http.client.HTTPSConnection(
            self.host, self.port, context=self.context, timeout=min(5, remaining),
        )
        try:
            connection.request(method, path, body=body, headers=headers or {})
            with closing(connection.getresponse()) as response:
                if response.status != expected:
                    raise RuntimeError(f"Unexpected probe status: {response.status}, expected {expected}")
                length = int(response.getheader("Content-Length", "-1"))
                if not 0 <= length <= 1024 * 1024:
                    raise RuntimeError("Unbounded probe response")
                data = response.read(1024 * 1024 + 1)
                if len(data) != (0 if method == "HEAD" else length):
                    raise RuntimeError("Incomplete probe response")
                return data, {name.lower(): value for name, value in response.getheaders()}
        finally:
            connection.close()

    def status(self):
        for path in ("/health", "/rendezvous/v1/status", "/mailbox/v1/status", "/relay/v1/status"):
            self.request("GET", path, expected=204)
        self.checks.append("edge_and_upstream_status")

    def rendezvous(self):
        binding = encoded(secrets.token_bytes(32))
        body = json.dumps({"ttl": 60, "bindingDigest": binding}).encode("ascii")
        raw, _ = self.request("POST", "/rendezvous/v1/rooms", expected=201,
                              body=body, headers={"Content-Type": "application/json"})
        room = json.loads(raw)
        path = "/rendezvous/v1/rooms/" + canonical(room["route"], 16)
        creator = {"Authorization": "Bearer " + canonical(room["creatorToken"], 32),
                   "X-Cvt-Binding-Digest": binding, "Content-Type": "application/octet-stream"}
        peer = {**creator, "Authorization": "Bearer " + canonical(room["peerToken"], 32)}
        try:
            offer = b"transport-fixture-offer"
            self.request("PUT", path + "/offer", expected=204, body=offer, headers=creator)
            received, _ = self.request("GET", path + "/offer", expected=200, headers=peer)
            if received != offer:
                raise RuntimeError("Rendezvous fixture mismatch")
            self.request("GET", path + "/offer", expected=401)
        finally:
            self.request("DELETE", path, expected=204, headers=creator)
        self.checks.append("rendezvous_peer_token_offer_and_destroy")

    def mailbox(self, route: str):
        path = "/mailbox/v1/objects/" + canonical(route, 16)
        self.request("PUT", path, expected=201, body=FIXTURE_BODY, headers={
            "Content-Type": "application/octet-stream", "If-None-Match": "*",
        })
        received, _ = self.request("GET", path, expected=200)
        if received != FIXTURE_BODY:
            raise RuntimeError("Mailbox fixture mismatch")
        self.request("PUT", path, expected=412, body=FIXTURE_BODY, headers={
            "Content-Type": "application/octet-stream", "If-None-Match": "*",
        })
        self.request("DELETE", path, expected=204)
        self.request("GET", path, expected=410)
        self.checks.append("mailbox_exact_object_and_one_use_tombstone")

    def relay(self, sender: dict, recipient: dict):
        if sender["route"] != recipient["route"] or sender["objectBytes"] != len(FIXTURE_BODY):
            raise ValueError("Relay smoke requires one disposable eight-byte grant")
        path = "/relay/v1/objects/" + canonical(sender["route"], 16)
        send_headers = grant_headers(sender, "send")
        receive_headers = grant_headers(recipient, "receive")
        _, verified = self.request("HEAD", path, expected=204, headers=send_headers)
        if verified.get("x-cvt-authorized-relay-protocol") != "1":
            raise RuntimeError("Authenticated relay capability missing")
        self.request("GET", path, expected=403)
        self.request("PUT", path, expected=201, body=FIXTURE_BODY, headers=send_headers)
        received, _ = self.request("GET", path, expected=200, headers=receive_headers)
        if received != FIXTURE_BODY:
            raise RuntimeError("Relay fixture mismatch")
        self.request("GET", path, expected=403, headers=send_headers)
        self.request("DELETE", path, expected=204, headers=receive_headers)
        self.request("GET", path, expected=410, headers=receive_headers)
        self.checks.append("relay_authenticated_directional_scope_and_revocation")

    def online_card(self):
        self.request("GET", "/public-card/v1/status", expected=204)
        route, token = encoded(secrets.token_bytes(16)), encoded(secrets.token_bytes(32))
        private = {"Authorization": "Bearer " + token}
        expires = int(time.time()) + 60
        descriptor = {"routes": [route], "expires": expires}
        work, _ = self.request("POST", "/public-card/v1/challenge", expected=200,
                               body=json.dumps(descriptor).encode("ascii"),
                               headers={**private, "Content-Type": "application/json"})
        proof = solve_work(json.loads(work), deadline=min(self.deadline, time.monotonic() + 30))
        allocation = json.dumps({**descriptor, **proof}).encode("ascii")
        self.request("POST", "/public-card/v1/entries", expected=204, body=allocation,
                     headers={**private, "Content-Type": "application/json"})
        path = f"/public-card/v1/entries/{expires}/{route}"
        self.request("GET", path, expected=204, headers=private)
        self.request("GET", path, expected=403)
        self.request("PUT", path, expected=201, body=FIXTURE_BODY, headers={
            "Content-Type": "application/octet-stream", "If-None-Match": "*"})
        data, _ = self.request("GET", path, expected=200, headers=private)
        if data != FIXTURE_BODY:
            raise RuntimeError("Online return fixture mismatch")
        self.request("DELETE", path, expected=204, headers=private)
        self.request("GET", path, expected=410, headers=private)
        self.checks.append("online_work_provision_private_receive_and_expiring_tombstone")


def encoded(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def solve_work(work: dict, *, deadline: float) -> dict:
    """Bounded public work; never import a test-only proof implementation."""
    raw = base64.b64decode(work["challenge"], altchars=b"-_", validate=True)
    difficulty, expires = work["difficulty"], work["expires"]
    if (len(raw) != 57 or encoded(raw) != work["challenge"] or
            type(difficulty) is not int or not 18 <= difficulty <= 21 or
            raw[8] != difficulty or int.from_bytes(raw[:8], "big") != expires):
        raise ValueError("Invalid anonymous allocation work")
    for nonce in range(1 << 63):
        if nonce % 4096 == 0 and (time.monotonic() >= deadline or time.time() >= expires):
            raise RuntimeError("Anonymous allocation work exceeded probe budget")
        proof = nonce.to_bytes(8, "big")
        digest = hashlib.sha256(b"cvt-online-work-v1\0" + raw + proof).digest()
        if int.from_bytes(digest, "big") >> (256 - difficulty) == 0:
            return {"challenge": work["challenge"], "nonce": proof.hex()}
    raise RuntimeError("Anonymous allocation work exhausted")


def mailbox_route(path: Path) -> str:
    with path.open(encoding="ascii") as stream:
        value = stream.read(1025)
    if len(value) > 1024:
        raise ValueError("Mailbox descriptor too large")
    value = value.strip()
    if value.startswith("{"):
        metadata = json.loads(value)
        if (set(metadata) != {"version", "bytes", "route"} or
                type(metadata["version"]) is not int or metadata["version"] != 1 or
                type(metadata["bytes"]) is not int or metadata["bytes"] != len(FIXTURE_BODY)):
            raise ValueError("Invalid mailbox descriptor")
        value = metadata["route"]
    return canonical(value, 16)


def canonical(value: str, size: int) -> str:
    if not isinstance(value, str) or len(value) > 128:
        raise ValueError("Invalid probe credential")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) != size or not any(raw) or encoded(raw) != value:
        raise ValueError("Invalid probe credential")
    return value


def grant_headers(grant: dict, direction: str) -> dict:
    if grant.get("version") != 1 or grant.get("permission") != direction:
        raise ValueError("Wrong probe grant direction")
    return {"Authorization": "Bearer " + canonical(grant["token"], 32),
            "X-Cvt-Binding-Digest": canonical(grant["bindingDigest"], 32),
            "X-Cvt-Generation": canonical(grant["generation"], 16),
            "Content-Type": "application/octet-stream", "If-None-Match": "*"}


def private_json(path: Path) -> dict:
    raw = path.read_bytes()
    if not 0 < len(raw) <= 8192:
        raise ValueError("Probe descriptor size invalid")
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--mailbox-route-file", type=Path)
    parser.add_argument("--relay-send-grant", type=Path)
    parser.add_argument("--relay-receive-grant", type=Path)
    args = parser.parse_args()
    if bool(args.relay_send_grant) != bool(args.relay_receive_grant):
        parser.error("Both relay grant files are required")
    probe = Probe(args.host, args.port, args.certificate)
    probe.status()
    probe.rendezvous()
    probe.online_card()
    if args.mailbox_route_file:
        probe.mailbox(mailbox_route(args.mailbox_route_file))
    if args.relay_send_grant:
        probe.relay(private_json(args.relay_send_grant), private_json(args.relay_receive_grant))
    print(json.dumps({"tls": "TLS1.3", "scope": "transport_fixtures_only", "checks": probe.checks}))


if __name__ == "__main__":
    main()
