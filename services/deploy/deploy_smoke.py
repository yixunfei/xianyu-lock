"""Post-deployment smoke check against a running compose stack.

Verifies, over certificate-pinned TLS 1.3, that both services answer their
status routes and that the ciphertext service accepts and serves one exact
object through its normal provision/PUT/GET/DELETE lifecycle. The check never
touches rendezvous offers, relay authorization or MLS material.
"""

from __future__ import annotations

import argparse
import http.client
from contextlib import closing
import ssl
import subprocess
import sys
from pathlib import Path


def _context(certificate: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(certificate)
    return context


def _status(host: str, port: int, context: ssl.SSLContext, path: str) -> int:
    with closing(http.client.HTTPSConnection(host, port, context=context, timeout=5)) as connection:
        connection.request("GET", path)
        with closing(connection.getresponse()) as response:
            if response.read(1):
                raise RuntimeError(f"Unexpected status body (HTTP {response.status})")
            return response.status


def _ciphertext_lifecycle(host: str, port: int, context: ssl.SSLContext, store: Path) -> None:
    route_file = store.parent / "smoke_route.json"
    subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parents[1] / "secure_ciphertext_service" / "server.py"),
         "--store", str(store), "provision", "--bytes", "8", "--lifetime", "60", "--output", str(route_file)],
        check=True, capture_output=True,
    )
    try:
        route = route_file.read_text(encoding="ascii").strip()
    finally:
        route_file.unlink(missing_ok=True)
    for method, expected, expected_body in (("PUT", 201, b""), ("GET", 200, b"smoke-ok"), ("DELETE", 204, b"")):
        with closing(http.client.HTTPSConnection(host, port, context=context, timeout=5)) as connection:
            options = {} if method != "PUT" else {
                "body": b"smoke-ok",
                "headers": {"Content-Type": "application/octet-stream", "If-None-Match": "*"},
            }
            connection.request(method, f"/v1/objects/{route}", **options)
            with closing(connection.getresponse()) as response:
                if response.status != expected or response.read(len(expected_body) + 1) != expected_body:
                    raise RuntimeError(f"Unexpected {method} response (HTTP {response.status})")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--rendezvous-port", type=int, default=9443)
    parser.add_argument("--ciphertext-port", type=int, default=8443)
    parser.add_argument("--certificate", type=Path, required=True,
                        help="deployment trust anchor (PEM)")
    parser.add_argument("--ciphertext-store", type=Path,
                        help="local ciphertext store path; omit to skip the lifecycle check")
    args = parser.parse_args()

    context = _context(args.certificate)
    rendezvous = _status(args.host, args.rendezvous_port, context, "/v1/status")
    ciphertext = _status(args.host, args.ciphertext_port, context, "/v1/status")
    if rendezvous != 204 or ciphertext != 204:
        raise RuntimeError(f"status: rendezvous={rendezvous} ciphertext={ciphertext}")
    print(f"status: rendezvous={rendezvous} ciphertext={ciphertext} (TLS {context.minimum_version.name} pinned)")
    if args.ciphertext_store is not None:
        _ciphertext_lifecycle(args.host, args.ciphertext_port, context, args.ciphertext_store)
        print("ciphertext lifecycle: provision/PUT/GET/DELETE passed")


if __name__ == "__main__":
    main()
