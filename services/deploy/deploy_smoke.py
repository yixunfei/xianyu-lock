"""Post-deployment smoke check against a running compose stack.

Verifies, over certificate-pinned TLS 1.3, that both services answer their
status routes and that the ciphertext service accepts and serves one exact
object through its normal provision/PUT/GET/DELETE lifecycle. The check never
touches rendezvous offers, relay authorization or MLS material.
"""

from __future__ import annotations

import argparse
import http.client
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
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    connection.request("GET", path)
    response = connection.getresponse()
    response.read()
    connection.close()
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
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    connection.request("PUT", f"/v1/objects/{route}", body=b"smoke-ok",
                       headers={"Content-Type": "application/octet-stream", "If-None-Match": "*"})
    put = connection.getresponse()
    put.read()
    assert put.status == 201, f"unexpected PUT status {put.status}"
    connection.close()
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    connection.request("GET", f"/v1/objects/{route}")
    get = connection.getresponse()
    body = get.read()
    assert get.status == 200 and body == b"smoke-ok", f"unexpected GET {get.status} {body!r}"
    connection.close()
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    connection.request("DELETE", f"/v1/objects/{route}")
    delete = connection.getresponse()
    delete.read()
    assert delete.status == 204, f"unexpected DELETE status {delete.status}"
    connection.close()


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
    assert rendezvous == 204, f"rendezvous status {rendezvous}"
    ciphertext = _status(args.host, args.ciphertext_port, context, "/v1/status")
    assert ciphertext == 204, f"ciphertext status {ciphertext}"
    print(f"status: rendezvous=204 ciphertext=204 (TLS {context.minimum_version.name} pinned)")
    if args.ciphertext_store is not None:
        _ciphertext_lifecycle(args.host, args.ciphertext_port, context, args.ciphertext_store)
        print("ciphertext lifecycle: provision/PUT/GET/DELETE passed")


if __name__ == "__main__":
    main()
