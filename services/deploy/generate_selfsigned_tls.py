"""Generate a self-signed TLS 1.3 certificate pair for local/self-hosted deployment.

Only Python standard library is used. The output is a PEM certificate and a
PKCS#8 private key; the private key file is created with owner-only permissions.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import os
import sys
from pathlib import Path

# Minimal DER encoder for the subset of X.509 we need.
_OID_SHA256_WITH_RSA = bytes.fromhex("2a864886f70d01010b")
_OID_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")
_OID_CN = bytes.fromhex("550403")
_OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")
_OID_KEY_USAGE = bytes.fromhex("551d0f")
_OID_EXT_KEY_USAGE = bytes.fromhex("551d25")
_OID_SERVER_AUTH = bytes.fromhex("2b06010505070301")
_OID_SUBJECT_ALT_NAME = bytes.fromhex("551d11")


def _len(data: bytes) -> bytes:
    if len(data) < 128:
        return bytes([len(data)])
    if len(data) < 256:
        return bytes([0x81, len(data)])
    return bytes([0x82, len(data) >> 8, len(data) & 0xFF])


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(value) + value


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _oid(oid: bytes) -> bytes:
    return _tlv(0x06, oid)


def _utf8(text: str) -> bytes:
    return _tlv(0x0C, text.encode("utf-8"))


def _printable(text: str) -> bytes:
    return _tlv(0x13, text.encode("ascii"))


def _integer(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _bitstring(data: bytes, unused: int = 0) -> bytes:
    return _tlv(0x03, bytes([unused]) + data)


def _octet(data: bytes) -> bytes:
    return _tlv(0x04, data)


def _null() -> bytes:
    return b"\x05\x00"


def _utc(dt: datetime.datetime) -> bytes:
    return _tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _explicit(index: int, inner: bytes) -> bytes:
    return _tlv(0xA0 + index, inner)


def _name(cn: str) -> bytes:
    return _seq(_set(_seq(_oid(_OID_CN), _utf8(cn))))


def _san_dns(dns_names: list[str], ips: list[str]) -> bytes:
    entries = b"".join(_tlv(0x82, name.encode("idna")) for name in dns_names)
    entries += b"".join(_tlv(0x87, ipaddress.ip_address(ip).packed) for ip in ips)
    return _seq(_oid(_OID_SUBJECT_ALT_NAME), _octet(_seq(entries)))


def _rsa_public_key_der(modulus: int, exponent: int) -> bytes:
    return _seq(_integer(modulus), _integer(exponent))


def _rsa_private_key_der(p: int, q: int, d: int, e: int) -> bytes:
    n = p * q
    dmp1 = d % (p - 1)
    dmq1 = d % (q - 1)
    iqmp = pow(q, -1, p)
    return _seq(
        _integer(0), _integer(n), _integer(e), _integer(d),
        _integer(p), _integer(q), _integer(dmp1), _integer(dmq1), _integer(iqmp),
    )


def _generate_rsa_key(bits: int) -> tuple[int, int, int, int]:
    """Generate RSA primes using secrets.randbits; returns (p, q, d, e)."""
    import secrets
    e = 65537
    while True:
        p = _prime_candidate(bits // 2, e)
        q = _prime_candidate(bits // 2, e)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        return p, q, d, e


def _prime_candidate(bits: int, e: int) -> int:
    import secrets
    small_primes = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if any(candidate % p == 0 for p in small_primes):
            continue
        if _miller_rabin(candidate, 16) and (candidate - 1) % e != 0:
            return candidate


def _miller_rabin(n: int, rounds: int) -> bool:
    import secrets
    if n < 4:
        return n > 1
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _sha256_sign(key_der: bytes, tbs: bytes) -> bytes:
    """RSA PKCS#1 v1.5 SHA-256 signature using the pure-Python key."""
    import hashlib
    # Parse the private key DER we generated: SEQ(0, n, e, d, p, q, ...)
    values = _read_der_sequence(key_der)
    n, d = values[1], values[3]
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    digest_info = prefix + hashlib.sha256(tbs).digest()
    key_bytes = (n.bit_length() + 7) // 8
    padding_len = key_bytes - len(digest_info) - 3
    encoded = b"\x00\x01" + b"\xff" * padding_len + b"\x00" + digest_info
    signature = pow(int.from_bytes(encoded, "big"), d, n)
    return signature.to_bytes(key_bytes, "big")


def _read_length(data: bytes, offset: int) -> tuple[int, int]:
    """Return (content_length, header_size) for the TLV at offset."""
    first = data[offset + 1]
    if first & 0x80:
        count = first & 0x7F
        return int.from_bytes(data[offset + 2: offset + 2 + count], "big"), 2 + count
    return first, 2


def _read_der_sequence(data: bytes) -> list[int]:
    """Parse the flat INTEGER sequence we generated (not a general DER parser)."""
    values: list[int] = []
    _, header = _read_length(data, 0)
    offset = header
    while offset < len(data):
        assert data[offset] == 0x02
        length, field_header = _read_length(data, offset)
        values.append(int.from_bytes(
            data[offset + field_header: offset + field_header + length], "big"))
        offset += field_header + length
    return values


def _pkcs8_wrap(key_der: bytes) -> bytes:
    algorithm = _seq(_oid(_OID_RSA_ENCRYPTION), _null())
    return _seq(_integer(0), algorithm, _octet(key_der))


def _certificate(
    cn: str, dns_names: list[str], ips: list[str],
    key_der: bytes, days: int,
) -> bytes:
    values = _read_der_sequence(key_der)
    n, e = values[1], values[2]
    spki = _seq(
        _seq(_oid(_OID_RSA_ENCRYPTION), _null()),
        _bitstring(_rsa_public_key_der(n, e)),
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = now - datetime.timedelta(minutes=5)
    not_after = now + datetime.timedelta(days=days)
    extensions = _seq(
        _seq(_oid(_OID_BASIC_CONSTRAINTS), _octet(_seq())),
        _seq(_oid(_OID_KEY_USAGE), _octet(_bitstring(bytes([0xA0])))),  # digitalSignature + keyEncipherment
        _seq(_oid(_OID_EXT_KEY_USAGE), _octet(_seq(_oid(_OID_SERVER_AUTH)))),
        _san_dns(dns_names, ips),
    )
    tbs = _seq(
        _explicit(0, _integer(2)),  # version v3
        _integer(int.from_bytes(os.urandom(16), "big")),
        _seq(_oid(_OID_SHA256_WITH_RSA), _null()),
        _name(cn),
        _seq(_utc(not_before), _utc(not_after)),
        _name(cn),
        spki,
        _explicit(3, extensions),
    )
    signature = _sha256_sign(key_der, tbs)
    return _seq(
        tbs,
        _seq(_oid(_OID_SHA256_WITH_RSA), _null()),
        _bitstring(signature),
    )


def _pem(label: str, der: bytes) -> str:
    import base64
    body = base64.encodebytes(der).decode("ascii").replace("\n", "")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _write_owner_only(path: Path, text: str) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            descriptor = None
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if descriptor is not None:
            os.close(descriptor)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--common-name", default="cvt-local.test")
    parser.add_argument("--dns", action="append", default=[], help="extra DNS SAN entry")
    parser.add_argument("--ip", action="append", default=[], help="extra IP SAN entry")
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--bits", type=int, default=3072, choices=(2048, 3072, 4096))
    parser.add_argument("--certificate", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    args = parser.parse_args()

    dns_names = [args.common_name] + [name for name in args.dns if name != args.common_name]
    p, q, d, e = _generate_rsa_key(args.bits)
    key_der = _rsa_private_key_der(p, q, d, e)
    cert_der = _certificate(args.common_name, dns_names, args.ip, key_der, args.days)

    args.certificate.parent.mkdir(parents=True, exist_ok=True)
    args.key.parent.mkdir(parents=True, exist_ok=True)
    _write_owner_only(args.certificate, _pem("CERTIFICATE", cert_der))
    _write_owner_only(args.key, _pem("PRIVATE KEY", _pkcs8_wrap(key_der)))
    print(f"certificate={args.certificate} key={args.key} days={args.days} bits={args.bits}")


if __name__ == "__main__":
    main()
