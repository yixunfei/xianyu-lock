"""Stateless, request-bound anonymous allocation work; no challenge row growth."""

import base64
import hashlib
import hmac
import json
import secrets

WORK_DOMAIN = b"cvt-online-work-v1\0"
CHALLENGE_DOMAIN = b"cvt-online-challenge-v1\0"
BASE_DIFFICULTY = 18
CHALLENGE_LIFETIME = 120


def canonical_request(routes, expires):
    return json.dumps({"routes": sorted(routes), "expires": expires},
                      separators=(",", ":"), sort_keys=True).encode("ascii")


def _binding(owner, routes, expires):
    return owner + hashlib.sha256(canonical_request(routes, expires)).digest()


def issue(key, owner, routes, expires, now):
    difficulty = BASE_DIFFICULTY + (len(routes) - 1).bit_length()
    deadline = min(now + CHALLENGE_LIFETIME, expires)
    payload = deadline.to_bytes(8, "big") + bytes([difficulty]) + secrets.token_bytes(16)
    tag = hmac.digest(key, CHALLENGE_DOMAIN + payload + _binding(owner, routes, expires), "sha256")
    challenge = base64.urlsafe_b64encode(payload + tag).decode().rstrip("=")
    return json.dumps({"challenge": challenge, "difficulty": difficulty,
                       "expires": deadline}, separators=(",", ":")).encode("ascii")


def verify(key, owner, routes, expires, now, challenge, nonce):
    if not isinstance(challenge, str) or len(challenge) != 76:
        return False
    if (not isinstance(nonce, str) or len(nonce) != 16 or
            any(char not in "0123456789abcdef" for char in nonce)):
        return False
    try:
        raw = base64.b64decode(challenge, altchars=b"-_", validate=True)
    except ValueError:
        return False
    if len(raw) != 57 or base64.urlsafe_b64encode(raw).decode() != challenge:
        return False
    payload, tag = raw[:25], raw[25:]
    deadline = int.from_bytes(payload[:8], "big")
    difficulty = BASE_DIFFICULTY + (len(routes) - 1).bit_length()
    if not now < deadline <= min(now + CHALLENGE_LIFETIME, expires) or payload[8] != difficulty:
        return False
    expected = hmac.digest(key, CHALLENGE_DOMAIN + payload + _binding(owner, routes, expires), "sha256")
    if not hmac.compare_digest(tag, expected):
        return False
    digest = hashlib.sha256(WORK_DOMAIN + raw + bytes.fromhex(nonce)).digest()
    return int.from_bytes(digest, "big") >> (256 - difficulty) == 0
