"""Test clients solve real challenges; only stress tests lower the work cost."""
import base64
import hashlib
import json

import online_card_work


def solve_body(store, metadata, token):
    status, payload = store.challenge(json.dumps(metadata).encode(), token)
    if status != 200:
        raise AssertionError(f"Challenge rejected: {status}")
    value = json.loads(payload)
    raw = base64.urlsafe_b64decode(value["challenge"])
    for nonce in range(1 << 26):
        encoded = nonce.to_bytes(8, "big")
        digest = hashlib.sha256(online_card_work.WORK_DOMAIN + raw + encoded).digest()
        if int.from_bytes(digest, "big") >> (256 - value["difficulty"]) == 0:
            return json.dumps({**metadata, "challenge": value["challenge"],
                               "nonce": encoded.hex()}).encode()
    raise AssertionError("Work budget exhausted")
