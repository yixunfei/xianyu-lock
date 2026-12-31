"""Offline route provisioning for already MLS-protected attachment manifests."""

from __future__ import annotations

import re

from store import CiphertextStore, MAX_ROUTES, MAX_STORED_BYTES

DEFAULT_CHUNK_BYTES = 262088
MAX_ATTACHMENT_BYTES = MAX_STORED_BYTES


def provision_attachment(store: CiphertextStore, file_id: str, total_bytes: int,
                         chunk_bytes: int, lifetime: int) -> dict:
    """The descriptor contains bearer routes and public geometry, never a key.

    Its geometry must match the recipient's authenticated native manifest.
    Sharing this descriptor does not establish trust or authorize decryption.
    """
    if (not re.fullmatch(r"[0-9a-f]{32}", file_id) or int(file_id, 16) == 0
            or type(total_bytes) is not int or not 0 < total_bytes <= MAX_ATTACHMENT_BYTES
            or type(chunk_bytes) is not int or not 1 <= chunk_bytes <= DEFAULT_CHUNK_BYTES
            or (total_bytes > chunk_bytes and chunk_bytes < 64 * 1024)):
        raise ValueError("Invalid attachment geometry")
    count = (total_bytes + chunk_bytes - 1) // chunk_bytes
    if count > MAX_ROUTES:
        raise ValueError("Attachment requires too many routes")
    if total_bytes + 16 * count > MAX_STORED_BYTES:
        raise ValueError("Attachment exceeds ciphertext store capacity")
    sizes = [min(chunk_bytes, total_bytes - index * chunk_bytes) + 16
             for index in range(count)]
    routes = store.provision_batch(sizes, lifetime)
    return {"version": 1, "type": "cvt-attachment-routes", "fileId": file_id,
            "totalBytes": total_bytes, "chunkBytes": chunk_bytes, "routes": routes}
