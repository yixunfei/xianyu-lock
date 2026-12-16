#!/usr/bin/env python3
"""Container entrypoint for the ciphertext service (F-010).

Closes the manual step where operators had to `docker exec` a provision call
before the deployment smoke could exercise the object lifecycle. On boot this
wrapper provisions one bounded smoke capability directly in the mounted store
(unless disabled), then execs the real server so the provisioned slot is
servable end to end. The slot route is recorded under
$BOOTSTRAP_PROVISION_DIR (default /data) as JSON for the smoke to consume;
the capability itself is never logged.

Provisioning is bounded and idempotent per container start: one 8-byte slot
with a short lifetime. Re-provisioning on every restart is safe because slots
are one-use and tombstoned; exhausted slots can never become writable again.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, "/app/secure_ciphertext_service")


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be an integer, got {raw!r}")
    if value <= 0:
        raise SystemExit(f"{name} must be positive, got {value}")
    return value


def main() -> int:
    store = Path(os.environ.get("CVT_STORE", "/data/ciphertext.sqlite3"))
    server = "/app/secure_ciphertext_service/server.py"

    if os.environ.get("BOOTSTRAP_PROVISION", "0") not in ("0", "false", "no"):
        from store import CiphertextStore

        size = _env_int("BOOTSTRAP_PROVISION_BYTES", 8)
        lifetime = _env_int("BOOTSTRAP_PROVISION_LIFETIME", 3600)
        output_dir = Path(os.environ.get("BOOTSTRAP_PROVISION_DIR", "/data"))
        output_dir.mkdir(parents=True, exist_ok=True)
        # The provision helper owns quota/CAS and exclusive output creation.
        route = CiphertextStore(store).provision(size, lifetime)
        descriptor_path = output_dir / "bootstrap_capability.json"
        if descriptor_path.exists():
            descriptor_path.unlink()
        descriptor = os.open(descriptor_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(json.dumps({"version": 1, "route": route, "bytes": size},
                                    separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    # exec replaces this process so the server is PID 1's direct child and
    # signals (SIGTERM from compose stop) reach it without a wrapper in between.
    os.execv(sys.executable, [sys.executable, server, "--store", str(store)] + sys.argv[1:])
    return 1  # unreachable


if __name__ == "__main__":
    raise SystemExit(main())
