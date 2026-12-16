"""Offline provisioning: separate capabilities for each authenticated endpoint."""

import json
import os
from pathlib import Path

from relay_store import RelayStore


def add_relay_command(actions):
    command = actions.add_parser("provision-relay")
    command.add_argument("--sender-binding", required=True)
    command.add_argument("--recipient-binding", required=True)
    command.add_argument("--generation", required=True)
    command.add_argument("--bytes", type=int, required=True)
    command.add_argument("--lifetime", type=int, default=300)
    command.add_argument("--output", type=Path, required=True,
                         help="new private directory for send.json and receive.json")


def relay_path(store: Path) -> Path:
    return store.with_name(store.name + ".relay")


def provision_relay(args):
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    grants = RelayStore(relay_path(args.store)).provision(
        sender_binding=args.sender_binding, recipient_binding=args.recipient_binding,
        generation=args.generation, size=args.bytes, lifetime=args.lifetime)
    for name, grant in zip(("send.json", "receive.json"), grants):
        descriptor = os.open(args.output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(grant, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
