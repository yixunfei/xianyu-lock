"""Offline provisioning: separate capabilities for each authenticated endpoint."""

import json
import os
import sys
import tempfile
from store import write_private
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


def _publish_directory(source: Path, destination: Path) -> None:
    # POSIX rename alone can overwrite an existing empty directory.
    if os.name == "nt":
        os.rename(source, destination)
        return
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = os.fsencode(source), os.fsencode(destination)
    if sys.platform == "darwin":
        result = libc.renamex_np(src, dst, 4)  # RENAME_EXCL
    elif sys.platform.startswith("linux"):
        result = libc.renameat2(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
    else:
        raise OSError("Exclusive directory publication unavailable")
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), destination)


def provision_relay(args):
    if os.path.lexists(args.output):
        raise FileExistsError(args.output)
    owner = RelayStore(relay_path(args.store))
    grants = owner.provision(
        sender_binding=args.sender_binding, recipient_binding=args.recipient_binding,
        generation=args.generation, size=args.bytes, lifetime=args.lifetime)
    published = False
    try:
        with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".relay-") as directory:
            staged = Path(directory) / "pair"
            staged.mkdir(mode=0o700)
            for name, grant in zip(("send.json", "receive.json"), grants):
                write_private(staged / name, json.dumps(grant, separators=(",", ":")) + "\n")
            _publish_directory(staged, args.output)
            published = True
    finally:
        if not published:
            owner.release_unpublished(grants[0])
