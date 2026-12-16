"""Shared listener, also available to the direct-script deployment entry."""

import sys
from pathlib import Path

services_root = str(Path(__file__).resolve().parent.parent)
if services_root not in sys.path:
    sys.path.insert(0, services_root)

from secure_transport_common.tls_listener import BoundedTlsListener

__all__ = ["BoundedTlsListener"]
