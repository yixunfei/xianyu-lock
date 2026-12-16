"""Publish a checkout-local loopback certificate pair for parallel test runners."""
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
TLS = ROOT / ".dart_tool" / "loopback-tls"
CERT = "localhost_certificate.pem"
KEY = "localhost_test_key.pem"
OTHER = "wrong_anchor_certificate.pem"


def _generate(cert: Path, key: Path) -> None:
    subprocess.run([
        sys.executable, str(ROOT / "services/deploy/generate_selfsigned_tls.py"),
        "--common-name", "localhost", "--ip", "127.0.0.1", "--ip", "::1",
        "--bits", "2048", "--days", "365", "--certificate", str(cert),
        "--key", str(key),
    ], check=True, stdout=subprocess.DEVNULL, timeout=60)


def ensure_tls() -> Path:
    if not TLS.exists():
        TLS.parent.mkdir(parents=True, exist_ok=True)
        # Never expose a partially written pair to another Dart or Python worker.
        with tempfile.TemporaryDirectory(dir=TLS.parent, prefix="loopback-") as tmp:
            candidate = Path(tmp) / "pair"
            candidate.mkdir(mode=0o700)
            _generate(candidate / CERT, candidate / KEY)
            _generate(candidate / OTHER, Path(tmp) / "discard.key")
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
                candidate / CERT, candidate / KEY
            )
            try:
                candidate.rename(TLS)
            except OSError:
                if not TLS.is_dir():
                    raise
    if not all((TLS / item).is_file() for item in (CERT, KEY, OTHER)):
        raise RuntimeError("Incomplete test fixture. Remove .dart_tool/loopback-tls and retry.")
    return TLS


if __name__ == "__main__":
    ensure_tls()
