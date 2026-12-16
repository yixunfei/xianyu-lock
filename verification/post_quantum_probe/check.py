"""Exchange freshly generated synthetic objects between independent implementations."""
import os
from pathlib import Path
import argparse
import shutil
import subprocess
import tempfile

PROBE = Path(__file__).resolve().parent
RUST = PROBE.parents[1] / "rust"  # rustup reads the product's pinned toolchain
FIXTURES = PROBE / "fixtures"
KID = "f2bf520ec4f802b447dbe24e6afea997eed1a8adb3e87559f577b61d61a50dd5"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--managed", action="store_true",
                        help="exchange managed v1 message signatures with the actual Flutter/Rust application")
    args = parser.parse_args()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CVT_PQ_")}
    with tempfile.TemporaryDirectory(prefix="cvt-pq-interop-") as scratch:
        if args.managed:
            flutter = shutil.which("flutter")
            if not flutter:
                parser.error("project Flutter SDK required on PATH")
            go = ["go", "test", "-count=1", "-run", "^TestManagedSignature$"]
            subprocess.run(go, cwd=PROBE / "go", check=True,
                           env={**env, "CVT_PQ_MANAGED_EXCHANGE": scratch})
            app_env = {**env, "CVT_PQ_MANAGED_APP": scratch}
            subprocess.run([flutter, "test", "--no-pub", "test/managed_ml_dsa_signature_test.dart"],
                           cwd=PROBE.parents[1], check=True, env=app_env)
            subprocess.run(go, cwd=PROBE / "go", check=True, env=app_env)
            print("Fresh managed v1 signatures verified in both directions.")
            return
        from_go = str(Path(scratch) / "go.probe")
        from_rust = str(Path(scratch) / "rust.probe")
        subprocess.run(["go", "test", "-count=1", "-v", "./..."], cwd=PROBE / "go",
                       env={**env, "CVT_PQ_GO_FIXTURE_OUT": from_go}, check=True)
        manifest = ["--manifest-path", str(PROBE / "Cargo.toml"), "--locked"]
        subprocess.run(["cargo", "test", *manifest, "--all-targets"], cwd=RUST,
                       env={**env, "CVT_PQ_GO_FIXTURE_IN": from_go,
                            "CVT_PQ_RUST_FIXTURE_OUT": from_rust}, check=True)
        subprocess.run(["go", "test", "-count=1", "-v", "-run", "^TestRustWritesGoReads$"],
                       cwd=PROBE / "go", env={**env, "CVT_PQ_RUST_FIXTURE_IN": from_rust},
                       check=True)

        verify = ["cargo", "run", *manifest, "--quiet", "--example", "verify_file", "--"]
        def run(file, pin):
            return subprocess.run([*verify, file, FIXTURES / "signer.der", pin,
                                   FIXTURES / "manifest.cvtsig"], cwd=RUST, env=env,
                                  capture_output=True, text=True)
        good = run(FIXTURES / "message.txt", KID)
        if good.returncode:
            raise RuntimeError(good.stderr)
        print(good.stdout.strip())
        altered = Path(scratch) / "changed.txt"
        altered.write_bytes(b"X" + (FIXTURES / "message.txt").read_bytes()[1:])
        for file, pin, reason in [(altered, KID, "file content mismatch"),
                                  (FIXTURES / "message.txt", "00" * 32, "signer KID mismatch")]:
            result = run(file, pin)
            if result.returncode != 1 or reason not in result.stderr:
                raise RuntimeError(f"Expected rejection for {reason}: {result.stderr}")
            print(f"Rejected {reason}")


if __name__ == "__main__":
    main()
