"""Bounded local product-services integration; requires interactive Windows.

Build the current Windows product DLL first. Reuses the documented local Docker
deployment. No runtime admission overrides, substitute crypto or database reset.
Private transient exchange files are restricted to the current Windows user.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = Path(os.environ.get("CVT_DEPLOY_ROOT", ROOT / "services/deploy")).resolve()


def certificate_path():
    configured = os.environ.get("PROXY_CERTIFICATE")
    if configured:
        return Path(configured).resolve()
    return DEPLOY / "secrets/certificate.pem"


def dart_executable():
    flutter = shutil.which("flutter")
    if flutter:
        sdk = Path(flutter).resolve().parent / "cache/dart-sdk/bin/dart.exe"
        if sdk.is_file():
            return sdk
    return shutil.which("dart.exe")


def execute(arguments, log: Path, seconds: int, *, environment=None):
    with log.open("w", encoding="utf-8") as output:
        process = subprocess.Popen(arguments, cwd=ROOT, stdout=output,
                                   stderr=subprocess.STDOUT, env=environment,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            code = process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           capture_output=True, timeout=10, check=False)
            process.wait(timeout=10)
            raise RuntimeError(f"{log.name} exceeded {seconds}s; see {log}") from None
    if code:
        raise RuntimeError(f"{log.name} failed ({code}); see {log}")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(run: Path, core: Path, port: int):
    run.mkdir(parents=True, exist_ok=False)
    sid = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"],
                                  text=True, timeout=5).strip().split(",")[-1].strip('"')
    if not sid.startswith("S-1-"):
        raise RuntimeError("Cannot identify current user for private test ACL")
    subprocess.run(["icacls", str(run), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
                   check=True, capture_output=True, timeout=5)
    logs = run / "logs"
    logs.mkdir()
    build = run / "build"
    execute(["cmake", "-S", str(ROOT / "verification/secure_communication_windows_runtime"),
             "-B", str(build), "-G", "Visual Studio 17 2022", "-A", "x64",
             f"-DCVT_CORE_DLL={core}"], logs / "configure.log", 120)
    execute(["cmake", "--build", str(build), "--config", "Release", "--parallel", "4"],
            logs / "build.log", 300)
    for name in ("cipher_vault_crypto_core.dll", "flutter_windows.dll"):
        shutil.copy2(build / "Release" / name, run / name)
    for role in (1, 2):
        shutil.copy2(build / "Release/cvt_communication_runtime.exe",
                     run / f"cvt-online-{role}-{run.name}.exe")
    (run / "generation").write_bytes(secrets.token_bytes(16))
    (run / "service.json").write_text(json.dumps({
        "endpoint": f"https://localhost:{port}/public-card/v1",
        "certificate": certificate_path().read_text(encoding="utf-8"),
    }), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, default=ROOT / "build/windows/x64/runner/Debug/cipher_vault_crypto_core.dll")
    parser.add_argument("--dart", type=Path, default=dart_executable())
    parser.add_argument("--port", type=int, default=os.environ.get("PROXY_PORT", "443"))
    args = parser.parse_args()
    if not args.dart or not args.dart.is_file():
        parser.error("Provide --dart pointing to the Dart SDK executable or add Flutter to PATH")
    if not 1 <= args.port <= 65535:
        parser.error("Invalid proxy port")
    if not (DEPLOY / "compose.yaml").is_file() or not certificate_path().is_file():
        parser.error("Provide CVT_DEPLOY_ROOT containing compose.yaml and set PROXY_CERTIFICATE")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    run = ROOT / ".r" / f"online-{stamp}"
    prepare(run, args.core.resolve(strict=True), args.port)
    environment = dict(os.environ, CVT_DEPLOY_ROOT=str(DEPLOY),
                       CVT_COMMUNICATION_NATIVE_DIAGNOSTICS_DIR=str(run / "logs"))
    execute([str(run / "build/Release/cvt_communication_runtime.exe"), "--online-driver",
             str(run), str(args.dart.resolve()),
             str(ROOT / "verification/secure_communication_windows_runtime/online_flow.dart"),
             str(ROOT / ".dart_tool/package_config.json")],
            run / "logs/flow.log", 900, environment=environment)
    result = json.loads((run / "result.json").read_text(encoding="utf-8"))
    names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard",
                                    "lib", "rust", "windows", "verification", "services", "scripts", "test",
                                    "pubspec.yaml", "pubspec.lock"],
                                   cwd=ROOT, text=True, encoding="utf-8", timeout=10).splitlines()
    manifest = {"timestampUtc": stamp, "result": result,
                "coreSha256": sha(args.core),
                "harnessSha256": sha(run / "build/Release/cvt_communication_runtime.exe"),
                "sources": [{"path": name, "sha256": sha(ROOT / name)} for name in sorted(set(names))
                            if (ROOT / name).is_file()]}
    (run / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    # Remove ephemeral plaintext metadata/capability bridge files after success.
    # Preserve native encrypted stores and checkpoints for subsequent inspection.
    for name in ("1-catalog-input", "1-catalog-output", "2-catalog-input", "2-catalog-output", "2-card.json"):
        (run / name).unlink(missing_ok=True)
    print(f"Combined online native product flow PASS: {run}")


if __name__ == "__main__":
    main()
