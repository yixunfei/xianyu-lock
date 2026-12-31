"""Validate the packaged dependency inventory and the signed Windows file set."""

import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib
import zipfile


# Offline regression checks complement cargo-deny's live registry checks.
_YANKED = {
    "serde": {"1.0.229"},
    "serde_core": {"1.0.229"},
    "serde_derive": {"1.0.229"},
    "pin-project-lite": {"0.2.17", "0.2.18"},
}
_PUB_MINIMUM = {"archive": (4, 8, 3), "image": (4, 15, 1)}


def check_release_locks(root, build=None):
    import yaml

    cargo = (root / "rust/Cargo.lock").read_bytes()
    pub = (root / "pubspec.lock").read_bytes()
    if build is not None:
        for key, name, data in (
            ("cargoLockSha256", "rust/Cargo.lock", cargo),
            ("lockfileSha256", "pubspec.lock", pub),
            ("pubspecSha256", "pubspec.yaml", (root / "pubspec.yaml").read_bytes()),
        ):
            if hashlib.sha256(data).hexdigest() != build.get(key):
                raise ValueError(f"Build provenance differs from {name}")
    packages = tomllib.loads(cargo.decode("utf-8"))["package"]
    for package in packages:
        name, version = package["name"], package["version"]
        if version in _YANKED.get(name, ()):
            raise ValueError(f"Cargo.lock contains yanked {name} {version}")
        # The 0.9.1 and 0.9.2 fixes are listed by the OpenMLS maintainers
        # even when the advisory database used by the build lags behind.
        if name == "openmls":
            match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\+[\w.-]+)?", version)
            if not match or tuple(map(int, match.groups())) < (0, 9, 2):
                raise ValueError(f"Review Cargo.lock entry for OpenMLS {version}")
    # A Pub package may share its name with a crate. Check the Pub lock
    # directly without assuming that SBOM entries have ecosystem identifiers.
    hosted = yaml.safe_load(pub)["packages"]
    for name, minimum in _PUB_MINIMUM.items():
        if name not in hosted:
            continue
        version = hosted[name]["version"]
        match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\+[\w.-]+)?", version)
        if not match or tuple(map(int, match.groups())) < minimum:
            raise ValueError(f"Review pubspec.lock entry for {name} {version}")
    return packages


def check_openssl_support(lock_path):
    packages = tomllib.loads(lock_path.read_text(encoding="utf-8"))["package"]
    for package in packages:
        if package["name"] != "openssl-src":
            continue
        version = package["version"].partition("+")[2]
        match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
        if not match:
            raise ValueError("Cannot identify the bundled OpenSSL release")
        series = tuple(int(component) for component in match.groups()[:2])
        # OpenSSL's 2026-11-01 EOL notice explicitly excludes 3.6 from
        # public fixes. 3.5 is the supported 3.x LTS series.
        if series < (3, 5) or series == (3, 6):
            raise ValueError(f"Bundled OpenSSL {version} has ended public security support")


def sqlcipher_versions(root):
    # Read the amalgamation selected by the locked package, including registry
    # replacements and vendored workspaces supported by Cargo.
    cwd = root / "rust"
    host = next(line.split(": ", 1)[1] for line in
                subprocess.check_output(["rustc", "-vV"], cwd=cwd, text=True).splitlines() if line.startswith("host: "))
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--offline", "--locked", "--format-version", "1",
        "--filter-platform", host,
    ], cwd=cwd))
    # The lock may also contain a different SQLCipher source for sqlite-wasm-rs.
    # Only libsqlite3-sys's direct native dependency supplies this amalgamation.
    by_id = {pkg["id"]: pkg for pkg in metadata["packages"]}
    selected = {dep["pkg"] for node in metadata["resolve"]["nodes"]
                if by_id[node["id"]]["name"] == "libsqlite3-sys" for dep in node["deps"]
                if by_id[dep["pkg"]]["name"] == "sqlcipher-src"}
    if len(selected) != 1:
        raise ValueError("Expected one native SQLCipher source dependency")
    package = by_id[selected.pop()]
    source = Path(package["manifest_path"]).parent / "sqlcipher" / "sqlcipher.c"
    with source.open(encoding="utf-8", errors="strict") as file:
        for line in file:
            match = re.fullmatch(r"#define CIPHER_VERSION_NUMBER ([0-9]+[.][0-9]+[.][0-9]+)\s*", line)
            if match:
                return package["version"], match.group(1)
    raise ValueError("Cannot identify the SQLCipher version in the locked amalgamation")


def verify_sbom(path, provenance):
    root = Path(__file__).resolve().parents[1]
    bom = json.loads(path.read_bytes())
    if (bom.get("bomFormat") == "CycloneDX" and bom.get("specVersion") in ("1.4", "1.5", "1.6", "1.7")
            and type(bom.get("version")) is int and bom["version"] >= 1):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        version = SchemaVersion["V" + bom["specVersion"].replace(".", "_")]
        if JsonStrictValidator(version).validate_str(json.dumps(bom)) is not None:
            raise ValueError("Invalid CycloneDX JSON schema")
        components = []
        def visit(entries):
            for component in entries:
                if not component.get("name") or not component.get("type"):
                    raise ValueError("Invalid CycloneDX component")
                components.append((component["name"].lower(), component.get("version")))
                visit(component.get("components", []))
        visit(bom["components"])
    elif (bom.get("spdxVersion") in ("SPDX-2.2", "SPDX-2.3") and bom.get("SPDXID") == "SPDXRef-DOCUMENT"
          and bom.get("dataLicense") == "CC0-1.0" and bom.get("documentNamespace")
          and bom.get("creationInfo", {}).get("creators") and bom.get("name")):
        from spdx_tools.spdx.parser.parse_anything import parse_file
        from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
        if validate_full_spdx_document(parse_file(str(path))):
            raise ValueError("Invalid SPDX document")
        components = [(c["name"].lower(), c.get("versionInfo")) for c in bom["packages"]]
    else:
        raise ValueError("Expected a CycloneDX or SPDX JSON inventory")
    inventory = set(components)
    build = json.loads(provenance.read_text(encoding="utf-8-sig"))
    packages = check_release_locks(root, build)
    # Existing inventories can omit OpenMLS, but any listed version must
    # match the communication core selected by the application lock.
    openmls = {p["version"] for p in packages if p["name"] == "openmls"}
    if any(name == "openmls" and version not in openmls for name, version in inventory):
        raise ValueError("OpenMLS version differs from the Rust lockfile")
    source_version, cipher_version = sqlcipher_versions(root)
    required = {(p["name"], p["version"]) for p in packages
                if p["name"] in {"libsqlite3-sys", "openssl-src", "rsa", "ml-dsa", "url",
                                 "quinn-udp", "curve25519-dalek", "ed25519-dalek"}}
    required.update({("flutter", build["flutter"]["frameworkVersion"]),
                     ("sqlcipher-src", source_version), ("sqlcipher", cipher_version)})
    if required - inventory:
        raise ValueError("SBOM lacks the actual Flutter, SQLCipher or locked Rust component versions")
    for name, version in required:
        if name == "openssl-src" and ("openssl", version.split("+")[1]) not in inventory:
            raise ValueError("OpenSSL version differs from its bundled source")


def verify_archive(archive, directory):
    files = {}
    directories = set()
    remaining = [directory]
    while remaining:
        path = remaining.pop()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Verified application contains a linked path")
        relative = path.relative_to(directory).as_posix()
        if stat.S_ISDIR(info.st_mode):
            directories.add(relative)
            remaining.extend(path.iterdir())
        elif stat.S_ISREG(info.st_mode):
            files[relative] = path
        else:
            raise ValueError("Verified application contains a special file")
    if not files:
        raise ValueError("Verified directory is empty")
    with zipfile.ZipFile(archive) as reader:
        for entry in reader.infolist():
            name = entry.filename.replace(chr(92), "/")
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if entry.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Archive contains a reparse point")
            if entry.is_dir():
                if kind not in (0, stat.S_IFDIR) or name[:-1] not in directories or name[:-1] == ".":
                    raise ValueError("Unexpected archive directory")
                directories.remove(name[:-1])
                continue
            if kind not in (0, stat.S_IFREG):
                raise ValueError("Archive contains a linked or special file")
            path = files.pop(name, None)
            if path is None or entry.file_size != path.stat().st_size:
                raise ValueError("Unexpected or duplicate archive member")
            with reader.open(entry) as stored, path.open("rb") as verified:
                if hashlib.file_digest(stored, "sha256").digest() != hashlib.file_digest(verified, "sha256").digest():
                    raise ValueError("Archive member differs from signed file")
    if files:
        raise ValueError("Verified files missing from archive")


if __name__ == "__main__":
    if sys.argv[1] == "release-locks":
        check_release_locks(Path(__file__).resolve().parents[1])
    elif sys.argv[1] == "openssl-support":
        try:
            check_openssl_support(Path(sys.argv[2]))
        except ValueError as error:
            raise SystemExit(str(error))
    elif sys.argv[1] == "sbom":
        verify_sbom(Path(sys.argv[2]), Path(sys.argv[3]))
    elif sys.argv[1] == "archive":
        verify_archive(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit("Unknown inventory check")
