import hashlib
from importlib.util import find_spec
import json
import stat
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from verify_release_inventory import (
    check_openssl_support, check_release_locks, sqlcipher_versions, verify_archive, verify_sbom,
)


class NativeDependencyTests(unittest.TestCase):
    def test_sqlcipher_uses_native_edge_even_if_wasm_is_also_locked(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sqlcipher").mkdir()
            (root / "sqlcipher/sqlcipher.c").write_text('#define CIPHER_VERSION_NUMBER 4.21.0\n')
            metadata = {
                "packages": [
                    {"id": "lib", "name": "libsqlite3-sys"},
                    {"id": "wasm", "name": "sqlite-wasm-rs"},
                    {"id": "unused", "name": "sqlcipher-src", "version": "422.0.0"},
                    {"id": "native", "name": "sqlcipher-src", "version": "421.0.0",
                     "manifest_path": str(root / "Cargo.toml")},
                ],
                "resolve": {"nodes": [
                    {"id": "lib", "deps": [{"pkg": "native"}]},
                    {"id": "wasm", "deps": [{"pkg": "unused"}]},
                ]},
            }
            with patch("verify_release_inventory.subprocess.check_output",
                       side_effect=["host: test\n", json.dumps(metadata)]):
                self.assertEqual(sqlcipher_versions(root), ("421.0.0", "4.21.0"))


@unittest.skipUnless(find_spec("yaml"), "Install scripts/release-tools.txt for release checks")
class ReleaseLockTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "rust").mkdir()
        self.cargo = self.root / "rust/Cargo.lock"
        self.cargo.write_text('[[package]]\nname="openmls"\nversion="0.9.2"\n')
        self.pub = self.root / "pubspec.lock"
        self.pub.write_text('packages:\n  archive: {version: "4.8.3"}\n  image: {version: "4.15.1"}\n')
        spec = self.root / "pubspec.yaml"
        spec.write_text("name: test\n")
        self.build = {
            "flutter": {"frameworkVersion": "3.47.9"},
            "cargoLockSha256": hashlib.sha256(self.cargo.read_bytes()).hexdigest(),
            "lockfileSha256": hashlib.sha256(self.pub.read_bytes()).hexdigest(),
            "pubspecSha256": hashlib.sha256(spec.read_bytes()).hexdigest(),
        }

    def test_provenance_covers_all_dependency_inputs(self):
        check_release_locks(self.root, self.build)
        for key in ("cargoLockSha256", "lockfileSha256", "pubspecSha256"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "provenance"):
                check_release_locks(self.root, {**self.build, key: "wrong"})

    def test_known_withdrawn_crates_and_older_pub_versions(self):
        for name, version in (("serde", "1.0.229"), ("serde_core", "1.0.229"), ("serde_derive", "1.0.229"),
                              ("pin-project-lite", "0.2.17"), ("pin-project-lite", "0.2.18")):
            self.cargo.write_text(f'[[package]]\nname="{name}"\nversion="{version}"\n')
            with self.subTest(name=name, version=version), self.assertRaisesRegex(ValueError, "yanked"):
                check_release_locks(self.root)
        self.cargo.write_text('[[package]]\nname="serde"\nversion="1.0.230"\n')
        for name, version in (("archive", "4.8.2"), ("image", "4.9.0"), ("image", "4.15.1-rc.1")):
            self.pub.write_text(f'packages:\n  {name}: {{version: "{version}"}}\n')
            with self.subTest(name=name, version=version), self.assertRaisesRegex(ValueError, name):
                check_release_locks(self.root)

    def test_rejects_old_openmls_in_lock_even_if_sbom_omits_it(self):
        for version in ("0.9.0", "0.9.1", "0.9.2-rc.1"):
            self.cargo.write_text(f'[[package]]\nname="openmls"\nversion="{version}"\n')
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "OpenMLS"):
                check_release_locks(self.root)

    @unittest.skipUnless(find_spec("cyclonedx"), "Install scripts/release-tools.txt to validate CycloneDX")
    def test_sbom_accepts_native_only_inventory_and_checks_listed_openmls(self):
        provenance = self.root / "provenance.json"
        provenance.write_text(json.dumps(self.build))
        bom = self.root / "sbom.json"
        components = [{"type": "library", "name": name, "version": version} for name, version in
                      (("flutter", "3.47.9"), ("sqlcipher-src", "421.0.0"), ("sqlcipher", "4.21.0"))]

        def verify():
            bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                       "version": 1, "components": components}))
            verify_sbom(bom, provenance)

        with patch("verify_release_inventory.__file__", str(self.root / "scripts/verify_release_inventory.py")), \
                patch("verify_release_inventory.sqlcipher_versions", return_value=("421.0.0", "4.21.0")):
            verify()
            components.append({"type": "library", "name": "openmls", "version": "0.9.2"})
            verify()
            components[-1]["version"] = "0.9.0"
            with self.assertRaisesRegex(ValueError, "OpenMLS"):
                verify()


class OpenSslReleaseTests(unittest.TestCase):
    def test_eol_series_is_rejected_independently_of_rustsec(self):
        with tempfile.TemporaryDirectory() as temporary:
            lock = Path(temporary) / "Cargo.lock"
            for version in ["300.6.1+3.6.3", "400.0.3+4.0.4"]:
                lock.write_text(f'[[package]]\nname="openssl-src"\nversion="{version}"\n')
                if version.endswith("+3.6.3"):
                    with self.assertRaisesRegex(ValueError, "ended public security support"):
                        check_openssl_support(lock)
                else:
                    check_openssl_support(lock)


class ReleaseArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.app = Path(temporary.name) / "app"
        (self.app / "data").mkdir(parents=True)
        (self.app / "data" / "asset").write_bytes(b"verified asset")
        self.archive = self.app.parent / "release.zip"

    def build(self, payload=b"verified asset", extra=None):
        with zipfile.ZipFile(self.archive, "w") as output:
            output.writestr("data/", b"")
            output.writestr("data/asset", payload)
            if extra is not None:
                output.writestr(extra, b"")

    def test_exact_archive_matches(self):
        self.build()
        verify_archive(self.archive, self.app)

    def test_same_length_changes_are_rejected(self):
        self.build(payload=b"modified asset")
        with self.assertRaises(ValueError):
            verify_archive(self.archive, self.app)

    def test_unknown_directory_is_rejected(self):
        self.build(extra="unexpected/")
        with self.assertRaises(ValueError):
            verify_archive(self.archive, self.app)

    def test_link_metadata_is_rejected_even_when_bytes_match(self):
        entry = zipfile.ZipInfo("data/asset")
        entry.create_system = 3
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(self.archive, "w") as output:
            output.writestr(entry, b"verified asset")
        with self.assertRaises(ValueError):
            verify_archive(self.archive, self.app)
