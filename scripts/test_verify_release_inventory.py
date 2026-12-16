import stat
from pathlib import Path
import tempfile
import unittest
import zipfile

from verify_release_inventory import check_openssl_support, verify_archive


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
