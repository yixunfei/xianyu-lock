# Native storage dependencies

OpenMLS SQLite storage 0.3 and refinery 0.9 request rusqlite 0.37. The local compatibility crate re-exports the actual 0.43 API so the storage adapter, migrations, and application use one SQLite engine. Remove the compatibility crate when both upstream constraints include 0.43.

The openssl-sys sources, build script and license are from the [published 0.9.118 crate](https://crates.io/crates/openssl-sys/0.9.118). Its archive SHA-256 is `19c413d6ec9ebaf5e1c829d355cb3e9f783778d700f135be0921d52fce3c60ae`. Its build already recognizes OpenSSL 4. The manifest pins openssl-src 400.0.3 (OpenSSL 4.0.4) for the vendored build. Remove this patch when the published manifest supports the maintained source series.

The Flutter asset `rust/third_party/sqlcipher-notices.txt` carries the notices for the bundled database and OpenSSL components. Update it alongside the source packages.
