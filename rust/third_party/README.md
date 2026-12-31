# Native storage dependencies

OpenMLS SQLite storage 0.3 and refinery 0.9 request rusqlite 0.37. The local compatibility crate re-exports the 0.43 API so the storage adapter, migrations, and application use one SQLite engine. The storage adapter still implements the pre-0.44 ToSql API. Recheck the adapter and both upstream version constraints before changing the database driver.

The [published openssl-sys 0.9.119 crate](https://crates.io/crates/openssl-sys/0.9.119) supports OpenSSL 4 directly. Cargo locks the registry sources and checksums for openssl-src 400.1.1 (OpenSSL 4.1.1) and sqlcipher-src 420.0.0 (SQLCipher 4.20.0 with SQLite 3.54.1). The SQLCipher adapter checks the linked engine and provider versions when opening a database.

The Flutter asset `rust/third_party/sqlcipher-notices.txt` carries the notices for the bundled database and OpenSSL components. Update it alongside the source packages.
