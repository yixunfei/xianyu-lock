#![cfg(feature = "storage-api")]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use openmls_traits::OpenMlsProvider;
use secure_communication_openmls_probe::{
    storage_probe::SqliteOpenMlsProvider, strict_provider::StrictSigner,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

#[test]
fn official_openmls_sqlite_provider_migrates_and_persists_keys() {
    let database = TempDatabase::new();
    let public_key = {
        let provider = SqliteOpenMlsProvider::open(database.path()).unwrap();
        let signer = StrictSigner::generate(provider.crypto()).unwrap();
        let public_key = signer.to_public_vec();
        signer.store(provider.storage()).unwrap();
        assert!(
            provider
                .connection()
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table';",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                > 0
        );
        public_key
    };

    let provider = SqliteOpenMlsProvider::open(database.path()).unwrap();
    let restored = StrictSigner::read(provider.storage(), &public_key)
        .expect("OpenMLS signing key must survive reopening the SQLite provider");
    assert_eq!(restored.public(), public_key);
}

#[test]
fn official_openmls_sqlite_provider_transactions_roll_back_atomically() {
    let database = TempDatabase::new();
    let provider = SqliteOpenMlsProvider::open(database.path()).unwrap();
    provider
        .connection()
        .execute_batch("BEGIN IMMEDIATE; CREATE TABLE must_rollback(value BLOB); ROLLBACK;")
        .unwrap();
    let count: i64 = provider
        .connection()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='must_rollback';",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

struct TempDatabase {
    path: PathBuf,
}

impl TempDatabase {
    fn new() -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!("cvt-openmls-sqlite-probe-{}-{id}.db", std::process::id());
        Self {
            path: std::env::temp_dir().join(name),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let path = PathBuf::from(format!("{}{suffix}", self.path.display()));
            let _ = fs::remove_file(path);
        }
    }
}
