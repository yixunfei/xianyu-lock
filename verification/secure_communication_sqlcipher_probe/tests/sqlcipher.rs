use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use secure_communication_sqlcipher_probe::{
    REQUIRED_PROVIDER, REQUIRED_PROVIDER_VERSION_PREFIX, REQUIRED_SQLCIPHER_VERSION,
    SqlCipherDatabase, SqlCipherProbeError,
};

const DATABASE_KEY: [u8; 32] = [0x5a; 32];
const WRONG_DATABASE_KEY: [u8; 32] = [0xa5; 32];
const PLAINTEXT_SENTINEL: &str = "cvt-phase-0.2-sqlcipher-plaintext-sentinel";
const ROLLED_BACK_SENTINEL: &str = "cvt-phase-0.2-sqlcipher-rolled-back";
const COMMITTED_SENTINEL: &str = "cvt-phase-0.2-sqlcipher-committed";
static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

#[test]
fn sqlcipher_configuration_is_exact_and_wrong_or_missing_keys_are_rejected() {
    let database = TempDatabase::new();
    {
        let provider = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
        let settings = provider.settings();
        assert_eq!(settings.sqlite_version, "3.54.1");
        assert_diagnostics_disabled(provider.connection());
        assert_eq!(provider.cipher_version(), REQUIRED_SQLCIPHER_VERSION);
        assert_eq!(settings.provider, REQUIRED_PROVIDER);
        assert!(
            settings
                .provider_version
                .starts_with(REQUIRED_PROVIDER_VERSION_PREFIX)
        );
        provider
            .connection()
            .execute("CREATE TABLE key_probe(value TEXT NOT NULL);", [])
            .unwrap();
        provider.checkpoint_and_truncate_wal().unwrap();
    }
    assert!(SqlCipherDatabase::open(database.path(), &WRONG_DATABASE_KEY).is_err());
    let unkeyed = rusqlite::Connection::open(database.path()).unwrap();
    assert_diagnostics_disabled(&unkeyed);
    assert!(
        unkeyed
            .query_row("SELECT count(*) FROM key_probe;", [], |row| row
                .get::<_, i64>(0))
            .is_err()
    );
}

#[test]
fn orphaned_recovery_files_are_preserved_without_opening_a_new_database() {
    for suffix in ["-wal", "-shm", "-journal"] {
        let database = TempDatabase::new();
        let sidecar = database.sidecar(suffix);
        fs::write(&sidecar, b"unclaimed recovery data").unwrap();
        assert!(matches!(
            SqlCipherDatabase::open(database.path(), &DATABASE_KEY),
            Err(SqlCipherProbeError::UnsafeDatabaseFile)
        ));
        assert_eq!(fs::read(&sidecar).unwrap(), b"unclaimed recovery data");
        assert!(!database.path().exists());
    }
}

#[test]
fn a_nonregular_sidecar_is_rejected_before_opening_an_existing_database() {
    let database = TempDatabase::new();
    drop(SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap());
    let sidecar = database.sidecar("-wal");
    fs::create_dir(&sidecar).unwrap();
    assert!(matches!(
        SqlCipherDatabase::open(database.path(), &DATABASE_KEY),
        Err(SqlCipherProbeError::UnsafeDatabaseFile)
    ));
    assert!(sidecar.is_dir());
    fs::remove_dir(sidecar).unwrap();
}

#[test]
fn sqlcipher_encrypts_main_pages_and_the_live_wal() {
    let database = TempDatabase::new();
    {
        let provider = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
        provider
            .connection()
            .execute("CREATE TABLE probe_sentinel(value TEXT NOT NULL);", [])
            .unwrap();
        provider
            .connection()
            .execute(
                "INSERT INTO probe_sentinel(value) VALUES (?1);",
                [PLAINTEXT_SENTINEL],
            )
            .unwrap();
        let main_bytes = fs::read(database.path()).unwrap();
        let wal_bytes = fs::read(database.sidecar("-wal")).unwrap();
        assert_encrypted(&main_bytes, PLAINTEXT_SENTINEL);
        assert!(wal_bytes.len() > 32);
        assert_encrypted(&wal_bytes, PLAINTEXT_SENTINEL);
        provider.checkpoint_and_truncate_wal().unwrap();
        assert_eq!(fs::metadata(database.sidecar("-wal")).unwrap().len(), 0);
    }
    let bytes = fs::read(database.path()).unwrap();
    assert_encrypted(&bytes, PLAINTEXT_SENTINEL);
}

#[test]
fn sqlcipher_rolls_back_atomically_and_reopens_with_the_exact_key() {
    let database = TempDatabase::new();
    {
        let provider = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
        provider
            .connection()
            .execute("CREATE TABLE transaction_probe(value TEXT NOT NULL);", [])
            .unwrap();
        provider
            .connection()
            .execute_batch("BEGIN IMMEDIATE;")
            .unwrap();
        provider
            .connection()
            .execute(
                "INSERT INTO transaction_probe(value) VALUES (?1);",
                [ROLLED_BACK_SENTINEL],
            )
            .unwrap();
        provider.connection().execute_batch("ROLLBACK;").unwrap();
        provider
            .connection()
            .execute(
                "INSERT INTO transaction_probe(value) VALUES (?1);",
                [COMMITTED_SENTINEL],
            )
            .unwrap();
        provider.checkpoint_and_truncate_wal().unwrap();
    }
    let reopened = SqlCipherDatabase::open(database.path(), &DATABASE_KEY).unwrap();
    let rolled_back: i64 = reopened
        .connection()
        .query_row(
            "SELECT count(*) FROM transaction_probe WHERE value=?1;",
            [ROLLED_BACK_SENTINEL],
            |row| row.get(0),
        )
        .unwrap();
    let committed: i64 = reopened
        .connection()
        .query_row(
            "SELECT count(*) FROM transaction_probe WHERE value=?1;",
            [COMMITTED_SENTINEL],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rolled_back, 0);
    assert_eq!(committed, 1);
}

fn assert_diagnostics_disabled(connection: &rusqlite::Connection) {
    let sources: String = connection
        .query_row("PRAGMA cipher_log_source;", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sources, "NONE");
}

fn assert_encrypted(bytes: &[u8], sentinel: &str) {
    assert!(!bytes.starts_with(b"SQLite format 3\0"));
    assert!(!contains_bytes(bytes, sentinel.as_bytes()));
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

struct TempDatabase {
    path: PathBuf,
}

impl TempDatabase {
    fn new() -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!("cvt-openmls-sqlcipher-probe-{}-{id}.db", std::process::id());
        Self {
            path: std::env::temp_dir().join(name),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn sidecar(&self, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}{suffix}", self.path.display()))
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = fs::remove_file(self.sidecar(suffix));
        }
    }
}
