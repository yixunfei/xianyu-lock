use std::{fmt::Write, path::Path, sync::Mutex};

use rusqlite::{Connection, OpenFlags, types::Value};
use thiserror::Error;
use zeroize::Zeroizing;

pub const REQUIRED_SQLCIPHER_VERSION: &str = "4.20.0 community";
pub const REQUIRED_PROVIDER: &str = "openssl";
pub const REQUIRED_PROVIDER_VERSION_PREFIX: &str = "OpenSSL 4.1.1 ";

const CIPHER_CONFIGURATION: &str = "PRAGMA cipher_compatibility=4;\
     PRAGMA cipher_page_size=4096;\
     PRAGMA kdf_iter=256000;\
     PRAGMA cipher_hmac_algorithm=HMAC_SHA512;\
     PRAGMA cipher_kdf_algorithm=PBKDF2_HMAC_SHA512;\
     PRAGMA cipher_plaintext_header_size=0;\
     PRAGMA cipher_use_hmac=ON;";
const DATABASE_CONFIGURATION: &str = "PRAGMA secure_delete=ON;\
     PRAGMA journal_mode=WAL;\
     PRAGMA synchronous=FULL;\
     PRAGMA temp_store=MEMORY;\
     PRAGMA foreign_keys=ON;\
     PRAGMA trusted_schema=OFF;\
     PRAGMA wal_autocheckpoint=0;";

#[derive(Debug, Error)]
pub enum SqlCipherProbeError {
    #[error("database or recovery sidecar is not a regular local file")]
    UnsafeDatabaseFile,
    #[error("SQLCipher database operation failed: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("SQLCipher support is unavailable in the linked SQLite library")]
    CipherUnavailable,
    #[error("failed to format the raw SQLCipher key")]
    KeyFormatting,
    #[error("invalid value reported for SQLCipher setting {0}")]
    InvalidSetting(&'static str),
    #[error("SQLCipher setting {setting} changed: expected {expected}, got {actual}")]
    SettingMismatch {
        setting: &'static str,
        expected: String,
        actual: String,
    },
    #[error(
        "SQLCipher WAL checkpoint did not truncate cleanly: busy={busy}, log={log}, checkpointed={checkpointed}"
    )]
    WalCheckpointIncomplete {
        busy: i64,
        log: i64,
        checkpointed: i64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlCipherSettings {
    pub sqlite_version: String,
    pub cipher_version: String,
    pub provider: String,
    pub provider_version: String,
    pub page_size: u32,
    pub kdf_iterations: u32,
    pub hmac_algorithm: String,
    pub kdf_algorithm: String,
    pub plaintext_header_size: u32,
    pub memory_security: bool,
    pub journal_mode: String,
    pub synchronous: u32,
    pub secure_delete: bool,
    pub temp_store: u32,
    pub foreign_keys: bool,
    pub trusted_schema: bool,
    pub wal_autocheckpoint: u32,
}

pub struct SqlCipherDatabase {
    connection: Connection,
    settings: SqlCipherSettings,
}

impl SqlCipherDatabase {
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self, SqlCipherProbeError> {
        validate_database_files(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let connection = open_without_diagnostics(path, flags)?;
        connection.execute_batch("PRAGMA cipher_memory_security=ON;")?;
        apply_raw_key(&connection, key)?;
        connection.execute_batch(CIPHER_CONFIGURATION)?;
        validate_key(&connection)?;
        connection.execute_batch(DATABASE_CONFIGURATION)?;
        let settings = read_settings(&connection)?;
        validate_settings(&settings)?;
        Ok(Self {
            connection,
            settings,
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn into_connection(self) -> Connection {
        self.connection
    }

    pub fn cipher_version(&self) -> &str {
        &self.settings.cipher_version
    }

    pub fn settings(&self) -> &SqlCipherSettings {
        &self.settings
    }

    pub fn checkpoint_and_truncate_wal(&self) -> Result<(), SqlCipherProbeError> {
        let (busy, log, checkpointed) =
            self.connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
        if busy != 0 || log != 0 || checkpointed != 0 {
            return Err(SqlCipherProbeError::WalCheckpointIncomplete {
                busy,
                log,
                checkpointed,
            });
        }
        Ok(())
    }
}

// SQLCipher's log filter is process-wide. Serialize the first change, then
// leave the filter untouched on later opens. Verify it before supplying a key.
fn open_without_diagnostics(
    path: &Path,
    flags: OpenFlags,
) -> Result<Connection, SqlCipherProbeError> {
    static OPEN: Mutex<()> = Mutex::new(());
    let _guard = OPEN
        .lock()
        .map_err(|_| SqlCipherProbeError::InvalidSetting("cipher_log_source"))?;
    let connection = Connection::open_with_flags(path, flags)?;
    if read_text(&connection, "PRAGMA cipher_log_source;")? != "NONE" {
        let sources = read_text(&connection, "PRAGMA cipher_log_source=NONE;")?;
        require_equal("cipher_log_source", sources.as_str(), "NONE")?;
    }
    Ok(connection)
}

// SQLite may open recovery files before the authenticated schema can be read.
// Keep ordinary crash recovery for a database inside its app-owned directory.
fn validate_database_files(path: &Path) -> Result<(), SqlCipherProbeError> {
    let mut has_sidecar = false;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        has_sidecar |= regular_file_present(Path::new(&name))?;
    }
    if !regular_file_present(path)? && has_sidecar {
        return Err(SqlCipherProbeError::UnsafeDatabaseFile);
    }
    Ok(())
}

fn regular_file_present(path: &Path) -> Result<bool, SqlCipherProbeError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(SqlCipherProbeError::UnsafeDatabaseFile),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(SqlCipherProbeError::UnsafeDatabaseFile);
        }
    }
    if !metadata.is_file() {
        return Err(SqlCipherProbeError::UnsafeDatabaseFile);
    }
    Ok(true)
}

fn apply_raw_key(connection: &Connection, key: &[u8; 32]) -> Result<(), SqlCipherProbeError> {
    let mut statement = Zeroizing::new(String::from("PRAGMA key = \"x'"));
    for byte in key {
        write!(&mut *statement, "{byte:02x}").map_err(|_| SqlCipherProbeError::KeyFormatting)?;
    }
    statement.push_str("'\";");
    connection.execute_batch(statement.as_str())?;
    Ok(())
}

fn read_cipher_version(connection: &Connection) -> Result<String, SqlCipherProbeError> {
    let version = read_text(connection, "PRAGMA cipher_version;")
        .map_err(|_| SqlCipherProbeError::CipherUnavailable)?;
    if version.trim().is_empty() {
        return Err(SqlCipherProbeError::CipherUnavailable);
    }
    Ok(version)
}

fn validate_key(connection: &Connection) -> Result<(), SqlCipherProbeError> {
    connection.query_row("SELECT count(*) FROM sqlite_master;", [], |_| Ok(()))?;
    Ok(())
}

fn read_settings(connection: &Connection) -> Result<SqlCipherSettings, SqlCipherProbeError> {
    Ok(SqlCipherSettings {
        sqlite_version: read_text(connection, "SELECT sqlite_version();")?,
        cipher_version: read_cipher_version(connection)?,
        provider: read_text(connection, "PRAGMA cipher_provider;")?,
        provider_version: read_text(connection, "PRAGMA cipher_provider_version;")?,
        page_size: read_u32(connection, "PRAGMA cipher_page_size;", "cipher_page_size")?,
        kdf_iterations: read_u32(connection, "PRAGMA kdf_iter;", "kdf_iter")?,
        hmac_algorithm: read_text(connection, "PRAGMA cipher_hmac_algorithm;")?,
        kdf_algorithm: read_text(connection, "PRAGMA cipher_kdf_algorithm;")?,
        plaintext_header_size: read_u32(
            connection,
            "PRAGMA cipher_plaintext_header_size;",
            "cipher_plaintext_header_size",
        )?,
        memory_security: read_bool(
            connection,
            "PRAGMA cipher_memory_security;",
            "cipher_memory_security",
        )?,
        journal_mode: read_text(connection, "PRAGMA journal_mode;")?,
        synchronous: read_u32(connection, "PRAGMA synchronous;", "synchronous")?,
        secure_delete: read_bool(connection, "PRAGMA secure_delete;", "secure_delete")?,
        temp_store: read_u32(connection, "PRAGMA temp_store;", "temp_store")?,
        foreign_keys: read_bool(connection, "PRAGMA foreign_keys;", "foreign_keys")?,
        trusted_schema: read_bool(connection, "PRAGMA trusted_schema;", "trusted_schema")?,
        wal_autocheckpoint: read_u32(
            connection,
            "PRAGMA wal_autocheckpoint;",
            "wal_autocheckpoint",
        )?,
    })
}

fn validate_settings(settings: &SqlCipherSettings) -> Result<(), SqlCipherProbeError> {
    require_equal(
        "cipher_version",
        settings.cipher_version.as_str(),
        REQUIRED_SQLCIPHER_VERSION,
    )?;
    require_equal(
        "cipher_provider",
        settings.provider.as_str(),
        REQUIRED_PROVIDER,
    )?;
    if !settings
        .provider_version
        .starts_with(REQUIRED_PROVIDER_VERSION_PREFIX)
    {
        return Err(SqlCipherProbeError::SettingMismatch {
            setting: "cipher_provider_version",
            expected: format!("{REQUIRED_PROVIDER_VERSION_PREFIX}..."),
            actual: settings.provider_version.clone(),
        });
    }
    require_equal("cipher_page_size", settings.page_size, 4096)?;
    require_equal("kdf_iter", settings.kdf_iterations, 256_000)?;
    require_equal(
        "cipher_hmac_algorithm",
        settings.hmac_algorithm.as_str(),
        "HMAC_SHA512",
    )?;
    require_equal(
        "cipher_kdf_algorithm",
        settings.kdf_algorithm.as_str(),
        "PBKDF2_HMAC_SHA512",
    )?;
    require_equal(
        "cipher_plaintext_header_size",
        settings.plaintext_header_size,
        0,
    )?;
    require_equal("cipher_memory_security", settings.memory_security, true)?;
    require_equal("journal_mode", settings.journal_mode.as_str(), "wal")?;
    require_equal("synchronous", settings.synchronous, 2)?;
    require_equal("secure_delete", settings.secure_delete, true)?;
    require_equal("temp_store", settings.temp_store, 2)?;
    require_equal("foreign_keys", settings.foreign_keys, true)?;
    require_equal("trusted_schema", settings.trusted_schema, false)?;
    require_equal("wal_autocheckpoint", settings.wal_autocheckpoint, 0)
}

fn read_text(connection: &Connection, pragma: &str) -> Result<String, rusqlite::Error> {
    connection.query_row(pragma, [], |row| row.get(0))
}

fn read_u32(
    connection: &Connection,
    pragma: &str,
    setting: &'static str,
) -> Result<u32, SqlCipherProbeError> {
    let value: Value = connection.query_row(pragma, [], |row| row.get(0))?;
    let value = match value {
        Value::Integer(value) => value,
        Value::Text(value) => value
            .parse()
            .map_err(|_| SqlCipherProbeError::InvalidSetting(setting))?,
        _ => return Err(SqlCipherProbeError::InvalidSetting(setting)),
    };
    value
        .try_into()
        .map_err(|_| SqlCipherProbeError::InvalidSetting(setting))
}

fn read_bool(
    connection: &Connection,
    pragma: &str,
    setting: &'static str,
) -> Result<bool, SqlCipherProbeError> {
    match read_u32(connection, pragma, setting)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(SqlCipherProbeError::InvalidSetting(setting)),
    }
}

fn require_equal<T: ToString + PartialEq>(
    setting: &'static str,
    actual: T,
    expected: T,
) -> Result<(), SqlCipherProbeError> {
    if actual == expected {
        Ok(())
    } else {
        Err(SqlCipherProbeError::SettingMismatch {
            setting,
            expected: expected.to_string(),
            actual: actual.to_string(),
        })
    }
}
