use std::{path::Path, rc::Rc};

use openmls_sqlite_storage::{Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::Connection as PlainConnection;
use thiserror::Error;

use crate::strict_provider::StrictCrypto;

#[derive(Default)]
pub struct ProbeJsonCodec;

impl openmls_sqlite_storage::Codec for ProbeJsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

pub struct SqliteOpenMlsProvider {
    crypto: StrictCrypto,
    connection: Rc<Connection>,
    storage: SqliteStorageProvider<ProbeJsonCodec, Rc<Connection>>,
}

#[derive(Debug, Error)]
pub enum StorageProbeError {
    #[error("SQLite database operation failed: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("OpenMLS storage migration failed: {0}")]
    Migration(String),
}

impl SqliteOpenMlsProvider {
    pub fn open(path: &Path) -> Result<Self, StorageProbeError> {
        let mut connection = PlainConnection::open(path)?;
        run_migrations(&mut connection)?;
        let connection = Rc::new(connection);
        let storage = SqliteStorageProvider::new(Rc::clone(&connection));
        Ok(Self {
            crypto: StrictCrypto::default(),
            connection,
            storage,
        })
    }

    pub fn connection(&self) -> &Connection {
        self.connection.as_ref()
    }
}

impl OpenMlsProvider for SqliteOpenMlsProvider {
    type CryptoProvider = StrictCrypto;
    type RandProvider = StrictCrypto;
    type StorageProvider = SqliteStorageProvider<ProbeJsonCodec, Rc<Connection>>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

fn run_migrations(connection: &mut PlainConnection) -> Result<(), StorageProbeError> {
    let mut storage =
        SqliteStorageProvider::<ProbeJsonCodec, &mut PlainConnection>::new(connection);
    storage
        .run_migrations()
        .map_err(|error| StorageProbeError::Migration(error.to_string()))?;
    Ok(())
}
