use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, params, types::ValueRef};
use sha2::{Digest, Sha256};

use crate::error::DurableProviderError;

const ANCHOR_DOMAIN: &[u8] = b"cvt.secure-comm/durable-provider-anchor/v1";
const RECEIPT_DOMAIN: &[u8] = b"cvt.secure-comm/durable-provider-receipt/v1";
const RECEIPT_MAGIC: &[u8; 8] = b"CVTDPA01";
const STATE_DIGEST_DOMAIN: &[u8] = b"cvt.secure-comm/sqlite-state-digest/v1";
const MAX_DIGEST_TABLES: usize = 64;
const MAX_DIGEST_COLUMNS: usize = 64;
const MAX_DIGEST_ROWS: usize = 100_000;
const MAX_DIGEST_BYTES: usize = 64 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

pub const DURABLE_COMMIT_RECEIPT_BYTES: usize = 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableCommitReceipt {
    generation: u64,
    anchor_digest: [u8; 32],
}

impl DurableCommitReceipt {
    pub fn from_trusted_parts(
        generation: u64,
        anchor_digest: [u8; 32],
    ) -> Result<Self, DurableProviderError> {
        if generation > i64::MAX as u64 || anchor_digest.iter().all(|byte| *byte == 0) {
            return Err(DurableProviderError::InvalidInput);
        }
        Ok(Self {
            generation,
            anchor_digest,
        })
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, DurableProviderError> {
        if encoded.len() != DURABLE_COMMIT_RECEIPT_BYTES || &encoded[..8] != RECEIPT_MAGIC {
            return Err(DurableProviderError::InvalidInput);
        }
        let generation = u64::from_be_bytes(
            encoded[8..16]
                .try_into()
                .map_err(|_| DurableProviderError::InvalidInput)?,
        );
        let anchor_digest = encoded[16..]
            .try_into()
            .map_err(|_| DurableProviderError::InvalidInput)?;
        Self::from_trusted_parts(generation, anchor_digest)
    }

    pub fn encode(&self) -> [u8; DURABLE_COMMIT_RECEIPT_BYTES] {
        let mut encoded = [0_u8; DURABLE_COMMIT_RECEIPT_BYTES];
        encoded[..8].copy_from_slice(RECEIPT_MAGIC);
        encoded[8..16].copy_from_slice(&self.generation.to_be_bytes());
        encoded[16..].copy_from_slice(&self.anchor_digest);
        encoded
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn anchor_digest(&self) -> [u8; 32] {
        self.anchor_digest
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StateDigests {
    pub schema: [u8; 32],
    pub provider: [u8; 32],
    pub sessions: [u8; 32],
    pub delivery: [u8; 32],
    pub inbox: [u8; 32],
    pub outbox: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AnchorRecord {
    pub generation: u64,
    pub digests: StateDigests,
    pub authenticator: [u8; 32],
}

impl AnchorRecord {
    pub fn new(
        generation: u64,
        digests: StateDigests,
        key: &[u8; 32],
    ) -> Result<Self, DurableProviderError> {
        let authenticator = authenticate(generation, &digests, key)?;
        Ok(Self {
            generation,
            digests,
            authenticator,
        })
    }

    pub fn load(connection: &Connection) -> Result<Self, DurableProviderError> {
        let row = connection
            .query_row(
                "SELECT generation, schema_digest, provider_digest, sessions_digest, \
                 delivery_digest, inbox_digest, outbox_digest, authenticator \
                 FROM cvt_rollback_anchor WHERE singleton=1;",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, Vec<u8>>(6)?,
                        row.get::<_, Vec<u8>>(7)?,
                    ))
                },
            )
            .optional()?
            .ok_or(DurableProviderError::Integrity)?;
        let generation = u64::try_from(row.0).map_err(|_| DurableProviderError::Integrity)?;
        Ok(Self {
            generation,
            digests: StateDigests {
                schema: digest_array(row.1)?,
                provider: digest_array(row.2)?,
                sessions: digest_array(row.3)?,
                delivery: digest_array(row.4)?,
                inbox: digest_array(row.5)?,
                outbox: digest_array(row.6)?,
            },
            authenticator: digest_array(row.7)?,
        })
    }

    pub fn verify_authenticator(&self, key: &[u8; 32]) -> Result<(), DurableProviderError> {
        let mut mac = new_mac(key)?;
        update_authentication_input(&mut mac, self.generation, &self.digests);
        mac.verify_slice(&self.authenticator)
            .map_err(|_| DurableProviderError::Integrity)
    }

    pub fn insert_initial(&self, connection: &Connection) -> Result<(), DurableProviderError> {
        let changed = connection.execute(
            "INSERT INTO cvt_rollback_anchor(\
             singleton, generation, schema_digest, provider_digest, sessions_digest, \
             delivery_digest, inbox_digest, outbox_digest, authenticator) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
            params![
                generation_i64(self.generation)?,
                self.digests.schema,
                self.digests.provider,
                self.digests.sessions,
                self.digests.delivery,
                self.digests.inbox,
                self.digests.outbox,
                self.authenticator,
            ],
        )?;
        if changed != 1 {
            return Err(DurableProviderError::Integrity);
        }
        Ok(())
    }

    pub fn replace(
        &self,
        connection: &Connection,
        expected_generation: u64,
    ) -> Result<(), DurableProviderError> {
        let changed = connection.execute(
            "UPDATE cvt_rollback_anchor SET generation=?1, schema_digest=?2, \
             provider_digest=?3, sessions_digest=?4, delivery_digest=?5, inbox_digest=?6, \
             outbox_digest=?7, authenticator=?8 \
             WHERE singleton=1 AND generation=?9;",
            params![
                generation_i64(self.generation)?,
                self.digests.schema,
                self.digests.provider,
                self.digests.sessions,
                self.digests.delivery,
                self.digests.inbox,
                self.digests.outbox,
                self.authenticator,
                generation_i64(expected_generation)?,
            ],
        )?;
        if changed != 1 {
            return Err(DurableProviderError::Conflict);
        }
        Ok(())
    }

    pub fn receipt(&self) -> DurableCommitReceipt {
        let mut hasher = Sha256::new();
        hasher.update(RECEIPT_DOMAIN);
        hasher.update(self.generation.to_be_bytes());
        update_digest_fields(&mut hasher, &self.digests);
        hasher.update(self.authenticator);
        DurableCommitReceipt {
            generation: self.generation,
            anchor_digest: hasher.finalize().into(),
        }
    }
}

pub(crate) fn compute_state_digests(
    connection: &Connection,
) -> Result<StateDigests, DurableProviderError> {
    Ok(StateDigests {
        schema: digest_schema(connection)?,
        provider: digest_provider_tables(connection)?,
        sessions: digest_named_tables(
            connection,
            &[
                "cvt_store_meta",
                "cvt_command_results",
                "cvt_local_key_packages",
                "cvt_session_admissions",
                "cvt_session_runtime",
                "cvt_session_snapshots",
                "cvt_public_card_state",
                "cvt_online_card",
            ],
        )?,
        delivery: digest_named_tables(connection, &["cvt_delivery_chains"])?,
        inbox: digest_named_tables(connection, &["cvt_inbox"])?,
        outbox: digest_named_tables(connection, &["cvt_outbox", "cvt_outbox_commands"])?,
    })
}

fn authenticate(
    generation: u64,
    digests: &StateDigests,
    key: &[u8; 32],
) -> Result<[u8; 32], DurableProviderError> {
    let mut mac = new_mac(key)?;
    update_authentication_input(&mut mac, generation, digests);
    Ok(mac.finalize().into_bytes().into())
}

fn new_mac(key: &[u8; 32]) -> Result<HmacSha256, DurableProviderError> {
    <HmacSha256 as KeyInit>::new_from_slice(key).map_err(|_| DurableProviderError::InvalidKey)
}

fn update_authentication_input(mac: &mut HmacSha256, generation: u64, digests: &StateDigests) {
    mac.update(ANCHOR_DOMAIN);
    mac.update(&generation.to_be_bytes());
    mac.update(&digests.schema);
    mac.update(&digests.provider);
    mac.update(&digests.sessions);
    mac.update(&digests.delivery);
    mac.update(&digests.inbox);
    mac.update(&digests.outbox);
}

fn update_digest_fields(hasher: &mut Sha256, digests: &StateDigests) {
    hasher.update(digests.schema);
    hasher.update(digests.provider);
    hasher.update(digests.sessions);
    hasher.update(digests.delivery);
    hasher.update(digests.inbox);
    hasher.update(digests.outbox);
}

fn digest_schema(connection: &Connection) -> Result<[u8; 32], DurableProviderError> {
    let mut statement = connection.prepare(
        "SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema \
         WHERE sql IS NOT NULL \
         ORDER BY type, name, tbl_name, sql;",
    )?;
    let mut rows = statement.query([])?;
    let mut hasher = state_hasher(b"schema");
    let mut count = 0_usize;
    let mut bytes = 0_usize;
    while let Some(row) = rows.next()? {
        count = checked_count(count, MAX_DIGEST_TABLES * 4)?;
        for column in 0..4 {
            let value = row.get::<_, String>(column)?;
            add_bounded_bytes(&mut hasher, value.as_bytes(), &mut bytes)?;
        }
    }
    hasher.update((count as u64).to_be_bytes());
    Ok(hasher.finalize().into())
}

fn digest_provider_tables(connection: &Connection) -> Result<[u8; 32], DurableProviderError> {
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' \
         AND name NOT LIKE 'cvt_%' ORDER BY name;",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if tables.is_empty() || tables.len() > MAX_DIGEST_TABLES {
        return Err(DurableProviderError::Integrity);
    }
    let table_refs = tables.iter().map(String::as_str).collect::<Vec<_>>();
    digest_named_tables(connection, &table_refs)
}

fn digest_named_tables(
    connection: &Connection,
    tables: &[&str],
) -> Result<[u8; 32], DurableProviderError> {
    if tables.is_empty() || tables.len() > MAX_DIGEST_TABLES {
        return Err(DurableProviderError::Integrity);
    }
    let mut hasher = state_hasher(b"tables");
    let mut budget = DigestBudget::default();
    for table in tables {
        digest_table(connection, table, &mut hasher, &mut budget)?;
    }
    hasher.update((tables.len() as u64).to_be_bytes());
    Ok(hasher.finalize().into())
}

fn digest_table(
    connection: &Connection,
    table: &str,
    hasher: &mut Sha256,
    budget: &mut DigestBudget,
) -> Result<(), DurableProviderError> {
    let quoted_table = quote_identifier(table)?;
    let columns = table_columns(connection, table)?;
    if columns.is_empty() || columns.len() > MAX_DIGEST_COLUMNS {
        return Err(DurableProviderError::Integrity);
    }
    add_bounded_bytes(hasher, table.as_bytes(), &mut budget.bytes)?;
    for column in &columns {
        add_bounded_bytes(hasher, column.as_bytes(), &mut budget.bytes)?;
    }
    let selected = columns
        .iter()
        .map(|column| quote_identifier(column))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let sql = format!("SELECT {selected} FROM {quoted_table} ORDER BY {selected};");
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut table_rows = 0_usize;
    while let Some(row) = rows.next()? {
        table_rows = checked_count(table_rows, MAX_DIGEST_ROWS)?;
        budget.rows = checked_count(budget.rows, MAX_DIGEST_ROWS)?;
        hasher.update(b"R");
        for index in 0..columns.len() {
            digest_value(row.get_ref(index)?, hasher, &mut budget.bytes)?;
        }
    }
    hasher.update((table_rows as u64).to_be_bytes());
    Ok(())
}

fn table_columns(
    connection: &Connection,
    table: &str,
) -> Result<Vec<String>, DurableProviderError> {
    let mut statement =
        connection.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid;")?;
    let columns = statement
        .query_map([table], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(columns)
}

fn digest_value(
    value: ValueRef<'_>,
    hasher: &mut Sha256,
    bytes: &mut usize,
) -> Result<(), DurableProviderError> {
    match value {
        ValueRef::Null => hasher.update([0]),
        ValueRef::Integer(value) => {
            hasher.update([1]);
            hasher.update(value.to_be_bytes());
        }
        ValueRef::Real(value) => {
            hasher.update([2]);
            hasher.update(value.to_bits().to_be_bytes());
        }
        ValueRef::Text(value) => {
            hasher.update([3]);
            add_bounded_bytes(hasher, value, bytes)?;
        }
        ValueRef::Blob(value) => {
            hasher.update([4]);
            add_bounded_bytes(hasher, value, bytes)?;
        }
    }
    Ok(())
}

fn state_hasher(component: &[u8]) -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(STATE_DIGEST_DOMAIN);
    hasher.update((component.len() as u64).to_be_bytes());
    hasher.update(component);
    hasher
}

fn add_bounded_bytes(
    hasher: &mut Sha256,
    value: &[u8],
    total: &mut usize,
) -> Result<(), DurableProviderError> {
    *total = total
        .checked_add(value.len())
        .filter(|value| *value <= MAX_DIGEST_BYTES)
        .ok_or(DurableProviderError::LimitExceeded)?;
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
    Ok(())
}

fn checked_count(current: usize, maximum: usize) -> Result<usize, DurableProviderError> {
    current
        .checked_add(1)
        .filter(|value| *value <= maximum)
        .ok_or(DurableProviderError::LimitExceeded)
}

fn quote_identifier(value: &str) -> Result<String, DurableProviderError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(DurableProviderError::Integrity);
    }
    Ok(format!("\"{value}\""))
}

fn digest_array(value: Vec<u8>) -> Result<[u8; 32], DurableProviderError> {
    value
        .try_into()
        .map_err(|_| DurableProviderError::Integrity)
}

fn generation_i64(generation: u64) -> Result<i64, DurableProviderError> {
    i64::try_from(generation).map_err(|_| DurableProviderError::GenerationExhausted)
}

#[derive(Default)]
struct DigestBudget {
    rows: usize,
    bytes: usize,
}
