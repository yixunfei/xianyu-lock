use rusqlite::Connection;

use cipher_vault_secure_comm_core::secure_communication::MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES;

use crate::error::DurableProviderError;

pub(crate) const APPLICATION_SCHEMA_VERSION: i64 = 1;
pub(crate) const OPENMLS_STORAGE_VERSION: i64 = 1;
const _: () = assert!(MAX_DELIVERY_CHAIN_SNAPSHOT_BYTES == 7_262);
const _: () =
    assert!(APPLICATION_SCHEMA_VERSION > 0 && APPLICATION_SCHEMA_VERSION <= u32::MAX as i64);
const _: () = assert!(OPENMLS_STORAGE_VERSION > 0 && OPENMLS_STORAGE_VERSION <= u32::MAX as i64);

const APPLICATION_SCHEMA: &str = r#"
CREATE TABLE cvt_store_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    openmls_storage_version INTEGER NOT NULL
);
CREATE TABLE cvt_command_results (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    command_id BLOB NOT NULL CHECK (length(command_id) = 16),
    request_digest BLOB NOT NULL CHECK (length(request_digest) = 32),
    sealed_result BLOB NOT NULL CHECK (length(sealed_result) BETWEEN 40 AND 1048576),
    PRIMARY KEY (session_id),
    FOREIGN KEY (session_id) REFERENCES cvt_session_snapshots(session_id) ON DELETE CASCADE
);

CREATE TABLE cvt_session_admissions (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    admission_id BLOB NOT NULL CHECK (length(admission_id) = 16),
    invitation_id BLOB UNIQUE NOT NULL CHECK (length(invitation_id) = 16),
    key_package_ref BLOB UNIQUE NOT NULL CHECK (length(key_package_ref) = 32),
    binding_digest BLOB NOT NULL CHECK (length(binding_digest) = 32),
    local_certificate_hash BLOB NOT NULL CHECK (length(local_certificate_hash) = 32),
    peer_certificate_hash BLOB NOT NULL CHECK (length(peer_certificate_hash) = 32),
    identity_generation INTEGER NOT NULL CHECK (identity_generation > 0),
    FOREIGN KEY (session_id) REFERENCES cvt_session_snapshots(session_id) ON DELETE CASCADE
);

CREATE TABLE cvt_local_key_packages (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    certificate_hash BLOB NOT NULL CHECK (length(certificate_hash) = 32),
    initial_epoch INTEGER NOT NULL CHECK (initial_epoch > 0),
    key_package_ref BLOB UNIQUE NOT NULL CHECK (length(key_package_ref) = 32),
    exact_bytes BLOB NOT NULL CHECK (length(exact_bytes) BETWEEN 1 AND 65536),
    consumed INTEGER NOT NULL CHECK (consumed IN (0, 1))
);

CREATE TABLE cvt_session_snapshots (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    snapshot BLOB NOT NULL CHECK (length(snapshot) BETWEEN 1 AND 1024)
);

CREATE TABLE cvt_session_runtime (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    metadata_digest BLOB NOT NULL CHECK (length(metadata_digest) = 32),
    runtime_snapshot BLOB NOT NULL CHECK (length(runtime_snapshot) BETWEEN 54 AND 1048576),
    FOREIGN KEY (session_id) REFERENCES cvt_session_snapshots(session_id) ON DELETE CASCADE
);

CREATE TABLE cvt_delivery_chains (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    mode INTEGER NOT NULL CHECK (mode IN (1, 2)),
    snapshot BLOB NOT NULL CHECK (length(snapshot) BETWEEN 94 AND 7262),
    PRIMARY KEY (session_id, mode),
    FOREIGN KEY (session_id) REFERENCES cvt_session_snapshots(session_id) ON DELETE CASCADE
);

CREATE TABLE cvt_public_card_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    state BLOB NOT NULL CHECK (length(state) BETWEEN 1 AND 12288)
);

CREATE TABLE cvt_online_card (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    card BLOB NOT NULL CHECK (length(card) BETWEEN 1 AND 131072),
    private_key BLOB NOT NULL CHECK (length(private_key) = 32),
    receiver_token BLOB NOT NULL CHECK (length(receiver_token) = 32)
);

CREATE TABLE cvt_outbox (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    object_id BLOB NOT NULL CHECK (length(object_id) = 32),
    sequence INTEGER NOT NULL CHECK (sequence >= 0),
    exact_bytes BLOB NOT NULL CHECK (length(exact_bytes) BETWEEN 1 AND 8388608),
    PRIMARY KEY (session_id, object_id),
    UNIQUE (session_id, sequence),
    FOREIGN KEY (session_id) REFERENCES cvt_session_snapshots(session_id) ON DELETE CASCADE
);

CREATE TABLE cvt_inbox (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    object_id BLOB NOT NULL CHECK (length(object_id) = 32),
    sequence INTEGER NOT NULL CHECK (sequence >= 0),
    exact_bytes BLOB NOT NULL CHECK (length(exact_bytes) BETWEEN 1 AND 8388608),
    PRIMARY KEY (session_id, object_id),
    UNIQUE (session_id, sequence),
    FOREIGN KEY (session_id) REFERENCES cvt_session_snapshots(session_id) ON DELETE CASCADE
);

CREATE TABLE cvt_outbox_commands (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    object_id BLOB NOT NULL CHECK (length(object_id) = 32),
    command_id BLOB NOT NULL CHECK (length(command_id) = 16),
    operation INTEGER NOT NULL CHECK (operation IN (2, 3, 5, 7, 8, 16, 17)),
    recorded_at_ms INTEGER NOT NULL CHECK (recorded_at_ms BETWEEN 1 AND 253402300799999),
    PRIMARY KEY (session_id, object_id),
    FOREIGN KEY (session_id, object_id) REFERENCES cvt_outbox(session_id, object_id) ON DELETE CASCADE
);

CREATE TABLE cvt_rollback_anchor (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    schema_digest BLOB NOT NULL CHECK (length(schema_digest) = 32),
    provider_digest BLOB NOT NULL CHECK (length(provider_digest) = 32),
    sessions_digest BLOB NOT NULL CHECK (length(sessions_digest) = 32),
    delivery_digest BLOB NOT NULL CHECK (length(delivery_digest) = 32),
    inbox_digest BLOB NOT NULL CHECK (length(inbox_digest) = 32),
    outbox_digest BLOB NOT NULL CHECK (length(outbox_digest) = 32),
    authenticator BLOB NOT NULL CHECK (length(authenticator) = 32)
);
"#;

pub(crate) const EXPECTED_APPLICATION_TABLES: [&str; 13] = [
    "cvt_command_results",
    "cvt_delivery_chains",
    "cvt_inbox",
    "cvt_local_key_packages",
    "cvt_online_card",
    "cvt_outbox",
    "cvt_outbox_commands",
    "cvt_public_card_state",
    "cvt_rollback_anchor",
    "cvt_session_admissions",
    "cvt_session_runtime",
    "cvt_session_snapshots",
    "cvt_store_meta",
];

pub(crate) const EXPECTED_PROVIDER_TABLES: [&str; 15] = [
    "openmls_encryption_keys",
    "openmls_epoch_keys_pairs",
    "openmls_group_data",
    "openmls_key_packages",
    "openmls_own_leaf_nodes",
    "openmls_proposals",
    "openmls_psks",
    "openmls_signature_keys",
    "openmls_sqlite_storage_migrations",
    "registered_vc_emulation_epochs",
    "sqlite_sequence",
    "vc_emulation_bindings",
    "vc_emulation_group_secrets",
    "vc_operation_trees",
    "vc_retained_key_package_material",
];

pub(crate) fn application_schema_exists(
    connection: &Connection,
) -> Result<bool, DurableProviderError> {
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='cvt_store_meta';",
        [],
        |row| row.get(0),
    )?;
    Ok(count == 1)
}

pub(crate) fn create_application_schema(
    connection: &Connection,
) -> Result<(), DurableProviderError> {
    connection.execute_batch(APPLICATION_SCHEMA)?;
    connection.execute(
        "INSERT INTO cvt_store_meta(singleton, schema_version, openmls_storage_version) VALUES (1, ?1, ?2);",
        [APPLICATION_SCHEMA_VERSION, OPENMLS_STORAGE_VERSION],
    )?;
    Ok(())
}

pub(crate) fn validate_application_schema(
    connection: &Connection,
) -> Result<(), DurableProviderError> {
    let versions: (i64, i64) = connection
        .query_row(
            "SELECT schema_version, openmls_storage_version FROM cvt_store_meta WHERE singleton=1;",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| DurableProviderError::Integrity)?;
    if versions != (APPLICATION_SCHEMA_VERSION, OPENMLS_STORAGE_VERSION) {
        return Err(DurableProviderError::UnsupportedSchema {
            application: versions.0,
            openmls: versions.1,
        });
    }

    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name LIKE 'cvt_%' ORDER BY name;",
    )?;
    let actual = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if !actual
        .iter()
        .map(String::as_str)
        .eq(EXPECTED_APPLICATION_TABLES)
    {
        return Err(DurableProviderError::Integrity);
    }
    Ok(())
}

pub(crate) fn validate_provider_schema(
    connection: &Connection,
) -> Result<(), DurableProviderError> {
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'cvt_%' \
         ORDER BY name;",
    )?;
    let actual = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if !actual
        .iter()
        .map(String::as_str)
        .eq(EXPECTED_PROVIDER_TABLES)
    {
        return Err(DurableProviderError::Integrity);
    }
    Ok(())
}

pub(crate) fn uninitialized_database_is_empty(
    connection: &Connection,
) -> Result<bool, DurableProviderError> {
    let count: i64 = connection.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%';",
        [],
        |row| row.get(0),
    )?;
    Ok(count == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_history_schema_rejects_prior_command_format_before_transactions() {
        let connection = Connection::open_in_memory().unwrap();
        create_application_schema(&connection).unwrap();
        validate_application_schema(&connection).unwrap();
        connection
            .execute("UPDATE cvt_store_meta SET schema_version=6;", [])
            .unwrap();
        assert!(matches!(
            validate_application_schema(&connection),
            Err(DurableProviderError::UnsupportedSchema {
                application: 6,
                openmls: 1
            })
        ));
    }
}
