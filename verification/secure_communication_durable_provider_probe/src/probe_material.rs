//! Cleanup is restricted to an aggregate with no application or MLS group state.
use crate::{CoordinatedDurableProviderTransaction, DurableCheckpointStore, DurableProviderError};

impl<S: DurableCheckpointStore> CoordinatedDurableProviderTransaction<'_, S> {
    /// Reclaims private bundles left when a readiness probe stops after commit.
    /// Published invitations, admissions, sessions and all other MLS material
    /// make this operation fail before deleting anything.
    pub fn discard_unbound_probe_key_packages(&self) -> Result<usize, DurableProviderError> {
        let provider = self.provider();
        provider.require_active_transaction()?;
        let connection = provider.connection();
        for table in crate::schema::EXPECTED_APPLICATION_TABLES
            .iter()
            .chain(crate::schema::EXPECTED_PROVIDER_TABLES.iter())
        {
            if matches!(
                *table,
                "cvt_store_meta"
                    | "cvt_rollback_anchor"
                    | "openmls_sqlite_storage_migrations"
                    | "sqlite_sequence"
                    | "openmls_key_packages"
            ) {
                continue;
            }
            // Identifiers are compile-time schema constants, never caller input.
            let populated: bool = connection.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM \"{table}\" LIMIT 1);"),
                [],
                |row| row.get(0),
            )?;
            if populated {
                return Err(DurableProviderError::Conflict);
            }
        }
        Ok(connection.execute("DELETE FROM openmls_key_packages;", [])?)
    }
}
