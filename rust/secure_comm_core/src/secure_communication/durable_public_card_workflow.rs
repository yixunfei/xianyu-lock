//! Restricted multi-session scope for the authenticated public-card aggregate.

use super::*;
use crate::secure_communication::PublicCardSessionCardState;

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableIdentityRegistry<A, B> {
    /// The native caller must authenticate this card ledger and its local
    /// package certificates in the exact provider at `path` before calling.
    /// Generic workflow binding remains one database per conversation.
    pub fn verify_public_card_workflow_binding(
        &mut self,
        generation: &[u8; 16],
        admission: &[u8; 16],
        role: u8,
        path: &str,
        card: &PublicCardSessionCardState,
    ) -> SecureResult<Option<DurableWorkflowEntry>> {
        if role != 2 || card.status(*generation).is_err() {
            return Err(SecureCommunicationError::Conflict);
        }
        let catalog = self.load_workflow_catalog()?;
        for entry in catalog.0.values() {
            if entry.conversation_generation == *generation {
                if entry.admission_id != *admission
                    || entry.role != role
                    || entry.database_path != path
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            } else {
                if entry.admission_id == *admission {
                    return Err(SecureCommunicationError::Conflict);
                }
                if entry.database_path == path
                    && (entry.role != 2
                        || card.status(entry.conversation_generation).is_err()
                        || (!entry.completed && !entry.aborted))
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            }
        }
        Ok(catalog.0.get(generation).cloned())
    }

    pub fn begin_public_card_workflow_command(
        &mut self,
        entry: DurableWorkflowEntry,
        card: &PublicCardSessionCardState,
    ) -> SecureResult {
        entry.validate()?;
        if entry.completed || entry.aborted {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.verify_public_card_workflow_binding(
            &entry.conversation_generation,
            &entry.admission_id,
            entry.role,
            &entry.database_path,
            card,
        )?;
        self.publish_workflow_intent(entry)
    }

    /// Publishing/reserving/rotating cards must not advance an aggregate while
    /// an unresolved MLS intent still needs its unchanged checkpoint proof.
    pub fn verify_workflow_database_idle(&mut self, path: &str) -> SecureResult {
        if self
            .load_workflow_catalog()?
            .0
            .values()
            .any(|entry| entry.database_path == path && !entry.completed && !entry.aborted)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }
}
