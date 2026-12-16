//! Integrity and digest support for aggregate storage transactions.

use super::{
    KeyPackageStatus, MAX_ACKNOWLEDGED_OUTBOX, MAX_CONSUMED_INVITATIONS, MAX_CONSUMED_KEY_PACKAGES,
    MAX_DEFAULT_OUTBOX, MAX_OUTBOX_BYTES, MAX_RECEIVED_DEDUP, MemoryDeliveryStore,
};
use crate::secure_communication::capsule::DeliveryCapsule;
use crate::secure_communication::codec::nonzero_id;
use crate::secure_communication::crypto::sha256;
use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::limits::MAX_CAPSULE_BYTES;

impl MemoryDeliveryStore {
    /// Returns a deterministic digest of all non-secret delivery state. Raw
    /// capsule bytes are represented by their length and SHA-256 so this
    /// helper never creates a second plaintext-like copy for an aggregate
    /// transaction anchor.
    pub(crate) fn transaction_state_digest(&self) -> SecureResult<[u8; 32]> {
        self.validate_integrity()?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"cvt.secure-comm/delivery-state/v1");
        bytes.extend_from_slice(&(self.max_outbox as u64).to_be_bytes());
        bytes.extend_from_slice(&self.state.generation.to_be_bytes());
        append_count(&mut bytes, self.state.outbox.len())?;
        for (object_id, record) in &self.state.outbox {
            bytes.extend_from_slice(object_id);
            bytes.push(record.status as u8);
            bytes.extend_from_slice(&(record.capsule.len() as u64).to_be_bytes());
            bytes.extend_from_slice(&sha256(&record.capsule));
        }
        append_count(&mut bytes, self.state.acknowledged_outbox.len())?;
        for (object_id, digest) in &self.state.acknowledged_outbox {
            bytes.extend_from_slice(object_id);
            bytes.extend_from_slice(digest);
        }
        append_replay_window(&mut bytes, self)?;
        append_invitations(&mut bytes, self)?;
        append_key_packages(&mut bytes, self)?;
        Ok(sha256(&bytes))
    }

    /// Validates every bounded invariant needed before this memory oracle can
    /// participate in an aggregate transaction. A future durable backend must
    /// perform the same checks after loading a candidate snapshot.
    pub(crate) fn validate_integrity(&self) -> SecureResult {
        validate_collection_bounds(self)?;
        validate_identifiers(self)?;
        validate_outbox(self)?;
        validate_replay_window(self)?;
        Ok(())
    }

    pub(crate) fn transaction_copy(&self) -> Self {
        self.clone()
    }

    #[cfg(test)]
    pub(crate) fn tamper_integrity_for_test(&mut self) {
        self.state.outbox_bytes = self.state.outbox_bytes.saturating_add(1);
    }
}

fn append_replay_window(output: &mut Vec<u8>, store: &MemoryDeliveryStore) -> SecureResult {
    let Some(window) = &store.state.replay_window else {
        output.push(0);
        return Ok(());
    };
    output.push(1);
    output.extend_from_slice(&window.binding.chain_instance_id());
    output.extend_from_slice(&window.binding.conversation_generation());
    output.push(window.binding.direction() as u8);
    output.extend_from_slice(&window.conversation_generation);
    output.extend_from_slice(&window.current_epoch.to_be_bytes());
    append_count(output, window.received_by_epoch.len())?;
    for (epoch, received) in &window.received_by_epoch {
        output.extend_from_slice(&epoch.to_be_bytes());
        append_count(output, received.len())?;
        for (object_id, digest) in received {
            output.extend_from_slice(object_id);
            output.extend_from_slice(digest);
        }
    }
    Ok(())
}

fn append_invitations(output: &mut Vec<u8>, store: &MemoryDeliveryStore) -> SecureResult {
    let mut invitations: Vec<_> = store.state.consumed_invitations.iter().copied().collect();
    invitations.sort_unstable();
    append_count(output, invitations.len())?;
    for invitation_id in invitations {
        output.extend_from_slice(&invitation_id);
    }
    Ok(())
}

fn append_key_packages(output: &mut Vec<u8>, store: &MemoryDeliveryStore) -> SecureResult {
    append_count(output, store.state.key_packages.len())?;
    for (key_package_ref, status) in &store.state.key_packages {
        output.extend_from_slice(key_package_ref);
        output.push(match status {
            KeyPackageStatus::Available => 1,
            KeyPackageStatus::Consumed => 2,
        });
    }
    Ok(())
}

fn validate_collection_bounds(store: &MemoryDeliveryStore) -> SecureResult {
    if store.max_outbox == 0
        || store.max_outbox > MAX_DEFAULT_OUTBOX
        || store.state.outbox.len() > store.max_outbox
        || store.state.acknowledged_outbox.len() > MAX_ACKNOWLEDGED_OUTBOX
        || store.state.consumed_invitations.len() > MAX_CONSUMED_INVITATIONS
        || store.state.key_packages.len() > MAX_CONSUMED_KEY_PACKAGES
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    Ok(())
}

fn validate_identifiers(store: &MemoryDeliveryStore) -> SecureResult {
    if store
        .state
        .outbox
        .keys()
        .any(|object_id| nonzero_id(object_id).is_err())
        || store
            .state
            .acknowledged_outbox
            .keys()
            .any(|object_id| nonzero_id(object_id).is_err())
        || store
            .state
            .consumed_invitations
            .iter()
            .any(|invitation_id| nonzero_id(invitation_id).is_err())
        || store
            .state
            .key_packages
            .keys()
            .any(|key_package_ref| nonzero_id(key_package_ref).is_err())
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    Ok(())
}

fn validate_outbox(store: &MemoryDeliveryStore) -> SecureResult {
    if store
        .state
        .outbox
        .keys()
        .any(|object_id| store.state.acknowledged_outbox.contains_key(object_id))
        || store
            .state
            .acknowledged_outbox
            .values()
            .any(|digest| digest.iter().all(|byte| *byte == 0))
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    let outbox_bytes = store
        .state
        .outbox
        .values()
        .try_fold(0_usize, |total, record| {
            if record.capsule.is_empty() || record.capsule.len() > MAX_CAPSULE_BYTES {
                return Err(SecureCommunicationError::StorageCorrupt);
            }
            DeliveryCapsule::parse(&record.capsule)
                .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
            total
                .checked_add(record.capsule.len())
                .ok_or(SecureCommunicationError::StorageCorrupt)
        })?;
    if outbox_bytes != store.state.outbox_bytes || outbox_bytes > MAX_OUTBOX_BYTES {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    Ok(())
}

fn validate_replay_window(store: &MemoryDeliveryStore) -> SecureResult {
    let Some(window) = &store.state.replay_window else {
        return Ok(());
    };
    window
        .binding
        .validate()
        .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
    if window.binding.conversation_generation() != window.conversation_generation
        || window.received_by_epoch.is_empty()
        || window.received_by_epoch.len() > 2
        || !window.received_by_epoch.contains_key(&window.current_epoch)
        || window.received_by_epoch.keys().any(|epoch| {
            *epoch != window.current_epoch && epoch.checked_add(1) != Some(window.current_epoch)
        })
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    let received_count =
        window
            .received_by_epoch
            .values()
            .try_fold(0_usize, |total, entries| {
                total
                    .checked_add(entries.len())
                    .ok_or(SecureCommunicationError::StorageCorrupt)
            })?;
    if received_count > MAX_RECEIVED_DEDUP
        || window.received_by_epoch.values().any(|entries| {
            entries
                .keys()
                .any(|object_id| nonzero_id(object_id).is_err())
                || entries
                    .values()
                    .any(|digest| digest.iter().all(|byte| *byte == 0))
        })
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    Ok(())
}

fn append_count(output: &mut Vec<u8>, count: usize) -> SecureResult {
    let count = u64::try_from(count).map_err(|_| SecureCommunicationError::StorageCorrupt)?;
    output.extend_from_slice(&count.to_be_bytes());
    Ok(())
}
