use super::*;

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableEncryptedRecordStore<A, B> {
    /// Reauthenticates the on-disk committed slot without releasing the process
    /// lock. Checking only the cached aggregate and anchor misses file rollback
    /// while a registry is already open.
    pub fn verify_persisted_snapshot(&mut self, root_key: &StorageRootKey) -> SecureResult {
        self.verify_anchor()?;
        let expected = self.anchor();
        let mut active_found = false;
        for slot in [DurableSlot::A, DurableSlot::B] {
            let candidate = read_slot(&slot_path(&self.directory, slot), root_key, slot, false)?;
            if let Some(candidate) = candidate {
                ensure_snapshot_limits(&candidate.store, self.limits)?;
                if slot == self.active_slot {
                    if !anchors_equal(candidate.store.anchor(), expected) {
                        return Err(SecureCommunicationError::RollbackDetected);
                    }
                    active_found = true;
                }
            }
        }
        if !active_found {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        self.verify_external_anchor()
    }
}
