//! The observed clock floor belongs to the same encrypted, anchored store as
//! the identity. Publish it before checking an expiry, including failed checks.
use super::*;

const RECORD_ID: [u8; 16] = *b"cvt.time.floor01";
const MAGIC: &[u8; 8] = b"CVTTIME1";

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableIdentityRegistry<A, B> {
    /// Reject a rollback rather than silently extending an object's lifetime.
    /// Equal observations are read-only. Store publication includes the external
    /// anchor CAS; a failed publication never grants access to the operation.
    pub fn observe_time_slot(&mut self, slot: u64) -> SecureResult {
        let previous = match self.store.get(RecordDomain::Identity, &RECORD_ID) {
            Ok(bytes) => {
                if bytes.len() != 16 || &bytes[..8] != MAGIC {
                    return Err(SecureCommunicationError::StorageCorrupt);
                }
                Some(u64::from_be_bytes(bytes[8..].try_into().unwrap()))
            }
            Err(SecureCommunicationError::NotFound) => None,
            Err(error) => return Err(error),
        };
        if let Some(previous) = previous {
            if slot < previous {
                return Err(SecureCommunicationError::RollbackDetected);
            }
            if slot == previous {
                return Ok(());
            }
        }
        let mut encoded = [0; 16];
        encoded[..8].copy_from_slice(MAGIC);
        encoded[8..].copy_from_slice(&slot.to_be_bytes());
        self.store
            .put_or_replace(RecordDomain::Identity, RECORD_ID, &encoded)
    }
}
