//! Durable representation of the OpenMLS wrapper-owned runtime sidecar.

use cipher_vault_secure_comm_core::secure_communication::MlsSessionSnapshot;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::DurableProviderError;

pub(crate) const MAX_SESSION_RUNTIME_BYTES: usize = 1024 * 1024;
const MIN_SESSION_RUNTIME_BYTES: usize = 8 + 2 + 24 + 4 + 16;
const RUNTIME_MAGIC: [u8; 8] = *b"CVTMSR01";
const RUNTIME_VERSION: u16 = 1;
const ENVELOPE_HEADER_BYTES: usize = 8 + 2 + 24 + 4;

/// A transaction-scoped metadata/runtime pair loaded from the authenticated
/// SQLCipher aggregate. The runtime bytes remain opaque until the identity-
/// bound OpenMLS session restore validates and decrypts them.
pub struct StoredOpenMlsSessionState {
    metadata: MlsSessionSnapshot,
    runtime_snapshot: Zeroizing<Vec<u8>>,
}

impl StoredOpenMlsSessionState {
    pub(crate) fn new(
        metadata: MlsSessionSnapshot,
        expected_metadata_digest: &[u8],
        runtime_snapshot: Vec<u8>,
    ) -> Result<Self, DurableProviderError> {
        if expected_metadata_digest != metadata_digest(&metadata)?
            || validate_runtime_envelope(&runtime_snapshot).is_err()
        {
            return Err(DurableProviderError::Integrity);
        }
        Ok(Self {
            metadata,
            runtime_snapshot: Zeroizing::new(runtime_snapshot),
        })
    }

    pub fn metadata(&self) -> &MlsSessionSnapshot {
        &self.metadata
    }

    pub fn runtime_snapshot_bytes(&self) -> &[u8] {
        &self.runtime_snapshot
    }
}

impl core::fmt::Debug for StoredOpenMlsSessionState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StoredOpenMlsSessionState")
            .field("metadata", &self.metadata)
            .field("runtime_bytes", &self.runtime_snapshot.len())
            .finish()
    }
}

pub(crate) fn metadata_digest(
    metadata: &MlsSessionSnapshot,
) -> Result<[u8; 32], DurableProviderError> {
    let encoded = metadata
        .encode()
        .map_err(|_| DurableProviderError::InvalidInput)?;
    Ok(Sha256::digest(encoded).into())
}

pub(crate) fn validate_runtime_envelope(bytes: &[u8]) -> Result<(), DurableProviderError> {
    if bytes.len() < MIN_SESSION_RUNTIME_BYTES || bytes.len() > MAX_SESSION_RUNTIME_BYTES {
        return Err(DurableProviderError::InvalidInput);
    }
    if bytes[..RUNTIME_MAGIC.len()] != RUNTIME_MAGIC
        || u16::from_be_bytes([bytes[8], bytes[9]]) != RUNTIME_VERSION
    {
        return Err(DurableProviderError::InvalidInput);
    }
    let ciphertext_length = u32::from_be_bytes(
        bytes[ENVELOPE_HEADER_BYTES - 4..ENVELOPE_HEADER_BYTES]
            .try_into()
            .map_err(|_| DurableProviderError::InvalidInput)?,
    ) as usize;
    if ciphertext_length < 16
        || ENVELOPE_HEADER_BYTES.checked_add(ciphertext_length) != Some(bytes.len())
    {
        return Err(DurableProviderError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outer_runtime_envelope_is_strict_and_bounded() {
        let mut valid = Vec::from(RUNTIME_MAGIC);
        valid.extend_from_slice(&RUNTIME_VERSION.to_be_bytes());
        valid.extend_from_slice(&[0x11; 24]);
        valid.extend_from_slice(&16_u32.to_be_bytes());
        valid.extend_from_slice(&[0x22; 16]);
        assert_eq!(valid.len(), MIN_SESSION_RUNTIME_BYTES);
        validate_runtime_envelope(&valid).unwrap();

        let mut wrong_length = valid.clone();
        wrong_length[37] = 15;
        assert!(validate_runtime_envelope(&wrong_length).is_err());
        valid[0] ^= 0x80;
        assert!(validate_runtime_envelope(&valid).is_err());
    }
}
