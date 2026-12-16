use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{NativeError, NativeResult};
use crate::secure_communication::durable_session_job::DurableRecoveredSession;

use super::abi::RECOVERY_TOKEN_BYTES;

const TOKEN_MAGIC: &[u8; 8] = b"CVTDRT01";
const TOKEN_VERSION: u16 = 1;
const SESSION_OFFSET: usize = 16;
const RECEIPT_OFFSET: usize = SESSION_OFFSET + 16;
const METADATA_DIGEST_OFFSET: usize = RECEIPT_OFFSET + 48;
const EPOCH_OFFSET: usize = METADATA_DIGEST_OFFSET + 32;
const PHASE_OFFSET: usize = EPOCH_OFFSET + 8;

pub(crate) fn encode(
    conversation_generation: [u8; 16],
    recovered: &DurableRecoveredSession,
) -> [u8; RECOVERY_TOKEN_BYTES] {
    let mut token = [0_u8; RECOVERY_TOKEN_BYTES];
    token[..TOKEN_MAGIC.len()].copy_from_slice(TOKEN_MAGIC);
    token[8..10].copy_from_slice(&TOKEN_VERSION.to_be_bytes());
    token[SESSION_OFFSET..RECEIPT_OFFSET].copy_from_slice(&conversation_generation);
    token[RECEIPT_OFFSET..METADATA_DIGEST_OFFSET].copy_from_slice(&recovered.receipt().encode());
    token[METADATA_DIGEST_OFFSET..EPOCH_OFFSET]
        .copy_from_slice(&Sha256::digest(recovered.metadata()));
    token[EPOCH_OFFSET..PHASE_OFFSET].copy_from_slice(&recovered.epoch().to_be_bytes());
    token[PHASE_OFFSET] = recovered.phase() as u8;
    token
}

pub(crate) fn verify_exact(expected: &[u8; RECOVERY_TOKEN_BYTES], supplied: &[u8]) -> NativeResult {
    if supplied.len() != RECOVERY_TOKEN_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if expected.ct_eq(supplied).unwrap_u8() != 1 {
        return Err(NativeError::AuthenticationFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_verifier_rejects_length_and_tampering() {
        let expected = [0x51; RECOVERY_TOKEN_BYTES];
        verify_exact(&expected, &expected).unwrap();
        assert_eq!(
            verify_exact(&expected, &expected[..RECOVERY_TOKEN_BYTES - 1]),
            Err(NativeError::InvalidLength)
        );
        let mut tampered = expected;
        tampered[17] ^= 1;
        assert_eq!(
            verify_exact(&expected, &tampered),
            Err(NativeError::AuthenticationFailed)
        );
    }
}
