//! Native-only command outcomes. The sealed result shares the MLS transaction.

use std::io::{Cursor, Read};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use cipher_vault_secure_comm_durable::{
    CoordinatedDurableProviderTransaction, StoredCommandResult, StoredOutboxCommand,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::*;
use crate::secure_communication::durable_checkpoint_store::NativeCheckpointStore;

const MAGIC: &[u8; 8] = b"CVTCMD01";
const MAX_RECORDED_AT_MS: u64 = 253_402_300_799_999;
const MAX_RESULT: usize = MAX_BOOTSTRAP_BUNDLE_BYTES + MAX_APPLICATION_BYTES + 256;

#[derive(Default)]
pub(crate) struct CommandOutcome<'a> {
    pub primary: [u8; 32],
    pub secondary: [u8; 32],
    pub digest: [u8; 32],
    pub key_package_ref: [u8; 32],
    pub epoch: u64,
    pub wire: &'a [u8],
    pub plaintext: &'a [u8],
}

pub(crate) struct RestoredCommandOutcome {
    pub operation: u32,
    pub recorded_at_ms: u64,
    pub primary: [u8; 32],
    pub secondary: [u8; 32],
    pub digest: [u8; 32],
    pub key_package_ref: [u8; 32],
    pub epoch: u64,
    pub wire: Vec<u8>,
    pub plaintext: Zeroizing<Vec<u8>>,
}

pub(crate) struct CommandJournal {
    pub id: [u8; 16],
    pub operation: u32,
    key: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
    request_digest: [u8; 32],
}

impl CommandJournal {
    pub(crate) fn request_digest(&self) -> [u8; 32] {
        self.request_digest
    }

    pub fn new(
        context: &NativeDurableSessionContext,
        id: [u8; 16],
        operation: u32,
        request: &[u8],
    ) -> Result<Self, NativeDurableSessionJobError> {
        let root = context.identity.derive_session_runtime_snapshot_key();
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(b"cvt.secure-comm/command-result/v1"), &*root)
            .expand(&context.conversation_generation, &mut *key)
            .map_err(|_| NativeError::CryptoFailure)?;
        let mut request_key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(b"cvt.secure-comm/command-request/v1"), &*root)
            .expand(&context.conversation_generation, &mut *request_key)
            .map_err(|_| NativeError::CryptoFailure)?;
        let mut aad = b"cvt.secure-comm/command-binding/v1".to_vec();
        aad.extend_from_slice(&context.conversation_generation);
        aad.extend_from_slice(&id);
        aad.push(if context.role.is_initiator() { 1 } else { 2 });
        aad.extend_from_slice(&Sha256::digest(&context.peer_certificate));
        aad.extend_from_slice(&context.peer_leaf_signature_public_key);
        aad.extend_from_slice(&context.peer_trusted_root_public_key);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&*request_key)
            .map_err(|_| NativeError::CryptoFailure)?;
        mac.update(&aad);
        mac.update(&operation.to_be_bytes());
        mac.update(request);
        Ok(Self {
            id,
            operation,
            key,
            aad,
            request_digest: mac.finalize().into_bytes().into(),
        })
    }

    pub fn stage(
        &self,
        transaction: &CoordinatedDurableProviderTransaction<'_, NativeCheckpointStore>,
        session_id: &[u8; 16],
        outcome: CommandOutcome<'_>,
    ) -> Result<(), NativeDurableSessionJobError> {
        let recorded_at_ms = recorded_at_ms()?;
        if !outcome.wire.is_empty() {
            let object = match self.operation {
                2 | 5 | 7 | 16 => outcome.primary,
                3 | 8 | 17 => outcome.secondary,
                _ => return Err(DurableProviderError::Integrity.into()),
            };
            if object != <[u8; 32]>::from(Sha256::digest(outcome.wire)) {
                return Err(DurableProviderError::Integrity.into());
            }
            transaction.stage_outbox_command(
                session_id,
                &object,
                &StoredOutboxCommand {
                    command_id: self.id,
                    operation: self.operation,
                    recorded_at_ms,
                },
            )?;
        }
        transaction.stage_command_result(
            session_id,
            &self.id,
            &self.seal_at(outcome, recorded_at_ms)?,
        )?;
        Ok(())
    }

    fn seal(
        &self,
        outcome: CommandOutcome<'_>,
    ) -> Result<StoredCommandResult, NativeDurableSessionJobError> {
        self.seal_at(outcome, recorded_at_ms()?)
    }

    fn seal_at(
        &self,
        outcome: CommandOutcome<'_>,
        recorded_at_ms: u64,
    ) -> Result<StoredCommandResult, NativeDurableSessionJobError> {
        let encoded = encode(self.operation, recorded_at_ms, &outcome)?;
        let mut nonce = [0; 24];
        getrandom::getrandom(&mut nonce).map_err(|_| NativeError::CryptoFailure)?;
        let mut aad = self.aad.clone();
        aad.extend_from_slice(&self.request_digest);
        let ciphertext = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &encoded,
                    aad: &aad,
                },
            )
            .map_err(|_| NativeError::CryptoFailure)?;
        let mut sealed_result = nonce.to_vec();
        sealed_result.extend_from_slice(&ciphertext);
        Ok(StoredCommandResult {
            request_digest: self.request_digest,
            sealed_result,
        })
    }

    pub fn restore(
        &self,
        stored: StoredCommandResult,
        exact_retry: bool,
    ) -> Result<RestoredCommandOutcome, NativeDurableSessionJobError> {
        if exact_retry && !bool::from(stored.request_digest.ct_eq(&self.request_digest)) {
            return Err(NativeError::Conflict.into());
        }
        if !(40..=MAX_RESULT + 40).contains(&stored.sealed_result.len()) {
            return Err(DurableProviderError::Integrity.into());
        }
        let mut aad = self.aad.clone();
        aad.extend_from_slice(&stored.request_digest);
        let plaintext = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.key).into())
                .decrypt(
                    XNonce::from_slice(&stored.sealed_result[..24]),
                    Payload {
                        msg: &stored.sealed_result[24..],
                        aad: &aad,
                    },
                )
                .map_err(|_| DurableProviderError::Integrity)?,
        );
        let outcome = decode(&plaintext)?;
        if exact_retry && outcome.operation != self.operation {
            return Err(DurableProviderError::Integrity.into());
        }
        Ok(outcome)
    }
}

impl NativeDurableSessionContext {
    pub(crate) fn stage_command(
        &self,
        transaction: &CoordinatedDurableProviderTransaction<'_, NativeCheckpointStore>,
        outcome: CommandOutcome<'_>,
    ) -> Result<(), NativeDurableSessionJobError> {
        if let Some(command) = &self.command {
            command.stage(transaction, &self.conversation_generation, outcome)?;
        }
        Ok(())
    }
}

fn recorded_at_ms() -> Result<u64, NativeDurableSessionJobError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .ok_or_else(|| NativeError::Unavailable.into())
}

fn encode(
    operation: u32,
    recorded_at_ms: u64,
    value: &CommandOutcome<'_>,
) -> Result<Zeroizing<Vec<u8>>, NativeDurableSessionJobError> {
    if !(1..=MAX_RECORDED_AT_MS).contains(&recorded_at_ms)
        || value.wire.len() > MAX_BOOTSTRAP_BUNDLE_BYTES
        || value.plaintext.len() > MAX_APPLICATION_BYTES
    {
        return Err(NativeError::InvalidLength.into());
    }
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        164 + value.wire.len() + value.plaintext.len(),
    ));
    encoded.extend_from_slice(MAGIC);
    encoded.extend_from_slice(&operation.to_be_bytes());
    encoded.extend_from_slice(&recorded_at_ms.to_be_bytes());
    for field in [
        &value.primary,
        &value.secondary,
        &value.digest,
        &value.key_package_ref,
    ] {
        encoded.extend_from_slice(field);
    }
    encoded.extend_from_slice(&value.epoch.to_be_bytes());
    encoded.extend_from_slice(&(value.wire.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&(value.plaintext.len() as u32).to_be_bytes());
    encoded.extend_from_slice(value.wire);
    encoded.extend_from_slice(value.plaintext);
    Ok(encoded)
}

fn decode(encoded: &[u8]) -> Result<RestoredCommandOutcome, NativeDurableSessionJobError> {
    let mut reader = Cursor::new(encoded);
    if &read_fixed::<8>(&mut reader)? != MAGIC {
        return Err(DurableProviderError::Integrity.into());
    }
    let operation = u32::from_be_bytes(read_fixed(&mut reader)?);
    let recorded_at_ms = u64::from_be_bytes(read_fixed(&mut reader)?);
    let primary = read_fixed(&mut reader)?;
    let secondary = read_fixed(&mut reader)?;
    let digest = read_fixed(&mut reader)?;
    let key_package_ref = read_fixed(&mut reader)?;
    let epoch = u64::from_be_bytes(read_fixed(&mut reader)?);
    let wire_len = u32::from_be_bytes(read_fixed(&mut reader)?) as usize;
    let plaintext_len = u32::from_be_bytes(read_fixed(&mut reader)?) as usize;
    if !(1..=MAX_RECORDED_AT_MS).contains(&recorded_at_ms)
        || wire_len > MAX_BOOTSTRAP_BUNDLE_BYTES
        || plaintext_len > MAX_APPLICATION_BYTES
        || reader.position() as usize + wire_len + plaintext_len != encoded.len()
        || !matches!(operation, 2..=9 | 16 | 17)
        || ((operation == 6) != (plaintext_len != 0))
        || (operation == 6 && wire_len != 0)
    {
        return Err(DurableProviderError::Integrity.into());
    }
    let mut wire = vec![0; wire_len];
    let mut plaintext = Zeroizing::new(vec![0; plaintext_len]);
    reader
        .read_exact(&mut wire)
        .map_err(|_| DurableProviderError::Integrity)?;
    reader
        .read_exact(&mut plaintext)
        .map_err(|_| DurableProviderError::Integrity)?;
    Ok(RestoredCommandOutcome {
        operation,
        recorded_at_ms,
        primary,
        secondary,
        digest,
        key_package_ref,
        epoch,
        wire,
        plaintext,
    })
}

fn read_fixed<const N: usize>(
    reader: &mut Cursor<&[u8]>,
) -> Result<[u8; N], NativeDurableSessionJobError> {
    let mut bytes = [0; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| DurableProviderError::Integrity)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::provision_first_device;

    fn context() -> NativeDurableSessionContext {
        let (_, _, local) = provision_first_device(1, 100).unwrap();
        let (_, _, peer) = provision_first_device(1, 100).unwrap();
        NativeDurableSessionContext::new(
            Arc::new(local),
            peer.certificate().encode().unwrap(),
            peer.mls_leaf_public_key(),
            peer.root_public_key(),
            None,
            [1; 16],
            SessionRole::Initiator,
        )
        .unwrap()
    }

    #[test]
    fn sealed_command_rejects_tampering_wrong_id_and_changed_request() {
        let context = context();
        let journal = CommandJournal::new(&context, [2; 16], 6, b"request").unwrap();
        let outcome = || CommandOutcome {
            primary: [3; 32],
            plaintext: b"protected",
            ..Default::default()
        };
        let opened = journal
            .restore(journal.seal(outcome()).unwrap(), true)
            .unwrap();
        assert_eq!(&*opened.plaintext, b"protected");
        assert!(opened.wire.is_empty());
        let wrong_id = CommandJournal::new(&context, [4; 16], 6, b"request").unwrap();
        assert!(
            wrong_id
                .restore(journal.seal(outcome()).unwrap(), false)
                .is_err()
        );
        let changed = CommandJournal::new(&context, [2; 16], 6, b"different").unwrap();
        assert!(
            changed
                .restore(journal.seal(outcome()).unwrap(), true)
                .is_err()
        );
        for offset in [0, 24, 55] {
            let mut corrupted = journal.seal(outcome()).unwrap();
            corrupted.sealed_result[offset] ^= 1;
            assert!(journal.restore(corrupted, false).is_err());
        }
    }

    #[test]
    fn command_decoder_rejects_trailing_truncated_and_oversized_data() {
        let outcome = CommandOutcome {
            plaintext: b"protected",
            ..Default::default()
        };
        let encoded = encode(6, 123, &outcome).unwrap();
        assert_eq!(decode(&encoded).unwrap().recorded_at_ms, 123);
        for length in [0, 7, 155, encoded.len() - 1] {
            assert!(decode(&encoded[..length]).is_err());
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
        let mut oversized = encoded.clone();
        oversized[156..160].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode(&oversized).is_err());
        assert!(decode(&encode(5, 123, &outcome).unwrap()).is_err());
        let mut old = encoded.clone();
        old[..8].copy_from_slice(b"CVTCMD02");
        assert!(decode(&old).is_err());
        assert!(encode(6, 0, &outcome).is_err());
        assert!(encode(6, MAX_RECORDED_AT_MS + 1, &outcome).is_err());
    }
}
