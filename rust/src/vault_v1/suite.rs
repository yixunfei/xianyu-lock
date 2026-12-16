use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aead::{self, AeadAlgorithm, TAG_BYTES};
use crate::error::{NativeError, NativeResult};
use crate::secure_memory::SecureRegion;

pub(crate) const MAX_SUITE_STAGES: usize = 8;
pub(crate) const NONCE_SEED_BYTES: usize = 32;

const KEY_DOMAIN: &[u8] = b"cvt-vault1-suite-stage-key-v1";
const NONCE_DOMAIN: &[u8] = b"cvt-vault1-suite-stage-nonce-v1";
const AAD_DOMAIN: &[u8] = b"cvt-vault1-suite-stage-aad-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CryptoSuite {
    stages: Vec<AeadAlgorithm>,
}

impl CryptoSuite {
    pub(crate) fn from_native_ids(ids: &[u32]) -> NativeResult<Self> {
        if ids.is_empty() || ids.len() > MAX_SUITE_STAGES {
            return Err(NativeError::InvalidLength);
        }
        let mut stages = Vec::with_capacity(ids.len());
        for id in ids {
            stages.push(AeadAlgorithm::try_from(*id)?);
        }
        Self::new(stages)
    }

    pub(crate) fn from_wire_ids(ids: &[u8]) -> NativeResult<Self> {
        let native_ids = ids.iter().map(|id| u32::from(*id)).collect::<Vec<_>>();
        Self::from_native_ids(&native_ids)
    }

    fn new(stages: Vec<AeadAlgorithm>) -> NativeResult<Self> {
        if stages.is_empty() || stages.len() > MAX_SUITE_STAGES {
            return Err(NativeError::InvalidLength);
        }
        let mut seen = [false; 8];
        for stage in &stages {
            let id = *stage as usize;
            if id >= seen.len() || seen[id] {
                return Err(NativeError::InvalidParameter);
            }
            seen[id] = true;
        }
        Ok(Self { stages })
    }

    pub(crate) fn stage_count(&self) -> usize {
        self.stages.len()
    }

    pub(crate) fn tag_bytes(&self) -> NativeResult<usize> {
        self.stage_count()
            .checked_mul(TAG_BYTES)
            .ok_or(NativeError::InvalidLength)
    }

    pub(crate) fn wire_ids(&self) -> Vec<u8> {
        self.stages.iter().map(|stage| *stage as u8).collect()
    }

    pub(crate) fn encrypt(
        &self,
        base_key: &SecureRegion,
        nonce_seed: &[u8; NONCE_SEED_BYTES],
        base_aad: &[u8],
        input: &[u8],
    ) -> NativeResult<Vec<u8>> {
        let mut active = Zeroizing::new(input.to_vec());
        for (index, algorithm) in self.stages.iter().copied().enumerate() {
            let key = self.derive_stage_key(base_key, base_aad, index, algorithm)?;
            let nonce = self.derive_nonce(nonce_seed, base_aad, index, algorithm);
            let aad = self.stage_aad(base_aad, index, algorithm, active.len())?;
            let next = key.with_bytes(|key_bytes| {
                aead::process_slices(algorithm, true, key_bytes, &nonce, &aad, &active)
            })?;
            active = Zeroizing::new(next);
        }
        Ok(active.to_vec())
    }

    pub(crate) fn decrypt(
        &self,
        base_key: &SecureRegion,
        nonce_seed: &[u8; NONCE_SEED_BYTES],
        base_aad: &[u8],
        input: &[u8],
    ) -> NativeResult<Zeroizing<Vec<u8>>> {
        let plaintext_len = self.plaintext_len(input.len())?;
        let mut output = Zeroizing::new(vec![0_u8; plaintext_len]);
        self.decrypt_into(base_key, nonce_seed, base_aad, input, &mut output)?;
        Ok(output)
    }

    pub(crate) fn decrypt_into(
        &self,
        base_key: &SecureRegion,
        nonce_seed: &[u8; NONCE_SEED_BYTES],
        base_aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> NativeResult {
        let plaintext_len = self.plaintext_len(input.len())?;
        if output.len() != plaintext_len {
            return Err(NativeError::InvalidLength);
        }
        let mut active = Zeroizing::new(input.to_vec());
        for index in (0..self.stages.len()).rev() {
            let algorithm = self.stages[index];
            let stage_plain_len = active
                .len()
                .checked_sub(TAG_BYTES)
                .ok_or(NativeError::InvalidLength)?;
            let key = self.derive_stage_key(base_key, base_aad, index, algorithm)?;
            let nonce = self.derive_nonce(nonce_seed, base_aad, index, algorithm);
            let aad = self.stage_aad(base_aad, index, algorithm, stage_plain_len)?;
            if index == 0 {
                return key.with_bytes(|key_bytes| {
                    aead::process_slices_into(
                        algorithm, false, key_bytes, &nonce, &aad, &active, output,
                    )
                });
            }
            let mut next = Zeroizing::new(vec![0_u8; stage_plain_len]);
            key.with_bytes(|key_bytes| {
                aead::process_slices_into(
                    algorithm, false, key_bytes, &nonce, &aad, &active, &mut next,
                )
            })?;
            active = next;
        }
        Err(NativeError::InternalPanic)
    }

    fn plaintext_len(&self, ciphertext_len: usize) -> NativeResult<usize> {
        ciphertext_len
            .checked_sub(self.tag_bytes()?)
            .ok_or(NativeError::InvalidLength)
    }

    fn derive_stage_key(
        &self,
        base_key: &SecureRegion,
        base_aad: &[u8],
        index: usize,
        algorithm: AeadAlgorithm,
    ) -> NativeResult<SecureRegion> {
        let mut info = Vec::with_capacity(64);
        info.extend_from_slice(KEY_DOMAIN);
        self.append_descriptor(&mut info);
        info.push(u8::try_from(index).map_err(|_| NativeError::InvalidLength)?);
        info.push(algorithm as u8);
        let salt: [u8; 32] = Sha256::digest(base_aad).into();
        let mut output = SecureRegion::allocate(algorithm.key_bytes())?;
        output.with_initialized_mut(algorithm.key_bytes(), |destination| {
            base_key.with_bytes(|source| {
                Hkdf::<Sha256>::new(Some(&salt), source)
                    .expand(&info, destination)
                    .map_err(|_| NativeError::CryptoFailure)
            })
        })?;
        Ok(output)
    }

    fn derive_nonce(
        &self,
        seed: &[u8; NONCE_SEED_BYTES],
        base_aad: &[u8],
        index: usize,
        algorithm: AeadAlgorithm,
    ) -> Zeroizing<Vec<u8>> {
        let mut digest = Sha256::new();
        digest.update(NONCE_DOMAIN);
        digest.update(seed);
        digest.update(self.descriptor());
        digest.update([index as u8, algorithm as u8]);
        digest.update(Sha256::digest(base_aad));
        let digest = digest.finalize();
        Zeroizing::new(digest[..algorithm.nonce_bytes()].to_vec())
    }

    fn stage_aad(
        &self,
        base_aad: &[u8],
        index: usize,
        algorithm: AeadAlgorithm,
        plaintext_len: usize,
    ) -> NativeResult<Vec<u8>> {
        let mut output = Vec::with_capacity(AAD_DOMAIN.len() + base_aad.len() + 32);
        output.extend_from_slice(AAD_DOMAIN);
        self.append_descriptor(&mut output);
        output.push(u8::try_from(index).map_err(|_| NativeError::InvalidLength)?);
        output.push(algorithm as u8);
        output.extend_from_slice(
            &u64::try_from(plaintext_len)
                .map_err(|_| NativeError::InvalidLength)?
                .to_le_bytes(),
        );
        output.extend_from_slice(base_aad);
        Ok(output)
    }

    fn descriptor(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.stages.len() + 1);
        self.append_descriptor(&mut output);
        output
    }

    fn append_descriptor(&self, output: &mut Vec<u8>) {
        output.push(self.stages.len() as u8);
        output.extend(self.stages.iter().map(|stage| *stage as u8));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecureRegion {
        let mut key = SecureRegion::allocate(32).unwrap();
        key.with_initialized_mut(32, |bytes| {
            bytes.fill(0x42);
            Ok(())
        })
        .unwrap();
        key
    }

    #[test]
    fn every_single_stage_and_a_mixed_cascade_round_trip() {
        let suites = [
            vec![0],
            vec![2],
            vec![3],
            vec![4],
            vec![5],
            vec![6],
            vec![7],
            vec![0, 4, 3, 5, 6, 7, 2],
        ];
        for ids in suites {
            let suite = CryptoSuite::from_native_ids(&ids).unwrap();
            let encrypted = suite
                .encrypt(&key(), &[0x55; NONCE_SEED_BYTES], b"context", b"secret")
                .unwrap();
            let decrypted = suite
                .decrypt(&key(), &[0x55; NONCE_SEED_BYTES], b"context", &encrypted)
                .unwrap();
            assert_eq!(&*decrypted, b"secret", "{ids:?}");
        }
    }

    #[test]
    fn duplicate_and_unknown_stages_are_rejected() {
        assert_eq!(
            CryptoSuite::from_native_ids(&[0, 0]),
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(
            CryptoSuite::from_native_ids(&[99]),
            Err(NativeError::UnsupportedAlgorithm)
        );
    }
}
