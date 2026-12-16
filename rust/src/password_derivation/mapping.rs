//! Fixed v1 binary outputs, independent of editable password formatting options.
use super::engine;
use crate::error::{NativeError, NativeResult};
use crate::password_kdf::{SecureArgon2idParams, derive_argon2id_secure};
use crate::secure_memory::SecureRegion;
use hkdf::Hkdf;
use sha2::Sha256;

pub(super) const KEY_BYTES: usize = 32;
const RAW: &[u8] = b"cipher-vault/fingerprint-mapping/v1/raw\0";
const COMBINED: &[u8] = b"cipher-vault/fingerprint-mapping/v1/combined\0";

pub(super) enum Mode {
    Raw,
    Combined,
}

impl Mode {
    pub fn parse(mode: u8, short: u64, factor: u64) -> NativeResult<Self> {
        match (mode, short != 0, factor != 0) {
            (1, false, true) => Ok(Self::Raw),
            (2, true, true) => Ok(Self::Combined),
            _ => Err(NativeError::InvalidParameter),
        }
    }

    pub fn derive(self, salt: &[u8], short: u64, factor: u64) -> NativeResult<SecureRegion> {
        let factor = engine::snapshot(factor, 43, 43)?;
        factor.with_bytes(engine::validate_random_secret)?;
        let mut key = SecureRegion::allocate(KEY_BYTES)?;
        match self {
            Self::Raw => {
                // Exporting this file must not expose the device/recovery factor.
                key.with_initialized_mut(KEY_BYTES, |out| {
                    factor.with_bytes(|bytes| {
                        Hkdf::<Sha256>::new(Some(salt), bytes)
                            .expand(RAW, out)
                            .map_err(|_| NativeError::InvalidLength)
                    })
                })?;
            }
            Self::Combined => {
                let short = engine::snapshot(short, 1, 16384)?;
                // Fixed domain and canonical 43-byte factor, then the exact UTF-8 input.
                let prefix = COMBINED.len() + factor.len();
                let size = prefix + short.len();
                let mut input = SecureRegion::allocate(size)?;
                input.with_initialized_mut(size, |out| {
                    out[..COMBINED.len()].copy_from_slice(COMBINED);
                    factor.with_bytes(|f| out[COMBINED.len()..prefix].copy_from_slice(f));
                    short.with_bytes(|s| out[prefix..].copy_from_slice(s));
                    Ok(())
                })?;
                input.with_bytes(|bytes| {
                    derive_argon2id_secure(
                        bytes,
                        salt,
                        SecureArgon2idParams {
                            memory_kib: 65536,
                            iterations: 3,
                            parallelism: 4,
                            output_len: KEY_BYTES,
                        },
                        &mut key,
                    )
                })?;
            }
        }
        Ok(key)
    }
}
