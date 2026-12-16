use crate::error::{NativeError, NativeResult};
use crate::password_kdf::{self, SecureArgon2idParams};
use crate::secure_memory::{MemoryProtection, SecureRegion};
use blake2::Blake2s256;
use hmac::SimpleHmac;
use pbkdf2::pbkdf2;
use sha2::{Sha256, Sha512};
use streebog::Streebog512;
use whirlpool::Whirlpool;

const MAX_PASSWORD_BYTES: usize = 1024;
const VOLUME_SALT_BYTES: usize = 64;
const MAX_OUTPUT_BYTES: usize = 256;
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
pub(crate) fn derive_secure(
    password: &[u8],
    salt: &[u8],
    kdf_id: u32,
    iterations: u32,
    memory_kib: u32,
    output_len: usize,
    output: &mut SecureRegion,
) -> NativeResult<MemoryProtection> {
    if password.len() > MAX_PASSWORD_BYTES
        || salt.len() != VOLUME_SALT_BYTES
        || output_len == 0
        || output_len > MAX_OUTPUT_BYTES
        || output.capacity() < output_len
        || iterations == 0
        || (kdf_id != 5 && iterations > MAX_PBKDF2_ITERATIONS)
    {
        return Err(NativeError::InvalidLength);
    }
    if kdf_id == 5 {
        return password_kdf::derive_argon2id_secure(
            password,
            salt,
            SecureArgon2idParams {
                memory_kib,
                iterations,
                parallelism: 1,
                output_len,
            },
            output,
        );
    }
    if memory_kib != 0 {
        return Err(NativeError::InvalidParameter);
    }
    let protection = output.protection();
    output.with_initialized_mut(output_len, |bytes| match kdf_id {
        0 => derive_pbkdf2::<Sha512>(password, salt, iterations, bytes),
        1 => derive_pbkdf2::<Sha256>(password, salt, iterations, bytes),
        2 => derive_pbkdf2::<Whirlpool>(password, salt, iterations, bytes),
        3 => derive_pbkdf2::<Blake2s256>(password, salt, iterations, bytes),
        4 => derive_pbkdf2::<Streebog512>(password, salt, iterations, bytes),
        _ => Err(NativeError::UnsupportedAlgorithm),
    })?;
    Ok(protection)
}

fn derive_pbkdf2<D>(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> NativeResult
where
    D: digest::Digest + digest::core_api::BlockSizeUser + Clone + Default + Sync,
    SimpleHmac<D>: hmac::Mac,
{
    pbkdf2::<SimpleHmac<D>>(password, salt, iterations, output)
        .map_err(|_| NativeError::CryptoFailure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use digest::Digest;
    use hex_literal::hex;

    #[test]
    fn veracrypt_pbkdf2_digests_match_standard_empty_vectors() {
        assert_eq!(
            Blake2s256::digest([]).as_slice(),
            &hex!("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        );
        assert_eq!(
            Streebog512::digest([]).as_slice(),
            &hex!(
                "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a"
            )
        );
    }
}
