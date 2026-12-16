use std::slice;

use crate::error::{NativeError, NativeResult};
use crate::secure_memory::{MemoryProtection, SecureRegion};
use aes::Aes256;
use camellia::Camellia256;
use cipher::{BlockCipher, BlockDecrypt, BlockEncrypt, KeyInit};
use kuznyechik::Kuznyechik;
use rayon::prelude::*;
use rayon::{ThreadPool, ThreadPoolBuilder};
use serpent::Serpent;
use twofish::Twofish;
use xts_mode::{Xts128, get_tweak_default};

const CIPHER_KEY_BYTES: usize = 32;
const MAX_CHAIN_CIPHERS: usize = 3;
const MAX_PARALLELISM: usize = 8;
const MIN_SECTORS_PER_PARALLEL_WORKER: usize = 32;

pub(crate) fn key_material_len_for_chain(chain_id: u32) -> NativeResult<usize> {
    chain_for(chain_id)
        .map(|chain| chain.len() * CIPHER_KEY_BYTES * 2)
        .ok_or(NativeError::UnsupportedAlgorithm)
}

#[derive(Clone, Copy)]
enum CipherId {
    Aes,
    Serpent,
    Twofish,
    Camellia,
    Kuznyechik,
}

pub struct NativeXtsContext {
    chain: Vec<CipherId>,
    key_material: SecureRegion,
    sector_size: usize,
    parallelism: usize,
    pool: Option<ThreadPool>,
}

impl NativeXtsContext {
    pub(crate) fn from_bytes(
        key_material: &[u8],
        chain_id: u32,
        sector_size: usize,
        parallelism: u32,
    ) -> NativeResult<Self> {
        let chain = chain_for(chain_id).ok_or(NativeError::UnsupportedAlgorithm)?;
        let expected_key_len = chain.len() * CIPHER_KEY_BYTES * 2;
        if key_material.len() != expected_key_len
            || sector_size < 16
            || !sector_size.is_multiple_of(16)
        {
            return Err(NativeError::InvalidLength);
        }
        let parallelism = (parallelism as usize).clamp(1, MAX_PARALLELISM);
        let mut keys = SecureRegion::allocate(expected_key_len)?;
        keys.replace(key_material)?;
        let pool = if parallelism > 1 {
            Some(
                ThreadPoolBuilder::new()
                    .num_threads(parallelism)
                    .thread_name(|index| format!("cvt-veracrypt-{index}"))
                    .build()
                    .map_err(|_| NativeError::ThreadPoolFailure)?,
            )
        } else {
            None
        };
        Ok(Self {
            chain,
            key_material: keys,
            sector_size,
            parallelism,
            pool,
        })
    }

    pub(crate) const fn protection(&self) -> MemoryProtection {
        self.key_material.protection()
    }

    pub fn crypt(
        &mut self,
        data: *mut u8,
        data_len: usize,
        data_unit_start: u64,
        encrypt: bool,
    ) -> NativeResult {
        if data_len == 0 || !data_len.is_multiple_of(self.sector_size) {
            return Err(NativeError::InvalidLength);
        }
        if data.is_null() {
            return Err(NativeError::NullPointer);
        }
        // SAFETY: the caller provides exclusive access to data_len bytes.
        let data = unsafe { slice::from_raw_parts_mut(data, data_len) };
        let stages: Vec<usize> = if encrypt {
            (0..self.chain.len()).collect()
        } else {
            (0..self.chain.len()).rev().collect()
        };
        for stage in stages {
            self.crypt_stage(data, data_unit_start, stage, encrypt)?;
        }
        Ok(())
    }

    fn crypt_stage(
        &self,
        data: &mut [u8],
        data_unit_start: u64,
        stage: usize,
        encrypt: bool,
    ) -> NativeResult {
        let primary_size = self.chain.len() * CIPHER_KEY_BYTES;
        let data_offset = stage * CIPHER_KEY_BYTES;
        let tweak_offset = primary_size + data_offset;
        self.key_material.with_bytes(|keys| {
            let data_key = &keys[data_offset..data_offset + CIPHER_KEY_BYTES];
            let tweak_key = &keys[tweak_offset..tweak_offset + CIPHER_KEY_BYTES];
            match self.chain[stage] {
                CipherId::Aes => {
                    self.run_stage::<Aes256>(data, data_unit_start, data_key, tweak_key, encrypt)
                }
                CipherId::Serpent => {
                    self.run_stage::<Serpent>(data, data_unit_start, data_key, tweak_key, encrypt)
                }
                CipherId::Twofish => {
                    self.run_stage::<Twofish>(data, data_unit_start, data_key, tweak_key, encrypt)
                }
                CipherId::Camellia => self.run_stage::<Camellia256>(
                    data,
                    data_unit_start,
                    data_key,
                    tweak_key,
                    encrypt,
                ),
                CipherId::Kuznyechik => self.run_stage::<Kuznyechik>(
                    data,
                    data_unit_start,
                    data_key,
                    tweak_key,
                    encrypt,
                ),
            }
        })
    }

    fn run_stage<C>(
        &self,
        data: &mut [u8],
        data_unit_start: u64,
        data_key: &[u8],
        tweak_key: &[u8],
        encrypt: bool,
    ) -> NativeResult
    where
        C: BlockCipher + BlockEncrypt + BlockDecrypt + KeyInit + Send,
    {
        let sector_count = data.len() / self.sector_size;
        if let Some(pool) = &self.pool
            && sector_count >= self.parallelism * MIN_SECTORS_PER_PARALLEL_WORKER
        {
            let sectors_per_fragment = sector_count.div_ceil(self.parallelism);
            let fragment_bytes = sectors_per_fragment * self.sector_size;
            return pool.install(|| {
                data.par_chunks_mut(fragment_bytes)
                    .enumerate()
                    .try_for_each(|(index, fragment)| {
                        let fragment_start = data_unit_start
                            .checked_add((index * sectors_per_fragment) as u64)
                            .ok_or(NativeError::InvalidLength)?;
                        crypt_fragment::<C>(
                            fragment,
                            self.sector_size,
                            fragment_start,
                            data_key,
                            tweak_key,
                            encrypt,
                        )
                    })
            });
        }
        crypt_fragment::<C>(
            data,
            self.sector_size,
            data_unit_start,
            data_key,
            tweak_key,
            encrypt,
        )
    }
}

fn crypt_fragment<C>(
    data: &mut [u8],
    sector_size: usize,
    data_unit_start: u64,
    data_key: &[u8],
    tweak_key: &[u8],
    encrypt: bool,
) -> NativeResult
where
    C: BlockCipher + BlockEncrypt + BlockDecrypt + KeyInit,
{
    let data_cipher = C::new_from_slice(data_key).map_err(|_| NativeError::InvalidLength)?;
    let tweak_cipher = C::new_from_slice(tweak_key).map_err(|_| NativeError::InvalidLength)?;
    let xts = Xts128::new(data_cipher, tweak_cipher);
    if encrypt {
        xts.encrypt_area(
            data,
            sector_size,
            data_unit_start as u128,
            get_tweak_default,
        );
    } else {
        xts.decrypt_area(
            data,
            sector_size,
            data_unit_start as u128,
            get_tweak_default,
        );
    }
    Ok(())
}

fn chain_for(chain_id: u32) -> Option<Vec<CipherId>> {
    use CipherId::*;
    let chain = match chain_id {
        0 => vec![Aes],
        1 => vec![Serpent],
        2 => vec![Twofish],
        3 => vec![Camellia],
        4 => vec![Kuznyechik],
        5 => vec![Twofish, Aes],
        6 => vec![Serpent, Twofish, Aes],
        7 => vec![Aes, Serpent],
        8 => vec![Aes, Twofish, Serpent],
        9 => vec![Serpent, Twofish],
        10 => vec![Kuznyechik, Camellia],
        11 => vec![Twofish, Kuznyechik],
        12 => vec![Serpent, Camellia],
        13 => vec![Aes, Kuznyechik],
        14 => vec![Camellia, Serpent, Kuznyechik],
        _ => return None,
    };
    debug_assert!(chain.len() <= MAX_CHAIN_CIPHERS);
    Some(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn aes_xts_round_trip() {
        let keys = [0x5a_u8; 64];
        let mut data = [0x33_u8; 1024];
        let original = data;
        let mut context = NativeXtsContext::from_bytes(&keys, 0, 512, 2).unwrap();
        context
            .crypt(data.as_mut_ptr(), data.len(), 256, true)
            .unwrap();
        assert_ne!(data, original);
        context
            .crypt(data.as_mut_ptr(), data.len(), 256, false)
            .unwrap();
        assert_eq!(data, original);
    }

    #[test]
    fn parallel_output_matches_serial_across_fragment_boundaries() {
        let keys = [0x37_u8; 64];
        let mut serial_data = vec![0_u8; 257 * 512];
        for (index, byte) in serial_data.iter_mut().enumerate() {
            *byte = (index.wrapping_mul(29).wrapping_add(11) & 0xff) as u8;
        }
        let mut parallel_data = serial_data.clone();
        let mut serial = NativeXtsContext::from_bytes(&keys, 0, 512, 1).unwrap();
        let mut parallel = NativeXtsContext::from_bytes(&keys, 0, 512, 4).unwrap();

        serial
            .crypt(serial_data.as_mut_ptr(), serial_data.len(), 65537, true)
            .unwrap();
        parallel
            .crypt(parallel_data.as_mut_ptr(), parallel_data.len(), 65537, true)
            .unwrap();

        assert_eq!(parallel_data, serial_data);
    }

    #[test]
    fn serpent_256_matches_zero_key_block_vector() {
        let cipher = Serpent::new_from_slice(&[0_u8; 32]).unwrap();
        let mut block = cipher::Block::<Serpent>::default();
        cipher.encrypt_block(&mut block);
        assert_eq!(block.as_slice(), &hex!("49672ba898d98df95019180445491089"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block.as_slice(), &[0_u8; 16]);
    }

    #[test]
    fn kuznyechik_matches_rfc7801_block_vector() {
        let key = hex!("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
        let cipher = Kuznyechik::new_from_slice(&key).unwrap();
        let mut block = cipher::Block::<Kuznyechik>::default();
        block.copy_from_slice(&hex!("1122334455667700ffeeddccbbaa9988"));
        cipher.encrypt_block(&mut block);
        assert_eq!(block.as_slice(), &hex!("7f679d90bebc24305a468d42b9d4edcd"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block.as_slice(), &hex!("1122334455667700ffeeddccbbaa9988"));
    }
}
