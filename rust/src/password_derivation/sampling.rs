use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::config::{Config, class};
use crate::error::{NativeError, NativeResult};
use crate::secure_memory::SecureRegion;

pub(super) fn password(seed: &SecureRegion, config: &Config) -> NativeResult<SecureRegion> {
    let alphabet: Vec<char> = config.alphabet.chars().collect();
    let mut stream = Stream {
        seed,
        block: Zeroizing::new([0; 32]),
        offset: 32,
        counter: 0,
    };
    let mut output = SecureRegion::allocate(config.length * 4)?;
    let mut candidate = SecureRegion::allocate(config.length * 4)?;
    // Reject complete candidates for required classes. Injecting one character
    // per class and then shuffling would bias the distribution.
    for _ in 0..4096 {
        let (mask, written) = candidate.with_initialized_mut(config.length * 4, |bytes| {
            let mut mask = 0;
            let mut written = 0;
            for _ in 0..config.length {
                let character = alphabet[stream.index(alphabet.len())?];
                mask |= class(character);
                written += character
                    .encode_utf8(&mut bytes[written..written + 4])
                    .len();
            }
            Ok((mask, written))
        })?;
        if mask & config.required_classes == config.required_classes {
            candidate.with_bytes(|bytes| output.replace(&bytes[..written]))?;
            return Ok(output);
        }
    }
    Err(NativeError::CapacityExceeded)
}

struct Stream<'a> {
    seed: &'a SecureRegion,
    block: Zeroizing<[u8; 32]>,
    offset: usize,
    counter: u32,
}

impl Stream<'_> {
    fn next(&mut self) -> NativeResult<u8> {
        if self.offset == 32 {
            self.counter = self
                .counter
                .checked_add(1)
                .ok_or(NativeError::CapacityExceeded)?;
            self.seed.with_bytes(|key| {
                let mut mac =
                    Hmac::<Sha256>::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
                mac.update(b"cipher-vault/password-derivation/v1/stream\0");
                mac.update(&self.counter.to_be_bytes());
                self.block.copy_from_slice(&mac.finalize().into_bytes());
                Ok(())
            })?;
            self.offset = 0;
        }
        let value = self.block[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn index(&mut self, size: usize) -> NativeResult<usize> {
        let limit = 256 - 256 % size;
        for _ in 0..1024 {
            let value = self.next()? as usize;
            if value < limit {
                return Ok(value % size);
            }
        }
        Err(NativeError::CapacityExceeded)
    }
}
