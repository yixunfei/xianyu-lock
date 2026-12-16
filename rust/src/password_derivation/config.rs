use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::aead::AeadAlgorithm;
use crate::error::{NativeError, NativeResult};

pub(super) const MAX_CONFIG_BYTES: usize = 16 * 1024;
pub(super) const MAX_BATCH: usize = 20;
pub(super) const DOMAIN: &[u8] = b"cipher-vault/password-derivation/v1\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Config {
    pub version: u32,
    pub salt: String,
    pub purpose: String,
    pub account: String,
    pub revision: u32,
    pub length: usize,
    pub alphabet: String,
    pub required_classes: u8,
    pub stages: Vec<u32>,
    pub use_master: bool,
    pub use_biometric: bool,
    pub kdf: Kdf,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Kdf {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Config {
    pub fn parse(bytes: &[u8]) -> NativeResult<Self> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let config: Self =
            serde_json::from_slice(bytes).map_err(|_| NativeError::InvalidParameter)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> NativeResult {
        if self.version != 1
            || self.revision == 0
            || self.purpose.trim().is_empty()
            || self.purpose.len() > 256
            || self.account.len() > 256
            || !(16..=128).contains(&self.length)
            || self.required_classes > 15
            || self.stages.is_empty()
            || self.stages.len() > 7
            || self.stages.iter().collect::<HashSet<_>>().len() != self.stages.len()
        {
            return Err(NativeError::InvalidParameter);
        }
        decode_salt(&self.salt)?;
        self.kdf.validate()?;
        for id in &self.stages {
            AeadAlgorithm::try_from(*id)?;
        }
        let chars: Vec<char> = self.alphabet.chars().collect();
        if !(2..=256).contains(&chars.len())
            || self.alphabet.len() > 1024
            || chars.iter().any(|ch| ch.is_control())
            || chars.iter().collect::<HashSet<_>>().len() != chars.len()
        {
            return Err(NativeError::InvalidParameter);
        }
        for bit in [1, 2, 4, 8] {
            if self.required_classes & bit != 0 && !chars.iter().any(|c| class(*c) == bit) {
                return Err(NativeError::InvalidParameter);
            }
        }
        Ok(())
    }

    pub fn context(&self, index: u32) -> NativeResult<Vec<u8>> {
        // Struct serialization fixes field order; imported JSON ordering cannot
        // affect output. Count is deliberately absent to preserve batch prefixes.
        let encoded = serde_json::to_vec(self).map_err(|_| NativeError::InvalidParameter)?;
        let mut context = DOMAIN.to_vec();
        context.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        context.extend_from_slice(&encoded);
        context.extend_from_slice(&index.to_be_bytes());
        Ok(context)
    }
}

impl Kdf {
    pub fn validate(&self) -> NativeResult {
        if !(65536..=262144).contains(&self.memory_kib)
            || self.memory_kib % 1024 != 0
            || !(3..=6).contains(&self.iterations)
            || !(1..=4).contains(&self.parallelism)
        {
            return Err(NativeError::InvalidParameter);
        }
        Ok(())
    }
}

pub(super) fn decode_salt(salt: &str) -> NativeResult<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(salt)
        .map_err(|_| NativeError::InvalidParameter)?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != salt {
        return Err(NativeError::InvalidParameter);
    }
    Ok(bytes)
}

pub(super) fn class(c: char) -> u8 {
    if c.is_ascii_lowercase() {
        1
    } else if c.is_ascii_uppercase() {
        2
    } else if c.is_ascii_digit() {
        4
    } else {
        8
    }
}
