use std::{
    borrow::Borrow,
    hash::{Hash, Hasher},
    ops::Deref,
};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{SeqAccess, Visitor},
};
use zeroize::{Zeroize, Zeroizing};

use super::MemoryStorageError;
use crate::secure_communication::codec::SecretWriter;

pub(super) const MAX_SERIALIZED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub(crate) fn from_secret(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
    pub(crate) fn concat(parts: &[&[u8]]) -> Result<Self, MemoryStorageError> {
        let mut writer = SecretWriter::new(MAX_SERIALIZED_BYTES);
        for part in parts {
            writer
                .put_fixed(part)
                .map_err(|_| MemoryStorageError::SerializationError)?;
        }
        Ok(Self(writer.finish()))
    }
}

impl Deref for SecretBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Borrow<[u8]> for SecretBytes {
    fn borrow(&self) -> &[u8] {
        &self.0
    }
}
impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for SecretBytes {}
impl PartialOrd for SecretBytes {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for SecretBytes {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
impl Hash for SecretBytes {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Explicitly wipe before release, including test observation of cleanup.
        self.0.as_mut_slice().zeroize();
        #[cfg(test)]
        super::tests::record_wipe(&self.0);
    }
}

impl Serialize for SecretBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SecretBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;
        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = SecretBytes;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded byte array")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut writer = SecretWriter::new(MAX_SERIALIZED_BYTES);
                while let Some(byte) = sequence.next_element::<u8>()? {
                    writer.put_u8(byte).map_err(serde::de::Error::custom)?;
                }
                Ok(SecretBytes(writer.finish()))
            }
        }
        deserializer.deserialize_seq(BytesVisitor)
    }
}

/// serde_json::to_vec reallocates ordinary buffers. This writer wipes each
/// replaced allocation and owns partial output even when Serialize fails.
pub(crate) fn serialize<T: Serialize + ?Sized>(
    value: &T,
) -> Result<SecretBytes, serde_json::Error> {
    let mut writer = SecretWriter::new(MAX_SERIALIZED_BYTES);
    serde_json::to_writer(&mut writer, value)?;
    Ok(SecretBytes(writer.finish()))
}
