//! Secret-bearing canonical encoding. Growth always wipes the replaced buffer.
use std::io;

use zeroize::{Zeroize, Zeroizing};

use crate::secure_communication::error::{SecureCommunicationError, SecureResult};

pub struct SecretWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl SecretWriter {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            limit,
        }
    }

    pub fn put_fixed(&mut self, value: &[u8]) -> SecureResult {
        let length = self
            .bytes
            .len()
            .checked_add(value.len())
            .filter(|length| *length <= self.limit)
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if length > self.bytes.capacity() {
            let capacity = length
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.limit);
            let mut replacement = Zeroizing::new(Vec::with_capacity(capacity));
            replacement.extend_from_slice(&self.bytes);
            self.bytes.as_mut_slice().zeroize();
            #[cfg(test)]
            tests::observe_erased(&self.bytes);
            self.bytes = replacement;
        }
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    pub fn put_u8(&mut self, value: u8) -> SecureResult {
        self.put_fixed(&[value])
    }
    pub fn put_u16(&mut self, value: u16) -> SecureResult {
        self.put_fixed(&value.to_be_bytes())
    }
    pub fn put_u32(&mut self, value: u32) -> SecureResult {
        self.put_fixed(&value.to_be_bytes())
    }
    pub fn put_u64(&mut self, value: u64) -> SecureResult {
        self.put_fixed(&value.to_be_bytes())
    }

    pub fn put_bounded_vec(&mut self, value: &[u8], maximum: usize) -> SecureResult {
        if value.len() > maximum {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let length =
            u32::try_from(value.len()).map_err(|_| SecureCommunicationError::InvalidLength)?;
        self.put_u32(length)?;
        self.put_fixed(value)
    }

    pub fn put_vec(&mut self, value: &[u8], maximum: usize) -> SecureResult {
        self.put_bounded_vec(value, maximum)
    }

    pub fn finish(mut self) -> Zeroizing<Vec<u8>> {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for SecretWriter {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        #[cfg(test)]
        tests::observe_erased(&self.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static RELEASES: RefCell<Option<Vec<usize>>> = const { RefCell::new(None) };
    }

    pub(super) fn observe_erased(bytes: &[u8]) {
        RELEASES.with(|observations| {
            if let Some(lengths) = observations.borrow_mut().as_mut() {
                assert!(bytes.iter().all(|byte| *byte == 0));
                lengths.push(bytes.len());
            }
        });
    }

    #[test]
    fn buffer_growth_and_failed_partial_encoding_erase_each_released_allocation() {
        RELEASES.with(|observations| *observations.borrow_mut() = Some(Vec::new()));
        let mut writer = SecretWriter::new(16);
        writer.put_fixed(b"secret").unwrap();
        writer.put_fixed(b" body").unwrap();
        assert_eq!(&*writer.bytes, b"secret body");
        assert!(writer.put_fixed(b"exceeds budget").is_err());
        drop(writer);
        let releases = RELEASES.with(|observations| observations.borrow_mut().take().unwrap());
        assert!(releases.contains(&6));
        assert!(releases.contains(&11));
    }
}

impl io::Write for SecretWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.put_fixed(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "secret buffer limit"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
