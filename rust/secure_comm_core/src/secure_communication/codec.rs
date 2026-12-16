//! Bounded canonical encoding used by the secure communication core.
//!
//! Primitive integers use the TLS big-endian wire representation, checked by
//! known-answer tests against `tls_codec`. This wrapper centralizes allocation limits and
//! canonical trailing-byte checks while leaving protocol-specific collection
//! ordering and invariants to their owning objects.

use super::error::{SecureCommunicationError, SecureResult};
use tls_codec::{DeserializeBytes, TlsByteVecU32};
use zeroize::Zeroizing;

mod secret_writer;
pub(crate) use secret_writer::SecretWriter;

const MAX_VECTOR_BYTES: usize = 1024 * 1024;

pub struct Writer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Writer {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(limit.min(1024)),
            limit,
        }
    }

    pub fn put_u8(&mut self, value: u8) -> SecureResult {
        self.extend(&[value])
    }

    pub fn put_u16(&mut self, value: u16) -> SecureResult {
        self.extend(&value.to_be_bytes())
    }

    pub fn put_u32(&mut self, value: u32) -> SecureResult {
        self.extend(&value.to_be_bytes())
    }

    pub fn put_u64(&mut self, value: u64) -> SecureResult {
        self.extend(&value.to_be_bytes())
    }

    pub fn put_fixed(&mut self, value: &[u8]) -> SecureResult {
        self.extend(value)
    }

    pub fn put_vec(&mut self, value: &[u8], max: usize) -> SecureResult {
        self.put_bounded_vec(value, max.min(MAX_VECTOR_BYTES))
    }

    /// Encodes a vector with a caller-supplied bound that may exceed the
    /// one-megabyte protocol vector budget.  Durable snapshots use this for
    /// the aggregate store envelope; ordinary wire objects must continue to
    /// use [`Self::put_vec`].
    pub fn put_bounded_vec(&mut self, value: &[u8], max: usize) -> SecureResult {
        if value.len() > max || value.len() > u32::MAX as usize {
            return Err(SecureCommunicationError::InvalidLength);
        }
        if self.limit.saturating_sub(self.bytes.len()) < value.len().saturating_add(4) {
            return Err(SecureCommunicationError::InvalidLength);
        }
        self.put_u32(value.len() as u32)?;
        self.extend(value)
    }

    pub fn put_string(&mut self, value: &str, max: usize) -> SecureResult {
        self.put_vec(value.as_bytes(), max)
    }

    pub fn put_option_u64(&mut self, value: Option<u64>) -> SecureResult {
        match value {
            Some(value) => {
                self.put_u8(1)?;
                self.put_u64(value)
            }
            None => self.put_u8(0),
        }
    }

    pub fn put_option_fixed<const N: usize>(&mut self, value: Option<&[u8; N]>) -> SecureResult {
        match value {
            Some(value) => {
                self.put_u8(1)?;
                self.put_fixed(value)
            }
            None => self.put_u8(0),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }

    fn extend(&mut self, value: &[u8]) -> SecureResult {
        let new_len = self
            .bytes
            .len()
            .checked_add(value.len())
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if new_len > self.limit {
            return Err(SecureCommunicationError::InvalidLength);
        }
        self.bytes.extend_from_slice(value);
        Ok(())
    }
}

pub struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub fn u8(&mut self) -> SecureResult<u8> {
        self.decode_tls()
    }

    pub fn u16(&mut self) -> SecureResult<u16> {
        self.decode_tls()
    }

    pub fn u32(&mut self) -> SecureResult<u32> {
        self.decode_tls()
    }

    pub fn u64(&mut self) -> SecureResult<u64> {
        self.decode_tls()
    }

    pub fn fixed<const N: usize>(&mut self) -> SecureResult<[u8; N]> {
        let value = self.take(N)?;
        let mut output = [0_u8; N];
        output.copy_from_slice(value);
        Ok(output)
    }

    /// Initializes the secret's owner before copying any input, including errors.
    pub(crate) fn secret_fixed<const N: usize>(&mut self) -> SecureResult<Zeroizing<[u8; N]>> {
        let value = self.take(N)?;
        let mut output = Zeroizing::new([0; N]);
        output.copy_from_slice(value);
        Ok(output)
    }

    pub(crate) fn secret_bounded_vec(&mut self, max: usize) -> SecureResult<Zeroizing<Vec<u8>>> {
        let length = self.u32()? as usize;
        if length > max {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Zeroizing::new(self.take(length)?.to_vec()))
    }

    pub fn vec(&mut self, max: usize) -> SecureResult<Vec<u8>> {
        let length = self.peek_u32()? as usize;
        let bounded_max = max.min(MAX_VECTOR_BYTES);
        if length > bounded_max {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let value: TlsByteVecU32 = self.decode_tls()?;
        Ok(value.into_vec())
    }

    /// Decodes a vector with a caller-supplied bound that may exceed the
    /// ordinary one-megabyte protocol vector budget.  The caller must perform
    /// an independent total-input bound before invoking this method.
    pub fn bounded_vec(&mut self, max: usize) -> SecureResult<Vec<u8>> {
        let length = self.peek_u32()? as usize;
        if length > max {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let value: TlsByteVecU32 = self.decode_tls()?;
        Ok(value.into_vec())
    }

    pub fn string(&mut self, max: usize) -> SecureResult<String> {
        String::from_utf8(self.vec(max)?).map_err(|_| SecureCommunicationError::InvalidUtf8)
    }

    pub fn option_u64(&mut self) -> SecureResult<Option<u64>> {
        self.decode_option()
    }

    pub fn option_fixed<const N: usize>(&mut self) -> SecureResult<Option<[u8; N]>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.fixed()?)),
            _ => Err(SecureCommunicationError::NonCanonical),
        }
    }

    pub fn finish(self) -> SecureResult<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(SecureCommunicationError::NonCanonical)
        }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn decode_tls<T>(&mut self) -> SecureResult<T>
    where
        T: DeserializeBytes,
    {
        let input = &self.bytes[self.offset..];
        let (value, remainder) = T::tls_deserialize_bytes(input).map_err(map_tls_error)?;
        let consumed = input
            .len()
            .checked_sub(remainder.len())
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if consumed == 0 || consumed > input.len() {
            return Err(SecureCommunicationError::InvalidLength);
        }
        self.offset += consumed;
        Ok(value)
    }

    fn decode_option<T>(&mut self) -> SecureResult<Option<T>>
    where
        T: DeserializeBytes,
    {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.decode_tls()?)),
            _ => Err(SecureCommunicationError::NonCanonical),
        }
    }

    fn peek_u32(&self) -> SecureResult<u32> {
        let end = self
            .offset
            .checked_add(4)
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if end > self.bytes.len() {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(u32::from_be_bytes([
            self.bytes[self.offset],
            self.bytes[self.offset + 1],
            self.bytes[self.offset + 2],
            self.bytes[self.offset + 3],
        ]))
    }

    fn take(&mut self, length: usize) -> SecureResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if end > self.bytes.len() {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }
}

fn map_tls_error(error: tls_codec::Error) -> SecureCommunicationError {
    match error {
        tls_codec::Error::UnknownValue(_) | tls_codec::Error::TrailingData => {
            SecureCommunicationError::NonCanonical
        }
        tls_codec::Error::EncodingError(_)
        | tls_codec::Error::InvalidWriteLength(_)
        | tls_codec::Error::InvalidVectorLength
        | tls_codec::Error::InvalidInput
        | tls_codec::Error::DecodingError(_)
        | tls_codec::Error::EndOfStream
        | tls_codec::Error::LibraryError => SecureCommunicationError::InvalidLength,
    }
}

pub fn nonzero_id<const N: usize>(value: &[u8; N]) -> SecureResult {
    if value.iter().all(|byte| *byte == 0) {
        Err(SecureCommunicationError::InvalidParameter)
    } else {
        Ok(())
    }
}
