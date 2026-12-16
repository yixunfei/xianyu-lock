//! Encrypted record and rollback-anchor oracle for the secure communication
//! store.
//!
//! This module intentionally keeps the backend in memory. It exercises the
//! record/key ownership and transaction rules without claiming crash
//! durability. A persistent backend must implement the same contract before
//! a release profile can enable it.

use std::collections::BTreeMap;

use zeroize::{Zeroize, Zeroizing};

use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{
    constant_time_equal, hmac_sha256, random_array, sha256, xchacha_decrypt, xchacha_encrypt,
};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{
    MAX_RECORD_BYTES, MAX_RECORDS, MAX_STORE_BYTES, OBJECT_ID_BYTES, SECRET_BYTES,
    WIRE_FORMAT_VERSION_U16,
};

const RECORD_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const RECORD_TAG_BYTES: usize = 16;
const RECORD_NONCE_BYTES: usize = 24;
const MAX_ENVELOPE_BYTES: usize = MAX_RECORD_BYTES + 512;
const DOMAIN_RECORD: &[u8] = b"cvt.secure-comm/storage-record/v1";
const DOMAIN_ANCHOR: &[u8] = b"cvt.secure-comm/rollback-anchor/v1";
const DOMAIN_SNAPSHOT: &[u8] = b"cvt.secure-comm/storage-snapshot/v1";
const SNAPSHOT_NONCE_BYTES: usize = 24;
const SNAPSHOT_TAG_BYTES: usize = 16;
const SNAPSHOT_PAYLOAD_LIMIT: usize = MAX_STORE_BYTES + MAX_RECORDS * 128 + 256;
const SNAPSHOT_ENVELOPE_LIMIT: usize = SNAPSHOT_PAYLOAD_LIMIT + SNAPSHOT_TAG_BYTES + 64;

type StoredRecordId = ([u8; 1], [u8; OBJECT_ID_BYTES]);
type RecordKey = Zeroizing<[u8; SECRET_BYTES]>;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RecordDomain {
    Identity = 1,
    MlsState = 2,
    DeliveryState = 3,
    Outbox = 4,
    Inbox = 5,
    Attachment = 6,
    Contact = 7,
    Workflow = 8,
}

impl TryFrom<u8> for RecordDomain {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Identity),
            2 => Ok(Self::MlsState),
            3 => Ok(Self::DeliveryState),
            4 => Ok(Self::Outbox),
            5 => Ok(Self::Inbox),
            6 => Ok(Self::Attachment),
            7 => Ok(Self::Contact),
            8 => Ok(Self::Workflow),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

/// A root key that never exposes its bytes through the public API.
pub struct StorageRootKey(Zeroizing<[u8; SECRET_BYTES]>);

impl StorageRootKey {
    pub fn generate() -> SecureResult<Self> {
        let bytes = random_array()?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::RandomFailure);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn from_bytes(bytes: [u8; SECRET_BYTES]) -> SecureResult<Self> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    fn bytes(&self) -> &[u8; SECRET_BYTES] {
        &self.0
    }
}

impl Clone for StorageRootKey {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
}

impl core::fmt::Debug for StorageRootKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("StorageRootKey(<redacted>)")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedRecordV1 {
    pub domain: RecordDomain,
    pub record_id: [u8; OBJECT_ID_BYTES],
    pub generation: u64,
    pub nonce: [u8; RECORD_NONCE_BYTES],
    pub ciphertext: Vec<u8>,
}

impl core::fmt::Debug for EncryptedRecordV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("EncryptedRecordV1")
            .field("domain", &self.domain)
            .field("generation", &self.generation)
            .field("ciphertext_bytes", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl EncryptedRecordV1 {
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_ENVELOPE_BYTES);
        writer.put_u16(RECORD_VERSION)?;
        writer.put_u8(self.domain as u8)?;
        writer.put_fixed(&self.record_id)?;
        writer.put_u64(self.generation)?;
        writer.put_fixed(&self.nonce)?;
        // A maximum-sized record also carries its AEAD tag. This local-store
        // envelope has a separate total bound from ordinary protocol vectors.
        writer.put_bounded_vec(&self.ciphertext, MAX_RECORD_BYTES + RECORD_TAG_BYTES)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != RECORD_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let value = Self {
            domain: RecordDomain::try_from(reader.u8()?)?,
            record_id: reader.fixed()?,
            generation: reader.u64()?,
            nonce: reader.fixed()?,
            ciphertext: reader.bounded_vec(MAX_RECORD_BYTES + RECORD_TAG_BYTES)?,
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.record_id)?;
        if self.generation == 0
            || self.nonce.iter().all(|byte| *byte == 0)
            || self.ciphertext.len() < RECORD_TAG_BYTES
            || self.ciphertext.len() > MAX_RECORD_BYTES + RECORD_TAG_BYTES
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackAnchorV1 {
    pub generation: u64,
    pub state_hash: [u8; 32],
    pub authenticator: [u8; 32],
}

impl RollbackAnchorV1 {
    const ENCODED_BYTES: usize = 2 + 8 + 32 + 32;

    pub fn validate(&self) -> SecureResult {
        if self.state_hash.iter().all(|byte| *byte == 0)
            || self.authenticator.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    /// Encodes the exact metadata an external rollback-anchor provider must
    /// compare-and-write. The bytes contain no record plaintext or key.
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate()?;
        let mut writer = Writer::new(Self::ENCODED_BYTES);
        writer.put_u16(RECORD_VERSION)?;
        writer.put_u64(self.generation)?;
        writer.put_fixed(&self.state_hash)?;
        writer.put_fixed(&self.authenticator)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != RECORD_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let anchor = Self {
            generation: reader.u64()?,
            state_hash: reader.fixed()?,
            authenticator: reader.fixed()?,
        };
        reader.finish()?;
        anchor.validate()?;
        Ok(anchor)
    }

    pub fn digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }
}

#[derive(Clone)]
struct StoreState {
    records: BTreeMap<StoredRecordId, EncryptedRecordV1>,
    keys: BTreeMap<StoredRecordId, RecordKey>,
    generation: u64,
    ciphertext_bytes: usize,
}

/// A bounded, transactional encrypted record store used as the Phase 2
/// backend oracle and as a reference for a future durable provider.
pub struct MemoryEncryptedRecordStore {
    root_key: StorageRootKey,
    state: StoreState,
    anchor: RollbackAnchorV1,
    max_records: usize,
    max_bytes: usize,
}

impl core::fmt::Debug for MemoryEncryptedRecordStore {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MemoryEncryptedRecordStore")
            .field("generation", &self.state.generation)
            .field("record_count", &self.state.records.len())
            .field("ciphertext_bytes", &self.state.ciphertext_bytes)
            .finish_non_exhaustive()
    }
}

impl MemoryEncryptedRecordStore {
    pub fn new(root_key: StorageRootKey) -> SecureResult<Self> {
        let state = StoreState {
            records: BTreeMap::new(),
            keys: BTreeMap::new(),
            generation: 0,
            ciphertext_bytes: 0,
        };
        let anchor = make_anchor(&root_key, &state)?;
        Ok(Self {
            root_key,
            state,
            anchor,
            max_records: MAX_RECORDS,
            max_bytes: MAX_STORE_BYTES,
        })
    }

    pub fn with_limits(
        root_key: StorageRootKey,
        max_records: usize,
        max_bytes: usize,
    ) -> SecureResult<Self> {
        if max_records == 0
            || max_records > MAX_RECORDS
            || max_bytes == 0
            || max_bytes > MAX_STORE_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut store = Self::new(root_key)?;
        store.max_records = max_records;
        store.max_bytes = max_bytes;
        Ok(store)
    }

    pub fn generation(&self) -> u64 {
        self.state.generation
    }

    pub fn record_count(&self) -> usize {
        self.state.records.len()
    }

    pub fn ciphertext_bytes(&self) -> usize {
        self.state.ciphertext_bytes
    }

    pub fn anchor(&self) -> RollbackAnchorV1 {
        self.anchor
    }

    pub fn verify_anchor(&self) -> SecureResult {
        validate_state(&self.state)?;
        let expected = make_anchor(&self.root_key, &self.state)?;
        if expected.generation != self.anchor.generation
            || expected.state_hash != self.anchor.state_hash
            || !constant_time_equal(&expected.authenticator, &self.anchor.authenticator)
        {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        Ok(())
    }

    pub fn put(
        &mut self,
        domain: RecordDomain,
        record_id: [u8; OBJECT_ID_BYTES],
        plaintext: &[u8],
    ) -> SecureResult {
        self.verify_anchor()?;
        nonzero_id(&record_id)?;
        if plaintext.len() > MAX_RECORD_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let key = (domain_key(domain), record_id);
        if self.state.records.contains_key(&key) {
            return Err(SecureCommunicationError::Conflict);
        }
        let max_records = self.max_records;
        let max_bytes = self.max_bytes;
        self.run_atomic(|state, generation| {
            let record_key = Zeroizing::new(random_array()?);
            let nonce = random_array::<RECORD_NONCE_BYTES>()?;
            let record = encrypt_record(
                &record_key,
                domain,
                &record_id,
                generation,
                &nonce,
                plaintext,
            )?;
            state.ciphertext_bytes = state
                .ciphertext_bytes
                .checked_add(record.ciphertext.len())
                .ok_or(SecureCommunicationError::CapacityExceeded)?;
            if state.records.len() >= max_records || state.ciphertext_bytes > max_bytes {
                return Err(SecureCommunicationError::CapacityExceeded);
            }
            state.records.insert(key, record);
            state.keys.insert(key, record_key);
            Ok(())
        })
    }

    /// Inserts a record or replaces the exact record in one state transition.
    ///
    /// This is intentionally separate from [`Self::put`]: lifecycle ledgers
    /// and session snapshots have a stable record id, and implementing an
    /// update as `delete` followed by `put` would publish an observable gap
    /// (and consume two generations). The candidate state is fully validated
    /// before the encrypted replacement becomes visible.
    pub fn put_or_replace(
        &mut self,
        domain: RecordDomain,
        record_id: [u8; OBJECT_ID_BYTES],
        plaintext: &[u8],
    ) -> SecureResult {
        self.verify_anchor()?;
        nonzero_id(&record_id)?;
        if plaintext.len() > MAX_RECORD_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let key = (domain_key(domain), record_id);
        let max_records = self.max_records;
        let max_bytes = self.max_bytes;
        self.run_atomic(|state, generation| {
            if let Some(previous) = state.records.remove(&key) {
                state.ciphertext_bytes = state
                    .ciphertext_bytes
                    .checked_sub(previous.ciphertext.len())
                    .ok_or(SecureCommunicationError::StorageCorrupt)?;
                state.keys.remove(&key);
            }
            let record_key = Zeroizing::new(random_array()?);
            let nonce = random_array::<RECORD_NONCE_BYTES>()?;
            let record = encrypt_record(
                &record_key,
                domain,
                &record_id,
                generation,
                &nonce,
                plaintext,
            )?;
            let next_bytes = state
                .ciphertext_bytes
                .checked_add(record.ciphertext.len())
                .ok_or(SecureCommunicationError::CapacityExceeded)?;
            if state.records.len() >= max_records || next_bytes > max_bytes {
                return Err(SecureCommunicationError::CapacityExceeded);
            }
            state.ciphertext_bytes = next_bytes;
            state.records.insert(key, record);
            state.keys.insert(key, record_key);
            Ok(())
        })
    }

    pub fn get(
        &self,
        domain: RecordDomain,
        record_id: &[u8; OBJECT_ID_BYTES],
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.verify_anchor()?;
        nonzero_id(record_id)?;
        let key = (domain_key(domain), *record_id);
        let record = self
            .state
            .records
            .get(&key)
            .ok_or(SecureCommunicationError::NotFound)?;
        let record_key = self
            .state
            .keys
            .get(&key)
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        decrypt_record(record_key, record)
    }

    pub fn delete(
        &mut self,
        domain: RecordDomain,
        record_id: &[u8; OBJECT_ID_BYTES],
    ) -> SecureResult {
        self.verify_anchor()?;
        nonzero_id(record_id)?;
        let key = (domain_key(domain), *record_id);
        if !self.state.records.contains_key(&key) {
            return Err(SecureCommunicationError::NotFound);
        }
        self.run_atomic(|state, _| {
            let record = state
                .records
                .remove(&key)
                .ok_or(SecureCommunicationError::NotFound)?;
            state.ciphertext_bytes = state
                .ciphertext_bytes
                .saturating_sub(record.ciphertext.len());
            state.keys.remove(&key);
            Ok(())
        })
    }

    pub fn delete_domain(&mut self, domain: RecordDomain) -> SecureResult<usize> {
        self.verify_anchor()?;
        let domain_key = domain_key(domain);
        let removed = self
            .state
            .records
            .keys()
            .filter(|(stored_domain, _)| *stored_domain == domain_key)
            .count();
        if removed == 0 {
            return Ok(0);
        }
        self.run_atomic(|state, _| {
            let ids: Vec<_> = state
                .records
                .keys()
                .filter(|(stored_domain, _)| *stored_domain == domain_key)
                .copied()
                .collect();
            for id in &ids {
                if let Some(record) = state.records.remove(id) {
                    state.ciphertext_bytes = state
                        .ciphertext_bytes
                        .saturating_sub(record.ciphertext.len());
                }
                state.keys.remove(id);
            }
            Ok(removed)
        })
    }

    /// Creates a private candidate for a higher-level communication
    /// transaction. The candidate owns a cloned root key and encrypted state;
    /// it is never exposed through the public API and is only published after
    /// the aggregate transaction has validated every participant store.
    pub(crate) fn transaction_copy(&self) -> Self {
        Self {
            root_key: self.root_key.clone(),
            state: self.state.clone(),
            anchor: self.anchor,
            max_records: self.max_records,
            max_bytes: self.max_bytes,
        }
    }

    pub(crate) fn transaction_state_digest(&self) -> SecureResult<[u8; 32]> {
        self.verify_anchor()?;
        Ok(self.anchor.state_hash)
    }

    pub(crate) fn transaction_authenticate(&self, input: &[u8]) -> SecureResult<[u8; 32]> {
        hmac_sha256(self.root_key.bytes(), input)
    }

    /// Seals the complete encrypted-record state for a durable provider. The
    /// per-record keys are included only inside this XChaCha20-Poly1305
    /// envelope; callers never receive a plaintext snapshot.
    pub(crate) fn encode_encrypted_snapshot(&self) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.verify_anchor()?;
        let mut payload = Writer::new(SNAPSHOT_PAYLOAD_LIMIT);
        payload.put_u16(RECORD_VERSION)?;
        payload.put_u32(
            u32::try_from(self.max_records).map_err(|_| SecureCommunicationError::InvalidLength)?,
        )?;
        payload.put_u64(
            u64::try_from(self.max_bytes).map_err(|_| SecureCommunicationError::InvalidLength)?,
        )?;
        payload.put_u64(self.state.generation)?;
        payload.put_u32(
            u32::try_from(self.state.records.len())
                .map_err(|_| SecureCommunicationError::InvalidLength)?,
        )?;
        for (stored_id, record) in &self.state.records {
            payload.put_u8(stored_id.0[0])?;
            payload.put_fixed(&stored_id.1)?;
            payload.put_u64(record.generation)?;
            payload.put_fixed(&record.nonce)?;
            payload.put_bounded_vec(&record.ciphertext, MAX_RECORD_BYTES + RECORD_TAG_BYTES)?;
            let record_key = self
                .state
                .keys
                .get(stored_id)
                .ok_or(SecureCommunicationError::StorageCorrupt)?;
            payload.put_fixed(&record_key[..])?;
        }
        let payload = Zeroizing::new(payload.finish());
        let nonce = random_array::<SNAPSHOT_NONCE_BYTES>()?;
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::RandomFailure);
        }
        let aad = snapshot_aad();
        let ciphertext = xchacha_encrypt(self.root_key.bytes(), &nonce, &aad, &payload)?;
        let mut envelope = Writer::new(SNAPSHOT_ENVELOPE_LIMIT);
        envelope.put_u16(RECORD_VERSION)?;
        envelope.put_fixed(&nonce)?;
        envelope.put_bounded_vec(&ciphertext, SNAPSHOT_PAYLOAD_LIMIT + SNAPSHOT_TAG_BYTES)?;
        Ok(Zeroizing::new(envelope.finish()))
    }

    /// Opens a durable snapshot with the caller-provided root key and checks
    /// every bounded state invariant before returning a usable memory store.
    pub(crate) fn decode_encrypted_snapshot(
        root_key: StorageRootKey,
        bytes: &[u8],
    ) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > SNAPSHOT_ENVELOPE_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut envelope = Reader::new(bytes);
        if envelope.u16()? != RECORD_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let nonce = envelope.fixed::<SNAPSHOT_NONCE_BYTES>()?;
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let ciphertext = envelope.bounded_vec(SNAPSHOT_PAYLOAD_LIMIT + SNAPSHOT_TAG_BYTES)?;
        envelope.finish()?;
        let aad = snapshot_aad();
        let payload = xchacha_decrypt(root_key.bytes(), &nonce, &aad, &ciphertext)?;
        decode_snapshot_payload(root_key, &payload)
    }

    #[cfg(test)]
    pub(crate) fn tamper_anchor_for_test(&mut self) {
        self.anchor.authenticator[0] ^= 1;
    }

    fn run_atomic<T>(
        &mut self,
        operation: impl FnOnce(&mut StoreState, u64) -> SecureResult<T>,
    ) -> SecureResult<T> {
        self.verify_anchor()?;
        let mut candidate = self.state.clone();
        let next_generation = candidate
            .generation
            .checked_add(1)
            .ok_or(SecureCommunicationError::InvalidState)?;
        let result = operation(&mut candidate, next_generation)?;
        candidate.generation = next_generation;
        let anchor = make_anchor(&self.root_key, &candidate)?;
        self.state = candidate;
        self.anchor = anchor;
        Ok(result)
    }
}

fn snapshot_aad() -> Vec<u8> {
    let mut aad = Vec::with_capacity(DOMAIN_SNAPSHOT.len() + 2);
    aad.extend_from_slice(DOMAIN_SNAPSHOT);
    aad.extend_from_slice(&RECORD_VERSION.to_be_bytes());
    aad
}

fn decode_snapshot_payload(
    root_key: StorageRootKey,
    payload: &[u8],
) -> SecureResult<MemoryEncryptedRecordStore> {
    if payload.is_empty() || payload.len() > SNAPSHOT_PAYLOAD_LIMIT {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut reader = Reader::new(payload);
    if reader.u16()? != RECORD_VERSION {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    let max_records = reader.u32()? as usize;
    let max_bytes =
        usize::try_from(reader.u64()?).map_err(|_| SecureCommunicationError::InvalidLength)?;
    if max_records == 0
        || max_records > MAX_RECORDS
        || max_bytes == 0
        || max_bytes > MAX_STORE_BYTES
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    let generation = reader.u64()?;
    let record_count = reader.u32()? as usize;
    if record_count > max_records || record_count > MAX_RECORDS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut records = BTreeMap::new();
    let mut keys = BTreeMap::new();
    let mut ciphertext_bytes = 0_usize;
    for _ in 0..record_count {
        let domain = RecordDomain::try_from(reader.u8()?)
            .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
        let record_id = reader.fixed::<OBJECT_ID_BYTES>()?;
        let record_generation = reader.u64()?;
        let nonce = reader.fixed::<RECORD_NONCE_BYTES>()?;
        let ciphertext = reader.bounded_vec(MAX_RECORD_BYTES + RECORD_TAG_BYTES)?;
        let record_key = reader.fixed::<SECRET_BYTES>()?;
        let record = EncryptedRecordV1 {
            domain,
            record_id,
            generation: record_generation,
            nonce,
            ciphertext,
        };
        record
            .validate_shape()
            .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
        if record.generation > generation || record_key.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        ciphertext_bytes = ciphertext_bytes
            .checked_add(record.ciphertext.len())
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        if ciphertext_bytes > max_bytes {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        let stored_id = (domain_key(domain), record_id);
        if records.insert(stored_id, record).is_some()
            || keys.insert(stored_id, Zeroizing::new(record_key)).is_some()
        {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
    }
    reader.finish()?;
    let state = StoreState {
        records,
        keys,
        generation,
        ciphertext_bytes,
    };
    validate_state(&state)?;
    let anchor = make_anchor(&root_key, &state)?;
    Ok(MemoryEncryptedRecordStore {
        root_key,
        state,
        anchor,
        max_records,
        max_bytes,
    })
}

fn domain_key(domain: RecordDomain) -> [u8; 1] {
    [domain as u8]
}

fn record_aad(
    domain: RecordDomain,
    record_id: &[u8; OBJECT_ID_BYTES],
    generation: u64,
    nonce: &[u8; RECORD_NONCE_BYTES],
) -> SecureResult<Vec<u8>> {
    let mut writer = Writer::new(128);
    writer.put_fixed(DOMAIN_RECORD)?;
    writer.put_u16(RECORD_VERSION)?;
    writer.put_u8(domain as u8)?;
    writer.put_fixed(record_id)?;
    writer.put_u64(generation)?;
    writer.put_fixed(nonce)?;
    Ok(writer.finish())
}

fn encrypt_record(
    key: &[u8; SECRET_BYTES],
    domain: RecordDomain,
    record_id: &[u8; OBJECT_ID_BYTES],
    generation: u64,
    nonce: &[u8; RECORD_NONCE_BYTES],
    plaintext: &[u8],
) -> SecureResult<EncryptedRecordV1> {
    let aad = record_aad(domain, record_id, generation, nonce)?;
    let ciphertext = xchacha_encrypt(key, nonce, &aad, plaintext)?;
    Ok(EncryptedRecordV1 {
        domain,
        record_id: *record_id,
        generation,
        nonce: *nonce,
        ciphertext,
    })
}

fn decrypt_record(
    key: &[u8; SECRET_BYTES],
    record: &EncryptedRecordV1,
) -> SecureResult<Zeroizing<Vec<u8>>> {
    let aad = record_aad(
        record.domain,
        &record.record_id,
        record.generation,
        &record.nonce,
    )?;
    xchacha_decrypt(key, &record.nonce, &aad, &record.ciphertext)
}

fn state_hash(state: &StoreState) -> SecureResult<[u8; 32]> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&state.generation.to_be_bytes());
    for (id, record) in &state.records {
        bytes.extend_from_slice(id.0.as_ref());
        bytes.extend_from_slice(&id.1);
        bytes.extend_from_slice(&record.encode()?);
        if let Some(key) = state.keys.get(id) {
            bytes.extend_from_slice(&sha256(&key[..]));
        } else {
            bytes.extend_from_slice(&[0_u8; 32]);
        }
    }
    Ok(sha256(&bytes))
}

fn validate_state(state: &StoreState) -> SecureResult {
    if state.records.len() != state.keys.len()
        || state.records.keys().any(|id| !state.keys.contains_key(id))
        || state.records.len() > MAX_RECORDS
    {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    for ((domain_key, record_id), record) in &state.records {
        if record.domain as u8 != domain_key[0] || record.record_id != *record_id {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        if record.generation > state.generation {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        record
            .validate_shape()
            .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
        let record_key = state
            .keys
            .get(&(*domain_key, *record_id))
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        if record_key.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
    }
    let expected_bytes = state.records.values().try_fold(0_usize, |total, record| {
        total
            .checked_add(record.ciphertext.len())
            .ok_or(SecureCommunicationError::StorageCorrupt)
    })?;
    if expected_bytes != state.ciphertext_bytes || expected_bytes > MAX_STORE_BYTES {
        return Err(SecureCommunicationError::StorageCorrupt);
    }
    Ok(())
}

fn make_anchor(root_key: &StorageRootKey, state: &StoreState) -> SecureResult<RollbackAnchorV1> {
    let state_hash = state_hash(state)?;
    let mut input = Vec::with_capacity(DOMAIN_ANCHOR.len() + 8 + 32);
    input.extend_from_slice(DOMAIN_ANCHOR);
    input.extend_from_slice(&state.generation.to_be_bytes());
    input.extend_from_slice(&state_hash);
    Ok(RollbackAnchorV1 {
        generation: state.generation,
        state_hash,
        authenticator: hmac_sha256(root_key.bytes(), &input)?,
    })
}

impl Drop for EncryptedRecordV1 {
    fn drop(&mut self) {
        self.ciphertext.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> MemoryEncryptedRecordStore {
        MemoryEncryptedRecordStore::new(StorageRootKey::from_bytes([7; 32]).unwrap()).unwrap()
    }

    #[test]
    fn records_are_encrypted_and_round_trip_without_plaintext_storage() {
        let mut store = store();
        store
            .put(RecordDomain::MlsState, [1; 16], b"group-state")
            .unwrap();
        let record = store.state.records.values().next().expect("record");
        assert!(
            !record
                .ciphertext
                .windows(11)
                .any(|window| window == b"group-state")
        );
        assert_eq!(
            &*store.get(RecordDomain::MlsState, &[1; 16]).unwrap(),
            b"group-state"
        );
        assert_eq!(store.generation(), 1);
        store.verify_anchor().unwrap();
    }

    #[test]
    fn zero_root_keys_and_record_ids_are_rejected_at_every_entrypoint() {
        assert_eq!(
            StorageRootKey::from_bytes([0; SECRET_BYTES]).unwrap_err(),
            SecureCommunicationError::InvalidParameter
        );
        let mut store = store();
        let zero_id = [0; OBJECT_ID_BYTES];
        assert_eq!(
            store.get(RecordDomain::Inbox, &zero_id),
            Err(SecureCommunicationError::InvalidParameter)
        );
        assert_eq!(
            store.delete(RecordDomain::Inbox, &zero_id),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn tampering_fails_closed_and_does_not_change_generation() {
        let mut store = store();
        store
            .put(RecordDomain::Outbox, [2; 16], b"capsule")
            .unwrap();
        let generation = store.generation();
        store.state.records.values_mut().next().unwrap().ciphertext[0] ^= 1;
        assert_eq!(
            store.verify_anchor(),
            Err(SecureCommunicationError::RollbackDetected)
        );
        assert_eq!(store.generation(), generation);
    }

    #[test]
    fn malformed_record_shape_is_reported_as_storage_corruption() {
        let mut store = store();
        store
            .put(RecordDomain::Outbox, [8; 16], b"capsule")
            .unwrap();
        store.state.records.values_mut().next().unwrap().generation = 0;
        assert_eq!(
            store.verify_anchor(),
            Err(SecureCommunicationError::StorageCorrupt)
        );
    }

    #[test]
    fn reads_check_the_rollback_anchor_before_decryption() {
        let mut store = store();
        let record_id = [9; 16];
        store
            .put(RecordDomain::Inbox, record_id, b"message")
            .unwrap();
        store.state.records.values_mut().next().unwrap().generation = 0;
        assert_eq!(
            store.get(RecordDomain::Inbox, &record_id),
            Err(SecureCommunicationError::StorageCorrupt)
        );
    }

    #[test]
    fn delete_removes_the_record_key_and_is_atomic() {
        let mut store = store();
        store
            .put(RecordDomain::Attachment, [3; 16], b"secret")
            .unwrap();
        store.delete(RecordDomain::Attachment, &[3; 16]).unwrap();
        assert_eq!(
            store.get(RecordDomain::Attachment, &[3; 16]),
            Err(SecureCommunicationError::NotFound)
        );
        assert_eq!(
            store.delete(RecordDomain::Attachment, &[3; 16]),
            Err(SecureCommunicationError::NotFound)
        );
        store.verify_anchor().unwrap();
    }

    #[test]
    fn capacity_failure_does_not_publish_a_partial_record() {
        let mut store = MemoryEncryptedRecordStore::with_limits(
            StorageRootKey::from_bytes([9; 32]).unwrap(),
            1,
            32,
        )
        .unwrap();
        store.put(RecordDomain::Contact, [4; 16], b"a").unwrap();
        let generation = store.generation();
        assert_eq!(
            store.put(RecordDomain::Contact, [5; 16], b"b"),
            Err(SecureCommunicationError::CapacityExceeded)
        );
        assert_eq!(store.generation(), generation);
        assert_eq!(store.record_count(), 1);
    }

    #[test]
    fn put_or_replace_keeps_one_record_and_advances_once() {
        let mut store = store();
        let record_id = [10; OBJECT_ID_BYTES];
        store
            .put_or_replace(RecordDomain::Contact, record_id, b"first")
            .unwrap();
        let first_generation = store.generation();
        let first_anchor = store.anchor();
        assert_eq!(store.record_count(), 1);

        store
            .put_or_replace(RecordDomain::Contact, record_id, b"second")
            .unwrap();
        assert_eq!(store.record_count(), 1);
        assert_eq!(store.generation(), first_generation + 1);
        assert_ne!(store.anchor(), first_anchor);
        assert_eq!(
            &*store.get(RecordDomain::Contact, &record_id).unwrap(),
            b"second"
        );
    }

    #[test]
    fn put_or_replace_capacity_failure_preserves_the_previous_record() {
        let mut store = MemoryEncryptedRecordStore::with_limits(
            StorageRootKey::from_bytes([11; 32]).unwrap(),
            1,
            32,
        )
        .unwrap();
        let record_id = [12; OBJECT_ID_BYTES];
        store
            .put_or_replace(RecordDomain::Contact, record_id, b"old")
            .unwrap();
        let generation = store.generation();
        let anchor = store.anchor();
        assert_eq!(
            store.put_or_replace(RecordDomain::Contact, record_id, &[0x41; 32]),
            Err(SecureCommunicationError::CapacityExceeded)
        );
        assert_eq!(store.generation(), generation);
        assert_eq!(store.anchor(), anchor);
        assert_eq!(store.record_count(), 1);
        assert_eq!(
            &*store.get(RecordDomain::Contact, &record_id).unwrap(),
            b"old"
        );
        store.verify_anchor().unwrap();
    }

    #[test]
    fn envelope_codec_is_canonical_and_bounded() {
        let mut store = store();
        store
            .put(RecordDomain::Identity, [6; 16], b"identity")
            .unwrap();
        let record = store.state.records.values().next().unwrap().clone();
        let encoded = record.encode().unwrap();
        assert_eq!(EncryptedRecordV1::decode(&encoded).unwrap(), record);
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            EncryptedRecordV1::decode(&trailing),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn maximum_record_envelope_includes_authentication_tag() {
        let record = EncryptedRecordV1 {
            domain: RecordDomain::DeliveryState,
            record_id: [6; 16],
            generation: 1,
            nonce: [7; 24],
            ciphertext: vec![8; MAX_RECORD_BYTES + RECORD_TAG_BYTES],
        };
        let encoded = record.encode().unwrap();
        assert_eq!(EncryptedRecordV1::decode(&encoded).unwrap(), record);
        let mut too_large = record;
        too_large.ciphertext.push(0);
        assert!(too_large.encode().is_err());
    }
}
