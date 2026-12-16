//! Aggregate transaction oracle for encrypted communication storage.
//!
//! The implementation deliberately remains memory-only.  It models the
//! linearization point a durable provider must provide: encrypted records,
//! delivery metadata and the MLS metadata snapshot are validated together and
//! become visible together.  It is not a crash-durable backend and it does
//! not activate an MLS provider or an opaque native ABI.

use super::codec::{Reader, Writer};
use super::crypto::{constant_time_equal, sha256};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::WIRE_FORMAT_VERSION_U16;
use super::record_store::{MemoryEncryptedRecordStore, StorageRootKey};
use super::session_state::MlsSessionState;
use super::store::MemoryDeliveryStore;

const ANCHOR_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const ANCHOR_LIMIT: usize = 160;
const RECEIPT_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const RECEIPT_LIMIT: usize = 160;
const DOMAIN_ANCHOR: &[u8] = b"cvt.secure-comm/storage-aggregate-anchor/v1";

/// A metadata-only authenticated checkpoint for all three communication
/// state components.  The authenticator is derived from the record-store
/// root key and is never used as an encryption key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommunicationStorageAnchorV1 {
    generation: u64,
    records_digest: [u8; 32],
    delivery_digest: [u8; 32],
    session_digest: [u8; 32],
    authenticator: [u8; 32],
}

impl CommunicationStorageAnchorV1 {
    fn validate_shape(&self) -> SecureResult {
        if self.records_digest.iter().all(|byte| *byte == 0)
            || self.delivery_digest.iter().all(|byte| *byte == 0)
            || self.session_digest.iter().all(|byte| *byte == 0)
            || self.authenticator.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    /// Encodes the checkpoint with one canonical version and no trailing
    /// extension space.  The resulting bytes contain metadata only.
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(ANCHOR_LIMIT);
        writer.put_u16(ANCHOR_VERSION)?;
        writer.put_u64(self.generation)?;
        writer.put_fixed(&self.records_digest)?;
        writer.put_fixed(&self.delivery_digest)?;
        writer.put_fixed(&self.session_digest)?;
        writer.put_fixed(&self.authenticator)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > ANCHOR_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != ANCHOR_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let anchor = Self {
            generation: reader.u64()?,
            records_digest: reader.fixed()?,
            delivery_digest: reader.fixed()?,
            session_digest: reader.fixed()?,
            authenticator: reader.fixed()?,
        };
        reader.finish()?;
        anchor.validate_shape()?;
        Ok(anchor)
    }

    pub fn digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn records_digest(&self) -> [u8; 32] {
        self.records_digest
    }

    pub fn delivery_digest(&self) -> [u8; 32] {
        self.delivery_digest
    }

    pub fn session_digest(&self) -> [u8; 32] {
        self.session_digest
    }

    /// Returns the authenticator for a storage adapter that needs to persist
    /// the complete anchor.  This value is an integrity tag, not secret key
    /// material, and is always checked in constant time by the verifier.
    pub fn authenticator(&self) -> [u8; 32] {
        self.authenticator
    }
}

/// Exact receipt for one aggregate commit.  It binds the resulting anchor
/// digest and every component digest, so a caller cannot acknowledge a
/// different generation or a different subset of state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageCommitReceipt {
    generation: u64,
    anchor_digest: [u8; 32],
    records_digest: [u8; 32],
    delivery_digest: [u8; 32],
    session_digest: [u8; 32],
}

impl StorageCommitReceipt {
    fn from_anchor(anchor: CommunicationStorageAnchorV1) -> SecureResult<Self> {
        anchor.validate_shape()?;
        let receipt = Self {
            generation: anchor.generation,
            anchor_digest: anchor.digest()?,
            records_digest: anchor.records_digest,
            delivery_digest: anchor.delivery_digest,
            session_digest: anchor.session_digest,
        };
        receipt.validate_shape()?;
        Ok(receipt)
    }

    fn validate_shape(&self) -> SecureResult {
        if self.anchor_digest.iter().all(|byte| *byte == 0)
            || self.records_digest.iter().all(|byte| *byte == 0)
            || self.delivery_digest.iter().all(|byte| *byte == 0)
            || self.session_digest.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(RECEIPT_LIMIT);
        writer.put_u16(RECEIPT_VERSION)?;
        writer.put_u64(self.generation)?;
        writer.put_fixed(&self.anchor_digest)?;
        writer.put_fixed(&self.records_digest)?;
        writer.put_fixed(&self.delivery_digest)?;
        writer.put_fixed(&self.session_digest)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > RECEIPT_LIMIT {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != RECEIPT_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let receipt = Self {
            generation: reader.u64()?,
            anchor_digest: reader.fixed()?,
            records_digest: reader.fixed()?,
            delivery_digest: reader.fixed()?,
            session_digest: reader.fixed()?,
        };
        reader.finish()?;
        receipt.validate_shape()?;
        Ok(receipt)
    }

    pub fn digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn anchor_digest(&self) -> [u8; 32] {
        self.anchor_digest
    }

    pub fn records_digest(&self) -> [u8; 32] {
        self.records_digest
    }

    pub fn delivery_digest(&self) -> [u8; 32] {
        self.delivery_digest
    }

    pub fn session_digest(&self) -> [u8; 32] {
        self.session_digest
    }

    fn verify_against(&self, anchor: CommunicationStorageAnchorV1) -> SecureResult {
        self.validate_shape()?;
        anchor.validate_shape()?;
        let anchor_digest = anchor.digest()?;
        if self.generation != anchor.generation
            || !constant_time_equal(&self.anchor_digest, &anchor_digest)
            || !constant_time_equal(&self.records_digest, &anchor.records_digest)
            || !constant_time_equal(&self.delivery_digest, &anchor.delivery_digest)
            || !constant_time_equal(&self.session_digest, &anchor.session_digest)
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }
}

/// Memory-only aggregate storage used to prove Phase 2 transaction ordering.
/// A durable provider must preserve these same invariants across fsync and
/// crash recovery before this oracle can be replaced in a release profile.
pub struct MemoryCommunicationStorage {
    records: MemoryEncryptedRecordStore,
    delivery: MemoryDeliveryStore,
    session: MlsSessionState,
    generation: u64,
    anchor: CommunicationStorageAnchorV1,
    rollback_floor: u64,
    frozen: bool,
}

impl core::fmt::Debug for MemoryCommunicationStorage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MemoryCommunicationStorage")
            .field("generation", &self.generation)
            .field("rollback_floor", &self.rollback_floor)
            .field("frozen", &self.frozen)
            .field("record_count", &self.records.record_count())
            .field("delivery_generation", &self.delivery.generation())
            .field("session_epoch", &self.session.epoch())
            .finish_non_exhaustive()
    }
}

impl MemoryCommunicationStorage {
    pub fn new(root_key: StorageRootKey, session: MlsSessionState) -> SecureResult<Self> {
        let records = MemoryEncryptedRecordStore::new(root_key)?;
        Self::from_parts_at_generation(
            records,
            MemoryDeliveryStore::with_default_limits(),
            session,
            0,
        )
    }

    fn from_parts_at_generation(
        records: MemoryEncryptedRecordStore,
        delivery: MemoryDeliveryStore,
        session: MlsSessionState,
        generation: u64,
    ) -> SecureResult<Self> {
        records.verify_anchor()?;
        delivery.validate_integrity()?;
        validate_session(&session)?;
        let anchor = make_anchor(&records, &delivery, &session, generation)?;
        Ok(Self {
            records,
            delivery,
            session,
            generation,
            anchor,
            rollback_floor: generation,
            frozen: false,
        })
    }

    /// Rebuilds an aggregate from loaded components only when the exact
    /// persisted anchor and local anti-rollback floor agree.  A mismatch is
    /// never repaired by silently issuing a new anchor.
    pub fn restore(
        records: MemoryEncryptedRecordStore,
        delivery: MemoryDeliveryStore,
        session: MlsSessionState,
        anchor: CommunicationStorageAnchorV1,
        trusted_receipt: StorageCommitReceipt,
        minimum_generation: u64,
    ) -> SecureResult<Self> {
        if anchor.generation < minimum_generation {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        if trusted_receipt.verify_against(anchor).is_err() {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        let storage =
            Self::from_parts_at_generation(records, delivery, session, anchor.generation)?;
        if !anchors_equal(&storage.anchor, &anchor) {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        Ok(Self {
            rollback_floor: minimum_generation.max(anchor.generation),
            anchor,
            ..storage
        })
    }

    /// Splits the oracle for a future provider adapter or a controlled test.
    /// The returned record store still owns the root key; no key bytes are
    /// exposed by this operation.
    pub fn into_parts(
        self,
    ) -> (
        MemoryEncryptedRecordStore,
        MemoryDeliveryStore,
        MlsSessionState,
        CommunicationStorageAnchorV1,
    ) {
        (self.records, self.delivery, self.session, self.anchor)
    }

    pub fn records(&self) -> &MemoryEncryptedRecordStore {
        &self.records
    }

    pub fn delivery(&self) -> &MemoryDeliveryStore {
        &self.delivery
    }

    pub fn session(&self) -> &MlsSessionState {
        &self.session
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn rollback_floor(&self) -> u64 {
        self.rollback_floor
    }

    pub fn anchor(&self) -> CommunicationStorageAnchorV1 {
        self.anchor
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    pub fn verify_anchor(&self) -> SecureResult {
        if self.frozen {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.verify_anchor_unfrozen()
    }

    pub fn verify_receipt(&self, receipt: StorageCommitReceipt) -> SecureResult {
        self.verify_anchor()?;
        receipt.verify_against(self.anchor)
    }

    pub fn current_receipt(&self) -> SecureResult<StorageCommitReceipt> {
        self.verify_anchor()?;
        StorageCommitReceipt::from_anchor(self.anchor)
    }

    pub fn begin_transaction(&mut self) -> SecureResult<CommunicationStorageTransaction<'_>> {
        if self.frozen {
            return Err(SecureCommunicationError::InvalidState);
        }
        if let Err(error) = self.verify_anchor_unfrozen() {
            self.frozen = true;
            return Err(error);
        }
        let session = match MlsSessionState::from_snapshot(self.session.snapshot()) {
            Ok(session) => session,
            Err(error) => {
                self.frozen = true;
                return Err(error);
            }
        };
        let records = self.records.transaction_copy();
        let delivery = self.delivery.transaction_copy();
        let base_generation = self.generation;
        Ok(CommunicationStorageTransaction {
            owner: self,
            records,
            delivery,
            session,
            base_generation,
        })
    }

    /// Runs a unit aggregate transaction and returns its exact commit receipt.
    pub fn transact<F>(&mut self, operation: F) -> SecureResult<StorageCommitReceipt>
    where
        F: FnOnce(&mut CommunicationStorageTransaction<'_>) -> SecureResult,
    {
        let mut transaction = self.begin_transaction()?;
        operation(&mut transaction)?;
        transaction.commit()
    }

    /// Variant that preserves a caller result while still returning the exact
    /// commit receipt.
    pub fn transact_with_result<T, F>(
        &mut self,
        operation: F,
    ) -> SecureResult<(T, StorageCommitReceipt)>
    where
        F: FnOnce(&mut CommunicationStorageTransaction<'_>) -> SecureResult<T>,
    {
        let mut transaction = self.begin_transaction()?;
        let value = operation(&mut transaction)?;
        let receipt = transaction.commit()?;
        Ok((value, receipt))
    }

    fn verify_anchor_unfrozen(&self) -> SecureResult {
        self.records.verify_anchor()?;
        self.delivery.validate_integrity()?;
        validate_session(&self.session)?;
        let expected = make_anchor(
            &self.records,
            &self.delivery,
            &self.session,
            self.generation,
        )?;
        if !anchors_equal(&expected, &self.anchor) {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        if self.generation < self.rollback_floor {
            return Err(SecureCommunicationError::RollbackDetected);
        }
        Ok(())
    }
}

/// A short-lived candidate transaction.  It owns cloned component state and
/// therefore publishes nothing when the closure returns an error or when the
/// transaction is dropped without [`Self::commit`].
pub struct CommunicationStorageTransaction<'a> {
    owner: &'a mut MemoryCommunicationStorage,
    records: MemoryEncryptedRecordStore,
    delivery: MemoryDeliveryStore,
    session: MlsSessionState,
    base_generation: u64,
}

impl core::fmt::Debug for CommunicationStorageTransaction<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CommunicationStorageTransaction")
            .field("base_generation", &self.base_generation)
            .field("record_count", &self.records.record_count())
            .field("delivery_generation", &self.delivery.generation())
            .field("session_epoch", &self.session.epoch())
            .finish_non_exhaustive()
    }
}

impl CommunicationStorageTransaction<'_> {
    pub fn base_generation(&self) -> u64 {
        self.base_generation
    }

    pub fn records(&self) -> &MemoryEncryptedRecordStore {
        &self.records
    }

    pub fn records_mut(&mut self) -> &mut MemoryEncryptedRecordStore {
        &mut self.records
    }

    pub fn delivery(&self) -> &MemoryDeliveryStore {
        &self.delivery
    }

    pub fn delivery_mut(&mut self) -> &mut MemoryDeliveryStore {
        &mut self.delivery
    }

    pub fn session(&self) -> &MlsSessionState {
        &self.session
    }

    pub fn session_mut(&mut self) -> &mut MlsSessionState {
        &mut self.session
    }

    pub fn commit(self) -> SecureResult<StorageCommitReceipt> {
        self.commit_inner(CommitFault::None)
    }

    /// Explicitly abandons the candidate.  Dropping a transaction has the
    /// same rollback behavior; this method exists for adapters that model an
    /// explicit abort branch.
    pub fn abort(self) {}

    fn commit_inner(self, _fault: CommitFault) -> SecureResult<StorageCommitReceipt> {
        let Self {
            owner,
            records,
            delivery,
            session,
            base_generation,
        } = self;

        #[cfg(test)]
        if _fault == CommitFault::BeforeValidation {
            return Err(SecureCommunicationError::CryptoFailure);
        }
        if owner.frozen {
            return Err(SecureCommunicationError::InvalidState);
        }
        if owner.generation != base_generation {
            owner.frozen = true;
            return Err(SecureCommunicationError::Conflict);
        }
        if let Err(error) = owner.verify_anchor_unfrozen() {
            owner.frozen = true;
            return Err(error);
        }

        if let Err(error) = records.verify_anchor() {
            owner.frozen = true;
            return Err(error);
        }
        if let Err(error) = delivery.validate_integrity() {
            owner.frozen = true;
            return Err(error);
        }
        if let Err(error) = validate_session_transition(&owner.session, &session) {
            owner.frozen = true;
            return Err(error);
        }
        let next_generation = match base_generation.checked_add(1) {
            Some(generation) if generation >= owner.rollback_floor => generation,
            _ => {
                owner.frozen = true;
                return Err(SecureCommunicationError::InvalidState);
            }
        };
        let anchor = match make_anchor(&records, &delivery, &session, next_generation) {
            Ok(anchor) => anchor,
            Err(error) => {
                owner.frozen = true;
                return Err(error);
            }
        };
        let receipt = match StorageCommitReceipt::from_anchor(anchor) {
            Ok(receipt) => receipt,
            Err(error) => {
                owner.frozen = true;
                return Err(error);
            }
        };

        #[cfg(test)]
        if _fault == CommitFault::AfterValidation || _fault == CommitFault::BeforePublish {
            return Err(SecureCommunicationError::CryptoFailure);
        }

        // All fallible work is complete.  Moving one fully validated aggregate
        // value gives the in-memory oracle a single publication point.
        let published = MemoryCommunicationStorage {
            records,
            delivery,
            session,
            generation: next_generation,
            anchor,
            rollback_floor: next_generation,
            frozen: false,
        };
        *owner = published;
        Ok(receipt)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CommitFault {
    None,
    #[cfg(test)]
    BeforeValidation,
    #[cfg(test)]
    AfterValidation,
    #[cfg(test)]
    BeforePublish,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StorageCommitPoint {
    BeforeValidation,
    AfterValidation,
    BeforePublish,
}

#[cfg(test)]
impl CommunicationStorageTransaction<'_> {
    pub(crate) fn commit_with_fault(
        self,
        point: StorageCommitPoint,
    ) -> SecureResult<StorageCommitReceipt> {
        let fault = match point {
            StorageCommitPoint::BeforeValidation => CommitFault::BeforeValidation,
            StorageCommitPoint::AfterValidation => CommitFault::AfterValidation,
            StorageCommitPoint::BeforePublish => CommitFault::BeforePublish,
        };
        self.commit_inner(fault)
    }
}

fn validate_session(session: &MlsSessionState) -> SecureResult {
    MlsSessionState::from_snapshot(session.snapshot()).map(|_| ())
}

fn validate_session_transition(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    validate_session(current)?;
    validate_session(candidate)?;
    let current = current.snapshot();
    let candidate = candidate.snapshot();
    if candidate.conversation_generation() != current.conversation_generation()
        || candidate.local_certificate_hash() != current.local_certificate_hash()
        || candidate.peer_certificate_hash() != current.peer_certificate_hash()
    {
        return Err(SecureCommunicationError::Conflict);
    }
    if candidate.epoch() < current.epoch() {
        return Err(SecureCommunicationError::RollbackDetected);
    }
    if candidate.epoch() > current.epoch().saturating_add(1) {
        return Err(SecureCommunicationError::OutOfWindow);
    }
    if current.phase() == super::session_state::MlsSessionPhase::Frozen
        && candidate.phase() != super::session_state::MlsSessionPhase::Frozen
    {
        return Err(SecureCommunicationError::Conflict);
    }
    Ok(())
}

fn make_anchor(
    records: &MemoryEncryptedRecordStore,
    delivery: &MemoryDeliveryStore,
    session: &MlsSessionState,
    generation: u64,
) -> SecureResult<CommunicationStorageAnchorV1> {
    let records_digest = records.transaction_state_digest()?;
    let delivery_digest = delivery.transaction_state_digest()?;
    let session_digest = sha256(&session.snapshot().encode()?);
    let mut input = Vec::with_capacity(DOMAIN_ANCHOR.len() + 8 + 32 * 3);
    input.extend_from_slice(DOMAIN_ANCHOR);
    input.extend_from_slice(&ANCHOR_VERSION.to_be_bytes());
    input.extend_from_slice(&generation.to_be_bytes());
    input.extend_from_slice(&records_digest);
    input.extend_from_slice(&delivery_digest);
    input.extend_from_slice(&session_digest);
    let authenticator = records.transaction_authenticate(&input)?;
    if authenticator.iter().all(|byte| *byte == 0) {
        return Err(SecureCommunicationError::CryptoFailure);
    }
    Ok(CommunicationStorageAnchorV1 {
        generation,
        records_digest,
        delivery_digest,
        session_digest,
        authenticator,
    })
}

fn anchors_equal(
    left: &CommunicationStorageAnchorV1,
    right: &CommunicationStorageAnchorV1,
) -> bool {
    left.generation == right.generation
        && constant_time_equal(&left.records_digest, &right.records_digest)
        && constant_time_equal(&left.delivery_digest, &right.delivery_digest)
        && constant_time_equal(&left.session_digest, &right.session_digest)
        && constant_time_equal(&left.authenticator, &right.authenticator)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::crypto::sha256;
    use crate::secure_communication::record_store::RecordDomain;

    fn session() -> MlsSessionState {
        MlsSessionState::new([2; 16], [3; 32], [4; 32], 0, 0).unwrap()
    }

    fn storage() -> MemoryCommunicationStorage {
        MemoryCommunicationStorage::new(StorageRootKey::from_bytes([7; 32]).unwrap(), session())
            .unwrap()
    }

    #[test]
    fn successful_transaction_publishes_records_delivery_and_session_together() {
        let mut storage = storage();
        let receipt = storage
            .transact(|transaction| {
                transaction.records_mut().put(
                    RecordDomain::Identity,
                    [8; 16],
                    b"encrypted metadata",
                )?;
                transaction.delivery_mut().register_key_package([9; 32])?;
                transaction.session_mut().freeze();
                Ok(())
            })
            .unwrap();

        assert_eq!(storage.generation(), 1);
        assert_eq!(storage.records().record_count(), 1);
        assert!(
            !storage
                .delivery()
                .key_package_is_consumed(&[9; 32])
                .unwrap()
        );
        assert_eq!(
            storage.session().phase(),
            super::super::session_state::MlsSessionPhase::Frozen
        );
        storage.verify_anchor().unwrap();
        storage.verify_receipt(receipt).unwrap();
        assert_eq!(
            StorageCommitReceipt::decode(&receipt.encode().unwrap()).unwrap(),
            receipt
        );
    }

    #[test]
    fn closure_error_discards_every_component_and_keeps_anchor_exactly() {
        let mut storage = storage();
        let before_anchor = storage.anchor();
        let before_generation = storage.generation();
        let before_phase = storage.session().phase();
        let result = storage.transact(|transaction| {
            transaction
                .records_mut()
                .put(RecordDomain::Identity, [10; 16], b"discard me")?;
            transaction.delivery_mut().register_key_package([11; 32])?;
            transaction.session_mut().freeze();
            Err::<(), _>(SecureCommunicationError::Conflict)
        });
        assert_eq!(result, Err(SecureCommunicationError::Conflict));
        assert_eq!(storage.anchor(), before_anchor);
        assert_eq!(storage.generation(), before_generation);
        assert_eq!(storage.session().phase(), before_phase);
        assert_eq!(storage.records().record_count(), 0);
        assert_eq!(
            storage.delivery().key_package_is_consumed(&[11; 32]),
            Err(SecureCommunicationError::NotFound)
        );
        storage.verify_anchor().unwrap();
    }

    #[test]
    fn tampered_record_candidate_is_rejected_and_freezes_aggregate() {
        let mut storage = storage();
        let before = storage.anchor();
        let result = storage.transact(|transaction| {
            transaction.records_mut().tamper_anchor_for_test();
            Ok(())
        });
        assert_eq!(result, Err(SecureCommunicationError::RollbackDetected));
        assert_eq!(storage.anchor(), before);
        assert!(storage.is_frozen());
        assert_eq!(
            storage.verify_anchor(),
            Err(SecureCommunicationError::InvalidState)
        );
    }

    #[test]
    fn tampered_delivery_candidate_is_rejected_and_freezes_aggregate() {
        let mut storage = storage();
        let before = storage.anchor();
        let result = storage.transact(|transaction| {
            transaction.delivery_mut().tamper_integrity_for_test();
            Ok(())
        });
        assert_eq!(result, Err(SecureCommunicationError::StorageCorrupt));
        assert_eq!(storage.anchor(), before);
        assert!(storage.is_frozen());
    }

    #[test]
    fn malformed_session_candidate_is_rejected_before_publication() {
        let mut storage = storage();
        let before = storage.anchor();
        let result = storage.transact(|transaction| {
            transaction.session_mut().tamper_snapshot_for_test();
            Ok(())
        });
        assert_eq!(result, Err(SecureCommunicationError::Conflict));
        assert_eq!(storage.anchor(), before);
        assert!(storage.is_frozen());
    }

    #[test]
    fn valid_but_different_session_identity_is_rejected_as_a_fork() {
        let mut storage = storage();
        let before = storage.anchor();
        let result = storage.transact(|transaction| {
            transaction.session = MlsSessionState::new([91; 16], [92; 32], [93; 32], 0, 0)?;
            Ok(())
        });
        assert_eq!(result, Err(SecureCommunicationError::Conflict));
        assert_eq!(storage.anchor(), before);
        assert!(storage.is_frozen());
    }

    #[test]
    fn unexplained_session_epoch_gap_is_rejected_and_freezes_aggregate() {
        let mut storage = storage();
        let before = storage.anchor();
        let result = storage.transact(|transaction| {
            transaction.session = MlsSessionState::new([2; 16], [3; 32], [4; 32], 2, 0)?;
            Ok(())
        });
        assert_eq!(result, Err(SecureCommunicationError::OutOfWindow));
        assert_eq!(storage.anchor(), before);
        assert!(storage.is_frozen());
    }

    #[test]
    fn restore_rejects_anchor_rollback_and_digest_fork() {
        let mut aggregate = storage();
        let receipt = aggregate
            .transact(|transaction| {
                transaction
                    .records_mut()
                    .put(RecordDomain::Identity, [12; 16], b"persisted")?;
                Ok(())
            })
            .unwrap();
        let (records, delivery, session, anchor) = aggregate.into_parts();
        assert_eq!(anchor.generation(), receipt.generation());
        assert!(matches!(
            MemoryCommunicationStorage::restore(
                records,
                delivery,
                session,
                anchor,
                receipt,
                receipt.generation() + 1,
            ),
            Err(SecureCommunicationError::RollbackDetected)
        ));

        let pristine = storage();
        let trusted_receipt = pristine.current_receipt().unwrap();
        let (records, delivery, session, mut forked_anchor) = pristine.into_parts();
        forked_anchor.delivery_digest[0] ^= 1;
        assert!(matches!(
            MemoryCommunicationStorage::restore(
                records,
                delivery,
                session,
                forked_anchor,
                trusted_receipt,
                forked_anchor.generation(),
            ),
            Err(SecureCommunicationError::RollbackDetected)
        ));

        let pristine = storage();
        let trusted_receipt = pristine.current_receipt().unwrap();
        let (records, delivery, session, mut forked_anchor) = pristine.into_parts();
        forked_anchor.session_digest[0] ^= 1;
        assert!(matches!(
            MemoryCommunicationStorage::restore(
                records,
                delivery,
                session,
                forked_anchor,
                trusted_receipt,
                forked_anchor.generation(),
            ),
            Err(SecureCommunicationError::RollbackDetected)
        ));

        let pristine = storage();
        let trusted_receipt = pristine.current_receipt().unwrap();
        let (records, delivery, session, anchor) = pristine.into_parts();
        let restored = MemoryCommunicationStorage::restore(
            records,
            delivery,
            session,
            anchor,
            trusted_receipt,
            anchor.generation(),
        )
        .unwrap();
        restored.verify_anchor().unwrap();
        assert_eq!(restored.anchor(), anchor);
    }

    #[test]
    fn restore_rejects_an_alternate_valid_fork_at_the_same_generation() {
        let mut primary = storage();
        let primary_receipt = primary
            .transact(|transaction| {
                transaction.records_mut().put(
                    RecordDomain::Identity,
                    [21; 16],
                    b"primary branch",
                )?;
                Ok(())
            })
            .unwrap();

        let mut alternate = storage();
        alternate
            .transact(|transaction| {
                transaction.records_mut().put(
                    RecordDomain::Identity,
                    [22; 16],
                    b"alternate branch",
                )?;
                Ok(())
            })
            .unwrap();
        let (records, delivery, session, anchor) = alternate.into_parts();
        assert_eq!(anchor.generation(), primary_receipt.generation());
        assert!(matches!(
            MemoryCommunicationStorage::restore(
                records,
                delivery,
                session,
                anchor,
                primary_receipt,
                primary_receipt.generation(),
            ),
            Err(SecureCommunicationError::RollbackDetected)
        ));
    }

    #[test]
    fn aggregate_generation_overflow_fails_closed_without_publication() {
        let records =
            MemoryEncryptedRecordStore::new(StorageRootKey::from_bytes([7; 32]).unwrap()).unwrap();
        let delivery = MemoryDeliveryStore::with_default_limits();
        let mut storage = MemoryCommunicationStorage::from_parts_at_generation(
            records,
            delivery,
            session(),
            u64::MAX,
        )
        .unwrap();
        let before = storage.anchor();
        assert_eq!(
            storage.transact(|_| Ok(())),
            Err(SecureCommunicationError::InvalidState)
        );
        assert_eq!(storage.anchor(), before);
        assert!(storage.is_frozen());
    }

    #[test]
    fn exact_commit_receipt_and_anchor_have_canonical_stable_bytes() {
        let mut storage = storage();
        let receipt = storage
            .transact(|transaction| {
                transaction.delivery_mut().register_key_package([13; 32])?;
                Ok(())
            })
            .unwrap();
        let anchor = storage.anchor();
        let anchor_bytes = anchor.encode().unwrap();
        let receipt_bytes = receipt.encode().unwrap();
        assert_eq!(
            CommunicationStorageAnchorV1::decode(&anchor_bytes).unwrap(),
            anchor
        );
        assert_eq!(
            StorageCommitReceipt::decode(&receipt_bytes).unwrap(),
            receipt
        );
        assert_eq!(anchor_bytes.len(), 138);
        assert_eq!(receipt_bytes.len(), 138);
        assert_eq!(anchor.digest().unwrap(), sha256(&anchor_bytes));
        assert_eq!(receipt.digest().unwrap(), sha256(&receipt_bytes));
        assert_eq!(
            anchor.digest().unwrap(),
            hex_literal::hex!("6b42a266cfe7bef2ca7bb8f15cd7dfab8776ce0a7380060020acb1abcc53a6d3")
        );
        assert_eq!(
            receipt.digest().unwrap(),
            hex_literal::hex!("2573dbd2114cfd7ec048a4964febafce18a8ac611a3f26c38fa11ad1c671d562")
        );
        let mut wrong_receipt = receipt;
        wrong_receipt.delivery_digest[0] ^= 1;
        assert_eq!(
            storage.verify_receipt(wrong_receipt),
            Err(SecureCommunicationError::Conflict)
        );
        let mut trailing = receipt_bytes;
        trailing.push(0);
        assert_eq!(
            StorageCommitReceipt::decode(&trailing),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn injected_commit_failures_leave_the_old_aggregate_publishable() {
        for point in [
            StorageCommitPoint::BeforeValidation,
            StorageCommitPoint::AfterValidation,
            StorageCommitPoint::BeforePublish,
        ] {
            let mut storage = storage();
            let before = storage.anchor();
            let mut transaction = storage.begin_transaction().unwrap();
            transaction
                .records_mut()
                .put(RecordDomain::Identity, [14; 16], b"fault")
                .unwrap();
            assert_eq!(
                transaction.commit_with_fault(point),
                Err(SecureCommunicationError::CryptoFailure)
            );
            assert_eq!(storage.anchor(), before);
            assert_eq!(storage.generation(), 0);
            assert!(!storage.is_frozen());
            storage.verify_anchor().unwrap();
            storage.transact(|_| Ok(())).unwrap();
            assert_eq!(storage.generation(), 1);
        }
    }
}
