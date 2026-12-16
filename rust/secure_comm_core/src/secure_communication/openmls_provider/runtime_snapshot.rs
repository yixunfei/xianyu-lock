//! Authenticated sidecar for restoring a session over durable provider rows.
//!
//! OpenMLS owns its secret group state in the provider. The product wrapper
//! additionally owns bounded retry ciphertexts, KeyPackage provenance and an
//! application replay set. This format persists only that wrapper state. It
//! must be committed atomically with the provider rows and an external
//! rollback-aware checkpoint.

use std::collections::{HashSet, VecDeque};

use zeroize::Zeroizing;

use crate::secure_communication::codec::{Reader, SecretWriter};
use crate::secure_communication::crypto::{random_array, sha256, xchacha_decrypt, xchacha_encrypt};
use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::identity::DeviceIdentity;
use crate::secure_communication::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_MLS_WIRE_BYTES, MAX_SESSION_SNAPSHOT_BYTES,
};
use crate::secure_communication::session_state::MlsSessionSnapshot;

use super::snapshot::{
    read_optional_vec, validate_identity_context, validate_optional_wire,
    validate_pending_bindings, validate_phase_group_shape,
};

/// Hard allocation limit for the encrypted wrapper-state sidecar.
pub const MAX_OPENMLS_RUNTIME_SNAPSHOT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_PROVIDER_SEEN_APPLICATIONS: usize = 2048;

const SNAPSHOT_MAGIC: [u8; 8] = *b"CVTMSR01";
const SNAPSHOT_VERSION: u16 = 1;
const FLAG_GROUP_PRESENT: u8 = 1;
const NONCE_BYTES: usize = 24;
const AEAD_TAG_BYTES: usize = 16;
const ENVELOPE_HEADER_BYTES: usize = 8 + 2 + NONCE_BYTES + 4;
const MAX_PLAINTEXT_BYTES: usize =
    MAX_OPENMLS_RUNTIME_SNAPSHOT_BYTES - ENVELOPE_HEADER_BYTES - AEAD_TAG_BYTES;
const SNAPSHOT_AAD_DOMAIN: &[u8] = b"cvt.secure-comm/openmls-runtime-sidecar/v1";

/// Opaque encrypted wrapper state. Provider secret rows are deliberately not
/// duplicated here and remain owned by the durable OpenMLS storage backend.
pub struct OpenMlsRuntimeSnapshot(Zeroizing<Vec<u8>>);

impl OpenMlsRuntimeSnapshot {
    pub(crate) fn new(bytes: Vec<u8>) -> SecureResult<Self> {
        validate_envelope_length(&bytes)?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Clone for OpenMlsRuntimeSnapshot {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
}

impl core::fmt::Debug for OpenMlsRuntimeSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OpenMlsRuntimeSnapshot")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// Metadata and wrapper state that must be published in the same transaction
/// as the corresponding OpenMLS provider mutations.
#[derive(Clone)]
pub struct OpenMlsSessionDurableState {
    metadata: MlsSessionSnapshot,
    runtime: OpenMlsRuntimeSnapshot,
}

impl OpenMlsSessionDurableState {
    pub(crate) fn new(
        metadata: MlsSessionSnapshot,
        runtime: OpenMlsRuntimeSnapshot,
    ) -> SecureResult<Self> {
        MlsSessionSnapshot::decode(&metadata.encode()?)?;
        if runtime.is_empty() {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self { metadata, runtime })
    }

    pub fn metadata(&self) -> &MlsSessionSnapshot {
        &self.metadata
    }

    pub fn runtime_snapshot(&self) -> &OpenMlsRuntimeSnapshot {
        &self.runtime
    }

    pub fn conversation_generation(&self) -> [u8; 16] {
        self.metadata.conversation_generation()
    }
}

impl core::fmt::Debug for OpenMlsSessionDurableState {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OpenMlsSessionDurableState")
            .field("metadata", &self.metadata)
            .field("runtime", &self.runtime)
            .finish()
    }
}

pub(super) struct RuntimeSnapshotExportInput<'a> {
    pub identity: &'a DeviceIdentity,
    pub role: u8,
    pub metadata: &'a MlsSessionSnapshot,
    pub group_present: bool,
    pub pending_commit: Option<&'a [u8]>,
    pub key_package_ref: Option<&'a [u8; KEY_PACKAGE_REF_BYTES]>,
    pub bootstrap_ack_wire: Option<&'a [u8]>,
    pub commit_ack_wire: Option<&'a [u8]>,
    pub seen_application: &'a VecDeque<[u8; 32]>,
}

pub(super) struct RuntimeSnapshotRestoreOutput {
    pub group_present: bool,
    pub metadata: MlsSessionSnapshot,
    pub pending_commit: Option<Zeroizing<Vec<u8>>>,
    pub key_package_ref: Option<[u8; KEY_PACKAGE_REF_BYTES]>,
    pub bootstrap_ack_wire: Option<Zeroizing<Vec<u8>>>,
    pub commit_ack_wire: Option<Zeroizing<Vec<u8>>>,
    pub seen_application: VecDeque<[u8; 32]>,
}

pub(super) fn seal(input: RuntimeSnapshotExportInput<'_>) -> SecureResult<OpenMlsRuntimeSnapshot> {
    let metadata_bytes = validate_export(&input)?;
    let mut writer = SecretWriter::new(MAX_PLAINTEXT_BYTES);
    writer.put_u8(if input.group_present {
        FLAG_GROUP_PRESENT
    } else {
        0
    })?;
    writer.put_u8(input.role)?;
    writer.put_fixed(&input.metadata.conversation_generation())?;
    writer.put_fixed(&input.metadata.local_certificate_hash())?;
    writer.put_fixed(&input.metadata.peer_certificate_hash())?;
    writer.put_u64(input.metadata.epoch())?;
    writer.put_bounded_vec(&metadata_bytes, MAX_SESSION_SNAPSHOT_BYTES)?;
    put_optional_wire(&mut writer, input.pending_commit)?;
    put_optional_key_package_ref(&mut writer, input.key_package_ref)?;
    put_optional_wire(&mut writer, input.bootstrap_ack_wire)?;
    put_optional_wire(&mut writer, input.commit_ack_wire)?;
    put_seen_applications(&mut writer, input.seen_application)?;

    let plaintext = writer.finish();
    let aad = build_aad(input.role, input.metadata, &metadata_bytes)?;
    let nonce = random_array::<NONCE_BYTES>()?;
    let key = input.identity.derive_session_runtime_snapshot_key();
    let ciphertext = xchacha_encrypt(&key, &nonce, &aad, &plaintext)?;
    let ciphertext_len =
        u32::try_from(ciphertext.len()).map_err(|_| SecureCommunicationError::InvalidLength)?;
    let total = ENVELOPE_HEADER_BYTES
        .checked_add(ciphertext.len())
        .ok_or(SecureCommunicationError::InvalidLength)?;
    if total > MAX_OPENMLS_RUNTIME_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut envelope = Vec::with_capacity(total);
    envelope.extend_from_slice(&SNAPSHOT_MAGIC);
    envelope.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext_len.to_be_bytes());
    envelope.extend_from_slice(&ciphertext);
    OpenMlsRuntimeSnapshot::new(envelope)
}

pub(super) fn open(
    identity: &DeviceIdentity,
    expected_role: u8,
    expected_generation: [u8; 16],
    expected_local_certificate_hash: [u8; 32],
    expected_peer_certificate_hash: [u8; 32],
    expected_metadata: &MlsSessionSnapshot,
    bytes: &[u8],
) -> SecureResult<RuntimeSnapshotRestoreOutput> {
    validate_identity_context(
        expected_role,
        &expected_generation,
        &expected_local_certificate_hash,
        &expected_peer_certificate_hash,
    )?;
    validate_envelope_length(bytes)?;
    if bytes[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
        return Err(SecureCommunicationError::NonCanonical);
    }
    if u16::from_be_bytes([bytes[8], bytes[9]]) != SNAPSHOT_VERSION {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    let nonce_end = 10 + NONCE_BYTES;
    let nonce: &[u8; NONCE_BYTES] = bytes[10..nonce_end]
        .try_into()
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    let ciphertext_len = u32::from_be_bytes(
        bytes[nonce_end..ENVELOPE_HEADER_BYTES]
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
    ) as usize;
    if ciphertext_len < AEAD_TAG_BYTES
        || ENVELOPE_HEADER_BYTES.checked_add(ciphertext_len) != Some(bytes.len())
    {
        return Err(SecureCommunicationError::NonCanonical);
    }
    let metadata_bytes = expected_metadata.encode()?;
    let aad = build_aad(expected_role, expected_metadata, &metadata_bytes)?;
    let key = identity.derive_session_runtime_snapshot_key();
    let plaintext = xchacha_decrypt(&key, nonce, &aad, &bytes[ENVELOPE_HEADER_BYTES..])?;
    decode_payload(
        plaintext,
        expected_role,
        expected_generation,
        expected_local_certificate_hash,
        expected_peer_certificate_hash,
        expected_metadata,
    )
}

fn validate_export(input: &RuntimeSnapshotExportInput<'_>) -> SecureResult<Vec<u8>> {
    validate_identity_context(
        input.role,
        &input.metadata.conversation_generation(),
        &input.metadata.local_certificate_hash(),
        &input.metadata.peer_certificate_hash(),
    )?;
    validate_phase_group_shape(input.metadata, input.group_present)?;
    validate_pending_bindings(
        input.metadata,
        input.pending_commit,
        input.bootstrap_ack_wire,
        input.commit_ack_wire,
    )?;
    validate_optional_wire(input.pending_commit)?;
    validate_optional_wire(input.bootstrap_ack_wire)?;
    validate_optional_wire(input.commit_ack_wire)?;
    if input.role == super::snapshot::role_initiator() && input.bootstrap_ack_wire.is_some() {
        return Err(SecureCommunicationError::Conflict);
    }
    validate_seen_applications(input.seen_application)?;
    input.metadata.encode()
}

fn decode_payload(
    plaintext: Zeroizing<Vec<u8>>,
    expected_role: u8,
    expected_generation: [u8; 16],
    expected_local_certificate_hash: [u8; 32],
    expected_peer_certificate_hash: [u8; 32],
    expected_metadata: &MlsSessionSnapshot,
) -> SecureResult<RuntimeSnapshotRestoreOutput> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut reader = Reader::new(&plaintext);
    let flags = reader.u8()?;
    if flags & !FLAG_GROUP_PRESENT != 0 {
        return Err(SecureCommunicationError::UnsupportedValue);
    }
    let role = reader.u8()?;
    let generation = reader.fixed::<16>()?;
    let local_certificate_hash = reader.fixed::<32>()?;
    let peer_certificate_hash = reader.fixed::<32>()?;
    if role != expected_role
        || generation != expected_generation
        || local_certificate_hash != expected_local_certificate_hash
        || peer_certificate_hash != expected_peer_certificate_hash
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    let session_epoch = reader.u64()?;
    let metadata_bytes = reader.bounded_vec(MAX_SESSION_SNAPSHOT_BYTES)?;
    let metadata = MlsSessionSnapshot::decode(&metadata_bytes)?;
    if metadata.encode()? != metadata_bytes || metadata != *expected_metadata {
        return Err(SecureCommunicationError::Conflict);
    }
    if session_epoch == u64::MAX || session_epoch != metadata.epoch() {
        return Err(SecureCommunicationError::Conflict);
    }
    let group_present = flags & FLAG_GROUP_PRESENT != 0;
    validate_phase_group_shape(&metadata, group_present)?;
    let pending_commit = read_optional_vec(&mut reader, MAX_MLS_WIRE_BYTES)?;
    let key_package_ref = read_optional_key_package_ref(&mut reader)?;
    let bootstrap_ack_wire = read_optional_vec(&mut reader, MAX_MLS_WIRE_BYTES)?;
    let commit_ack_wire = read_optional_vec(&mut reader, MAX_MLS_WIRE_BYTES)?;
    let seen_application = read_seen_applications(&mut reader)?;
    reader.finish()?;

    validate_pending_bindings(
        &metadata,
        pending_commit.as_ref().map(|bytes| bytes.as_slice()),
        bootstrap_ack_wire.as_ref().map(|bytes| bytes.as_slice()),
        commit_ack_wire.as_ref().map(|bytes| bytes.as_slice()),
    )?;
    if role == super::snapshot::role_initiator() && bootstrap_ack_wire.is_some() {
        return Err(SecureCommunicationError::Conflict);
    }
    Ok(RuntimeSnapshotRestoreOutput {
        group_present,
        metadata,
        pending_commit,
        key_package_ref,
        bootstrap_ack_wire,
        commit_ack_wire,
        seen_application,
    })
}

fn build_aad(
    role: u8,
    metadata: &MlsSessionSnapshot,
    metadata_bytes: &[u8],
) -> SecureResult<Vec<u8>> {
    validate_identity_context(
        role,
        &metadata.conversation_generation(),
        &metadata.local_certificate_hash(),
        &metadata.peer_certificate_hash(),
    )?;
    let mut aad = Vec::with_capacity(SNAPSHOT_AAD_DOMAIN.len() + 1 + 16 + 32 + 32 + 32 + 2);
    aad.extend_from_slice(SNAPSHOT_AAD_DOMAIN);
    aad.push(role);
    aad.extend_from_slice(&metadata.conversation_generation());
    aad.extend_from_slice(&metadata.local_certificate_hash());
    aad.extend_from_slice(&metadata.peer_certificate_hash());
    aad.extend_from_slice(&sha256(metadata_bytes));
    aad.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    Ok(aad)
}

fn put_optional_wire(writer: &mut SecretWriter, value: Option<&[u8]>) -> SecureResult {
    super::snapshot::put_optional_vec(writer, value, MAX_MLS_WIRE_BYTES)
}

fn put_optional_key_package_ref(
    writer: &mut SecretWriter,
    value: Option<&[u8; KEY_PACKAGE_REF_BYTES]>,
) -> SecureResult {
    match value {
        Some(value) => {
            if value.iter().all(|byte| *byte == 0) {
                return Err(SecureCommunicationError::InvalidParameter);
            }
            writer.put_u8(1)?;
            writer.put_fixed(value)
        }
        None => writer.put_u8(0),
    }
}

fn read_optional_key_package_ref(
    reader: &mut Reader<'_>,
) -> SecureResult<Option<[u8; KEY_PACKAGE_REF_BYTES]>> {
    match reader.u8()? {
        0 => Ok(None),
        1 => {
            let value = reader.fixed::<KEY_PACKAGE_REF_BYTES>()?;
            if value.iter().all(|byte| *byte == 0) {
                return Err(SecureCommunicationError::InvalidParameter);
            }
            Ok(Some(value))
        }
        _ => Err(SecureCommunicationError::NonCanonical),
    }
}

fn put_seen_applications(writer: &mut SecretWriter, seen: &VecDeque<[u8; 32]>) -> SecureResult {
    let count =
        u32::try_from(seen.len()).map_err(|_| SecureCommunicationError::CapacityExceeded)?;
    writer.put_u32(count)?;
    for digest in seen {
        if digest.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::NonCanonical);
        }
        writer.put_fixed(digest)?;
    }
    Ok(())
}

fn read_seen_applications(reader: &mut Reader<'_>) -> SecureResult<VecDeque<[u8; 32]>> {
    let count = reader.u32()? as usize;
    if count > MAX_PROVIDER_SEEN_APPLICATIONS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut seen = VecDeque::with_capacity(count);
    let mut seen_set = HashSet::with_capacity(count);
    for _ in 0..count {
        let digest = reader.fixed::<32>()?;
        if digest.iter().all(|byte| *byte == 0) || !seen_set.insert(digest) {
            return Err(SecureCommunicationError::NonCanonical);
        }
        seen.push_back(digest);
    }
    Ok(seen)
}

fn validate_seen_applications(seen: &VecDeque<[u8; 32]>) -> SecureResult {
    if seen.len() > MAX_PROVIDER_SEEN_APPLICATIONS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut unique = HashSet::with_capacity(seen.len());
    if seen
        .iter()
        .any(|digest| digest.iter().all(|byte| *byte == 0) || !unique.insert(digest))
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(())
}

fn validate_envelope_length(bytes: &[u8]) -> SecureResult {
    if bytes.len() < ENVELOPE_HEADER_BYTES + AEAD_TAG_BYTES
        || bytes.len() > MAX_OPENMLS_RUNTIME_SNAPSHOT_BYTES
    {
        return Err(SecureCommunicationError::InvalidLength);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::MlsSessionState;
    use crate::secure_communication::identity::provision_first_device;

    #[test]
    fn runtime_snapshot_is_context_bound_and_tamper_evident() {
        let (_, _, identity) = provision_first_device(1, 100).unwrap();
        let metadata = active_metadata(&identity);
        let snapshot = seal(RuntimeSnapshotExportInput {
            identity: &identity,
            role: super::super::snapshot::role_initiator(),
            metadata: &metadata,
            group_present: true,
            pending_commit: None,
            key_package_ref: Some(&[0x31; 32]),
            bootstrap_ack_wire: None,
            commit_ack_wire: None,
            seen_application: &VecDeque::from([[3; 32], [1; 32], [2; 32]]),
        })
        .unwrap();
        let opened = open(
            &identity,
            super::super::snapshot::role_initiator(),
            metadata.conversation_generation(),
            metadata.local_certificate_hash(),
            metadata.peer_certificate_hash(),
            &metadata,
            snapshot.as_bytes(),
        )
        .unwrap();
        assert!(opened.group_present);
        assert_eq!(
            opened.seen_application,
            VecDeque::from([[3; 32], [1; 32], [2; 32]])
        );
        assert_eq!(&snapshot.as_bytes()[8..10], &1_u16.to_be_bytes());
        assert!(validate_seen_applications(&VecDeque::from([[1; 32], [1; 32]])).is_err());
        assert_eq!(opened.key_package_ref, Some([0x31; 32]));

        let mut tampered = snapshot.as_bytes().to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert_eq!(
            open(
                &identity,
                super::super::snapshot::role_initiator(),
                metadata.conversation_generation(),
                metadata.local_certificate_hash(),
                metadata.peer_certificate_hash(),
                &metadata,
                &tampered,
            )
            .err(),
            Some(SecureCommunicationError::AuthenticationFailed)
        );
    }

    fn active_metadata(identity: &DeviceIdentity) -> MlsSessionSnapshot {
        let mut state = MlsSessionState::new(
            [0x11; 16],
            identity.certificate().canonical_hash().unwrap(),
            [0x22; 32],
            1,
            1,
        )
        .unwrap();
        state
            .mark_bootstrap_prepared_with_transcript([0x41; 32], [0x42; 32])
            .unwrap();
        state.acknowledge_bootstrap([0x41; 32], [0x42; 32]).unwrap();
        state.snapshot()
    }
}
