//! Encrypted, bounded snapshot format for the OpenMLS candidate provider.
//!
//! This module is deliberately candidate-only.  It snapshots the complete
//! `MemoryStorage` row set and the small amount of Rust-owned session metadata
//! needed to rebuild the OpenMLS group.  The format is authenticated with a
//! key derived from the device MLS leaf key, but it is not a crash-durable
//! store and does not provide rollback protection by itself.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;

use super::memory_storage::{MemoryStorage, SecretBytes};
use zeroize::Zeroizing;

use crate::secure_communication::codec::{Reader, SecretWriter};
use crate::secure_communication::crypto::{random_array, sha256, xchacha_decrypt, xchacha_encrypt};
use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::identity::DeviceIdentity;
use crate::secure_communication::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_CONTROL_BYTES, MAX_MLS_WIRE_BYTES, MAX_SESSION_SNAPSHOT_BYTES,
};
use crate::secure_communication::session_state::{MlsSessionPhase, MlsSessionSnapshot};
use crate::secure_communication::storage_transaction::StorageCommitReceipt;

/// The candidate provider snapshot is intentionally separate from the tiny
/// metadata-only FFI snapshot.  It must never be routed through that ABI.
pub const MAX_PROVIDER_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_PROVIDER_ROWS: usize = 4096;
pub const MAX_PROVIDER_ROW_KEY_BYTES: usize = 2048;
pub const MAX_PROVIDER_ROW_VALUE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PROVIDER_GROUP_ID_BYTES: usize = 256;
pub const MAX_PROVIDER_SEEN_APPLICATIONS: usize = 2048;

const SNAPSHOT_MAGIC: [u8; 8] = *b"CVTMSP01";
const SNAPSHOT_VERSION: u16 = 1;
const SNAPSHOT_ROLE_INITIATOR: u8 = 1;
const SNAPSHOT_ROLE_RECIPIENT: u8 = 2;
const SNAPSHOT_FLAG_GROUP_PRESENT: u8 = 1;
const NONCE_BYTES: usize = 24;
const AEAD_TAG_BYTES: usize = 16;
const ENVELOPE_HEADER_BYTES: usize = 8 + 2 + NONCE_BYTES + 4;
const MAX_PLAINTEXT_BYTES: usize =
    MAX_PROVIDER_SNAPSHOT_BYTES.saturating_sub(ENVELOPE_HEADER_BYTES + AEAD_TAG_BYTES);
const SNAPSHOT_AAD_DOMAIN: &[u8] = b"cvt.secure-comm/openmls-provider-snapshot/v1";
const STORAGE_VERSION: u16 = 1;

// These labels are part of the pinned OpenMLS memory-provider schema.  The
// candidate snapshot is not a forward-compatible database format: an unknown
// label is rejected so a newly added provider row cannot accidentally bypass
// the group/shell separation below.
const PRE_BOOTSTRAP_STORAGE_LABELS: &[&[u8]] = &[b"KeyPackage"];
const KNOWN_STORAGE_LABELS: &[&[u8]] = &[
    b"KeyPackage",
    b"Psk",
    b"EncryptionKeyPair",
    b"SignatureKeyPair",
    b"EpochKeyPairs",
    b"Tree",
    b"GroupContext",
    b"InterimTranscriptHash",
    b"ConfirmationTag",
    b"MlsGroupJoinConfig",
    b"OwnLeafNodes",
    b"GroupState",
    b"QueuedProposal",
    b"ProposalQueueRefs",
    b"OwnLeafNodeIndex",
    b"EpochSecrets",
    b"ResumptionPsk",
    b"MessageSecrets",
];

/// An opaque candidate snapshot.  The bytes are retained in zeroizing memory
/// because provider rows include ratchet and HPKE private material.
pub struct OpenMlsProviderSnapshot(Zeroizing<Vec<u8>>);

impl OpenMlsProviderSnapshot {
    pub(crate) fn new(bytes: Vec<u8>) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PROVIDER_SNAPSHOT_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Clone for OpenMlsProviderSnapshot {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.to_vec()))
    }
}

impl core::fmt::Debug for OpenMlsProviderSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OpenMlsProviderSnapshot")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// Inputs supplied by the provider/session wrapper when exporting a snapshot.
pub(crate) struct SnapshotExportInput<'a> {
    pub identity: &'a DeviceIdentity,
    pub role: u8,
    pub conversation_generation: [u8; 16],
    pub local_certificate_hash: [u8; 32],
    pub peer_certificate_hash: [u8; 32],
    /// The OpenMLS group epoch represented by this snapshot. This is required
    /// to equal `metadata.epoch()`; it is not an aggregate-storage generation.
    pub session_epoch: u64,
    pub metadata: &'a MlsSessionSnapshot,
    /// Canonical bytes of the externally trusted aggregate receipt. The
    /// receipt is authenticated again on restore; an encrypted snapshot alone
    /// is never an anti-rollback anchor.
    pub trusted_receipt: &'a [u8],
    pub group_id: &'a [u8],
    pub group_present: bool,
    pub pending_commit: Option<&'a [u8]>,
    pub key_package_ref: Option<&'a [u8; KEY_PACKAGE_REF_BYTES]>,
    pub bootstrap_ack_wire: Option<&'a [u8]>,
    pub commit_ack_wire: Option<&'a [u8]>,
    pub seen_application: &'a VecDeque<[u8; 32]>,
    pub storage: &'a MemoryStorage,
}

/// Decrypted and structurally validated snapshot contents.  The caller still
/// has to authenticate the certificates, load the group and compare the
/// resulting OpenMLS state with the metadata before exposing a session.
pub(crate) struct SnapshotRestoreOutput {
    pub metadata: MlsSessionSnapshot,
    pub trusted_receipt: StorageCommitReceipt,
    pub group_id: Vec<u8>,
    pub group_present: bool,
    pub pending_commit: Option<Zeroizing<Vec<u8>>>,
    pub key_package_ref: Option<[u8; KEY_PACKAGE_REF_BYTES]>,
    pub bootstrap_ack_wire: Option<Zeroizing<Vec<u8>>>,
    pub commit_ack_wire: Option<Zeroizing<Vec<u8>>>,
    pub seen_application: VecDeque<[u8; 32]>,
    pub storage: MemoryStorage,
}

/// Encrypts and serializes a complete candidate provider snapshot.
pub(crate) fn seal(input: SnapshotExportInput<'_>) -> SecureResult<OpenMlsProviderSnapshot> {
    validate_identity_context(
        input.role,
        &input.conversation_generation,
        &input.local_certificate_hash,
        &input.peer_certificate_hash,
    )?;
    if input.group_present && input.group_id.is_empty() {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    if !input.group_present && !input.group_id.is_empty() {
        return Err(SecureCommunicationError::Conflict);
    }
    validate_phase_group_shape(input.metadata, input.group_present)?;
    if !input.group_present && input.pending_commit.is_some() {
        return Err(SecureCommunicationError::Conflict);
    }
    if input.session_epoch == u64::MAX || input.session_epoch != input.metadata.epoch() {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    let metadata_bytes = input.metadata.encode()?;
    if metadata_bytes.len() > MAX_SESSION_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    validate_trusted_receipt(input.trusted_receipt, input.metadata)?;
    validate_pending_bindings(
        input.metadata,
        input.pending_commit,
        input.bootstrap_ack_wire,
        input.commit_ack_wire,
    )?;
    validate_optional_wire(input.pending_commit)?;
    validate_optional_wire(input.bootstrap_ack_wire)?;
    validate_optional_wire(input.commit_ack_wire)?;
    if input.seen_application.len() > MAX_PROVIDER_SEEN_APPLICATIONS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }

    let rows = collect_rows(input.storage)?;
    validate_storage_rows(&rows, input.group_present)?;
    let mut writer = SecretWriter::new(MAX_PLAINTEXT_BYTES);
    writer.put_u8(if input.group_present {
        SNAPSHOT_FLAG_GROUP_PRESENT
    } else {
        0
    })?;
    writer.put_u8(input.role)?;
    writer.put_fixed(&input.conversation_generation)?;
    writer.put_fixed(&input.local_certificate_hash)?;
    writer.put_fixed(&input.peer_certificate_hash)?;
    writer.put_u64(input.session_epoch)?;
    writer.put_bounded_vec(input.group_id, MAX_PROVIDER_GROUP_ID_BYTES)?;
    writer.put_bounded_vec(&metadata_bytes, MAX_SESSION_SNAPSHOT_BYTES)?;
    writer.put_bounded_vec(input.trusted_receipt, MAX_CONTROL_BYTES)?;
    put_optional_vec(&mut writer, input.pending_commit, MAX_MLS_WIRE_BYTES)?;
    match input.key_package_ref {
        Some(reference) => {
            writer.put_u8(1)?;
            writer.put_bounded_vec(reference, KEY_PACKAGE_REF_BYTES)?;
        }
        None => writer.put_u8(0)?,
    }
    put_optional_vec(&mut writer, input.bootstrap_ack_wire, MAX_MLS_WIRE_BYTES)?;
    put_optional_vec(&mut writer, input.commit_ack_wire, MAX_MLS_WIRE_BYTES)?;

    let seen_count = u32::try_from(input.seen_application.len())
        .map_err(|_| SecureCommunicationError::CapacityExceeded)?;
    writer.put_u32(seen_count)?;
    let mut unique = HashSet::with_capacity(input.seen_application.len());
    for digest in input.seen_application {
        if digest.iter().all(|byte| *byte == 0) || !unique.insert(digest) {
            return Err(SecureCommunicationError::NonCanonical);
        }
        writer.put_fixed(digest)?;
    }

    let row_count =
        u32::try_from(rows.len()).map_err(|_| SecureCommunicationError::CapacityExceeded)?;
    writer.put_u32(row_count)?;
    for (key, value) in rows {
        writer.put_bounded_vec(&key, MAX_PROVIDER_ROW_KEY_BYTES)?;
        writer.put_bounded_vec(&value, MAX_PROVIDER_ROW_VALUE_BYTES)?;
    }
    let plaintext = writer.finish();
    let aad = build_aad(
        input.role,
        &input.conversation_generation,
        &input.local_certificate_hash,
        &input.peer_certificate_hash,
    )?;
    let nonce = random_array::<NONCE_BYTES>()?;
    let key = input.identity.derive_session_snapshot_key();
    let ciphertext = xchacha_encrypt(&key, &nonce, &aad, &plaintext)?;
    let ciphertext_len =
        u32::try_from(ciphertext.len()).map_err(|_| SecureCommunicationError::InvalidLength)?;
    let total = ENVELOPE_HEADER_BYTES
        .checked_add(ciphertext.len())
        .ok_or(SecureCommunicationError::InvalidLength)?;
    if total > MAX_PROVIDER_SNAPSHOT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut envelope = Vec::with_capacity(total);
    envelope.extend_from_slice(&SNAPSHOT_MAGIC);
    envelope.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext_len.to_be_bytes());
    envelope.extend_from_slice(&ciphertext);
    OpenMlsProviderSnapshot::new(envelope)
}

/// Opens and validates a candidate provider snapshot against the expected
/// device/session identity context.
#[expect(
    clippy::too_many_arguments,
    reason = "snapshot open mirrors the explicit identity and trust boundary"
)]
pub(crate) fn open(
    identity: &DeviceIdentity,
    expected_role: u8,
    expected_generation: [u8; 16],
    expected_local_certificate_hash: [u8; 32],
    expected_peer_certificate_hash: [u8; 32],
    expected_metadata: &MlsSessionSnapshot,
    expected_trusted_receipt: &[u8],
    bytes: &[u8],
) -> SecureResult<SnapshotRestoreOutput> {
    validate_identity_context(
        expected_role,
        &expected_generation,
        &expected_local_certificate_hash,
        &expected_peer_certificate_hash,
    )?;
    if bytes.len() < ENVELOPE_HEADER_BYTES + AEAD_TAG_BYTES
        || bytes.len() > MAX_PROVIDER_SNAPSHOT_BYTES
    {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let expected_receipt = validate_trusted_receipt(expected_trusted_receipt, expected_metadata)?;
    if bytes[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
        return Err(SecureCommunicationError::NonCanonical);
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != SNAPSHOT_VERSION {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    let nonce_start = 10;
    let nonce_end = nonce_start + NONCE_BYTES;
    let nonce: &[u8; NONCE_BYTES] = bytes[nonce_start..nonce_end]
        .try_into()
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    let length_start = nonce_end;
    let ciphertext_len = u32::from_be_bytes(
        bytes[length_start..length_start + 4]
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
    ) as usize;
    if ciphertext_len < AEAD_TAG_BYTES
        || ENVELOPE_HEADER_BYTES.checked_add(ciphertext_len) != Some(bytes.len())
    {
        return Err(SecureCommunicationError::NonCanonical);
    }
    let aad = build_aad(
        expected_role,
        &expected_generation,
        &expected_local_certificate_hash,
        &expected_peer_certificate_hash,
    )?;
    let key = identity.derive_session_snapshot_key();
    let plaintext = xchacha_decrypt(&key, nonce, &aad, &bytes[ENVELOPE_HEADER_BYTES..])?;
    decode_payload(
        plaintext,
        expected_role,
        expected_generation,
        expected_local_certificate_hash,
        expected_peer_certificate_hash,
        expected_trusted_receipt,
        expected_receipt,
    )
}

fn decode_payload(
    plaintext: Zeroizing<Vec<u8>>,
    expected_role: u8,
    expected_generation: [u8; 16],
    expected_local_certificate_hash: [u8; 32],
    expected_peer_certificate_hash: [u8; 32],
    expected_trusted_receipt_bytes: &[u8],
    expected_trusted_receipt: StorageCommitReceipt,
) -> SecureResult<SnapshotRestoreOutput> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let mut reader = Reader::new(&plaintext);
    let flags = reader.u8()?;
    if flags & !SNAPSHOT_FLAG_GROUP_PRESENT != 0 {
        return Err(SecureCommunicationError::UnsupportedValue);
    }
    let role = reader.u8()?;
    if role != expected_role {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    let conversation_generation = reader.fixed::<16>()?;
    let local_certificate_hash = reader.fixed::<32>()?;
    let peer_certificate_hash = reader.fixed::<32>()?;
    if conversation_generation != expected_generation
        || local_certificate_hash != expected_local_certificate_hash
        || peer_certificate_hash != expected_peer_certificate_hash
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    let session_epoch = reader.u64()?;
    if session_epoch == u64::MAX {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    let group_id = reader.bounded_vec(MAX_PROVIDER_GROUP_ID_BYTES)?;
    if flags & SNAPSHOT_FLAG_GROUP_PRESENT != 0 && group_id.is_empty() {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    if flags & SNAPSHOT_FLAG_GROUP_PRESENT == 0 && !group_id.is_empty() {
        return Err(SecureCommunicationError::Conflict);
    }
    let metadata_bytes = reader.bounded_vec(MAX_SESSION_SNAPSHOT_BYTES)?;
    let metadata = MlsSessionSnapshot::decode(&metadata_bytes)?;
    if metadata.encode()? != metadata_bytes {
        return Err(SecureCommunicationError::NonCanonical);
    }
    if metadata.conversation_generation() != conversation_generation
        || metadata.local_certificate_hash() != local_certificate_hash
        || metadata.peer_certificate_hash() != peer_certificate_hash
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    if session_epoch != metadata.epoch() {
        return Err(SecureCommunicationError::Conflict);
    }
    validate_phase_group_shape(&metadata, flags & SNAPSHOT_FLAG_GROUP_PRESENT != 0)?;
    let trusted_receipt_bytes = reader.bounded_vec(MAX_CONTROL_BYTES)?;
    let trusted_receipt = validate_trusted_receipt(&trusted_receipt_bytes, &metadata)?;
    if trusted_receipt_bytes != expected_trusted_receipt_bytes
        || trusted_receipt != expected_trusted_receipt
    {
        return Err(SecureCommunicationError::RollbackDetected);
    }
    let pending_commit = read_optional_vec(&mut reader, MAX_MLS_WIRE_BYTES)?;
    let key_package_ref = match reader.u8()? {
        0 => None,
        1 => {
            let value = reader.bounded_vec(KEY_PACKAGE_REF_BYTES)?;
            if value.iter().all(|byte| *byte == 0) {
                return Err(SecureCommunicationError::InvalidParameter);
            }
            Some(
                value
                    .try_into()
                    .map_err(|_| SecureCommunicationError::InvalidLength)?,
            )
        }
        _ => return Err(SecureCommunicationError::NonCanonical),
    };
    let bootstrap_ack_wire = read_optional_vec(&mut reader, MAX_MLS_WIRE_BYTES)?;
    let commit_ack_wire = read_optional_vec(&mut reader, MAX_MLS_WIRE_BYTES)?;

    let seen_count = reader.u32()? as usize;
    if seen_count > MAX_PROVIDER_SEEN_APPLICATIONS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut seen_application = VecDeque::with_capacity(seen_count);
    let mut seen_application_set = HashSet::with_capacity(seen_count);
    for _ in 0..seen_count {
        let digest = reader.fixed::<32>()?;
        if digest.iter().all(|byte| *byte == 0) || !seen_application_set.insert(digest) {
            return Err(SecureCommunicationError::NonCanonical);
        }
        seen_application.push_back(digest);
    }

    let row_count = reader.u32()? as usize;
    if row_count > MAX_PROVIDER_ROWS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut rows = Vec::with_capacity(row_count);
    let mut previous_key: Option<SecretBytes> = None;
    let mut total_row_bytes = 0usize;
    for _ in 0..row_count {
        let key = SecretBytes::from_secret(reader.secret_bounded_vec(MAX_PROVIDER_ROW_KEY_BYTES)?);
        let value =
            SecretBytes::from_secret(reader.secret_bounded_vec(MAX_PROVIDER_ROW_VALUE_BYTES)?);
        validate_storage_key(&key)?;
        if value.is_empty() {
            return Err(SecureCommunicationError::InvalidLength);
        }
        if previous_key
            .as_ref()
            .is_some_and(|previous| previous >= &key)
        {
            return Err(SecureCommunicationError::NonCanonical);
        }
        total_row_bytes = total_row_bytes
            .checked_add(key.len())
            .and_then(|length| length.checked_add(value.len()))
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if total_row_bytes > MAX_PLAINTEXT_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        previous_key = Some(key.clone());
        rows.push((key, value));
    }
    reader.finish()?;
    validate_optional_wire(pending_commit.as_deref().map(|value| value.as_slice()))?;
    validate_optional_wire(bootstrap_ack_wire.as_deref().map(|value| value.as_slice()))?;
    validate_optional_wire(commit_ack_wire.as_deref().map(|value| value.as_slice()))?;
    validate_pending_bindings(
        &metadata,
        pending_commit.as_deref().map(|value| value.as_slice()),
        bootstrap_ack_wire.as_deref().map(|value| value.as_slice()),
        commit_ack_wire.as_deref().map(|value| value.as_slice()),
    )?;
    validate_storage_rows(&rows, flags & SNAPSHOT_FLAG_GROUP_PRESENT != 0)?;
    let storage = MemoryStorage {
        values: RwLock::new(rows.into_iter().collect::<HashMap<_, _>>()),
    };
    Ok(SnapshotRestoreOutput {
        metadata,
        trusted_receipt,
        group_id,
        group_present: flags & SNAPSHOT_FLAG_GROUP_PRESENT != 0,
        pending_commit,
        key_package_ref,
        bootstrap_ack_wire,
        commit_ack_wire,
        seen_application,
        storage,
    })
}

fn validate_trusted_receipt(
    bytes: &[u8],
    metadata: &MlsSessionSnapshot,
) -> SecureResult<StorageCommitReceipt> {
    if bytes.is_empty() || bytes.len() > MAX_CONTROL_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let receipt = StorageCommitReceipt::decode(bytes)?;
    if receipt.encode()? != bytes {
        return Err(SecureCommunicationError::NonCanonical);
    }
    let metadata_digest = sha256(&metadata.encode()?);
    if receipt.session_digest() != metadata_digest {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    Ok(receipt)
}

fn rows_are_shell_only<K: AsRef<[u8]>, V>(rows: &[(K, V)]) -> bool {
    rows.iter().all(|(key, _)| {
        PRE_BOOTSTRAP_STORAGE_LABELS
            .iter()
            .any(|label| storage_key_matches_label(key.as_ref(), label))
    })
}

pub(super) fn validate_phase_group_shape(
    metadata: &MlsSessionSnapshot,
    group_present: bool,
) -> SecureResult {
    if (metadata.phase() == MlsSessionPhase::PendingBootstrap) == group_present {
        return Err(SecureCommunicationError::Conflict);
    }
    Ok(())
}

fn validate_storage_rows<K: AsRef<[u8]>, V: AsRef<[u8]>>(
    rows: &[(K, V)],
    group_present: bool,
) -> SecureResult {
    // The encrypted payload has one canonical row order.  Enforce it here as
    // well as in the decoder so every producer and consumer shares the same
    // duplicate/key-fork rule.
    if rows
        .windows(2)
        .any(|pair| pair[0].0.as_ref() >= pair[1].0.as_ref())
    {
        return Err(SecureCommunicationError::NonCanonical);
    }
    let allowed = if group_present {
        KNOWN_STORAGE_LABELS
    } else {
        PRE_BOOTSTRAP_STORAGE_LABELS
    };
    for (key, value) in rows {
        validate_storage_key(key.as_ref())?;
        if value.as_ref().is_empty()
            || !allowed
                .iter()
                .any(|label| storage_key_matches_label(key.as_ref(), label))
        {
            return Err(if value.as_ref().is_empty() {
                SecureCommunicationError::InvalidLength
            } else {
                SecureCommunicationError::UnsupportedValue
            });
        }
    }
    if !group_present && !rows_are_shell_only(rows) {
        return Err(SecureCommunicationError::Conflict);
    }
    Ok(())
}

fn storage_key_matches_label(key: &[u8], label: &[u8]) -> bool {
    let Some(payload) = storage_key_payload(key, label) else {
        return false;
    };
    match label {
        b"EpochKeyPairs" => canonical_epoch_key_payload(payload),
        // The memory provider uses a `(group_id, proposal_ref)` tuple for
        // queued proposal rows. Treating it as a single JSON value would
        // admit a different key namespace that OpenMLS never writes.
        b"QueuedProposal" => canonical_json_sequence(payload, 2),
        _ => canonical_json_sequence(payload, 1),
    }
}

/// Returns the bytes between a known storage label and the fixed provider
/// version suffix.  A label is accepted only at an exact boundary: an input
/// such as `KeyPackageEvil...` must never be treated as a `KeyPackage` row.
fn storage_key_payload<'a>(key: &'a [u8], label: &[u8]) -> Option<&'a [u8]> {
    let suffix_len = core::mem::size_of::<u16>();
    if key.len() <= label.len() + suffix_len
        || !key.starts_with(label)
        || key[key.len() - suffix_len..] != STORAGE_VERSION.to_be_bytes()
    {
        return None;
    }
    Some(&key[label.len()..key.len() - suffix_len])
}

/// OpenMLS memory storage uses compact serde-json bytes for row keys.  Parse
/// exactly the expected number of complete JSON values and reject whitespace,
/// trailing values, and non-canonical re-encodings.  `EpochKeyPairs` is the
/// one provider row whose key is a concatenation of three JSON values.
fn canonical_json_sequence(bytes: &[u8], expected_values: usize) -> bool {
    if bytes.is_empty() || expected_values == 0 {
        return false;
    }
    let mut offset = 0usize;
    for _ in 0..expected_values {
        let remaining = &bytes[offset..];
        let mut stream =
            serde_json::Deserializer::from_slice(remaining).into_iter::<serde_json::Value>();
        let Some(Ok(value)) = stream.next() else {
            return false;
        };
        let consumed = stream.byte_offset();
        if consumed == 0 {
            return false;
        }
        let encoded = match serde_json::to_vec(&value) {
            Ok(encoded) => encoded,
            Err(_) => return false,
        };
        if encoded.as_slice() != &remaining[..consumed] {
            return false;
        }
        offset = offset.saturating_add(consumed);
        if offset > bytes.len() {
            return false;
        }
    }
    offset == bytes.len()
}

/// `epoch_key_pairs_id` concatenates the JSON encodings of group id, epoch,
/// and leaf index without a delimiter.  The two numeric encodings therefore
/// form one digit run (for example `1` + `0` becomes `10`) and cannot be
/// parsed as three independent JSON values.  Validate the group-id prefix,
/// then prove that the suffix can be split into a canonical `u64` epoch and a
/// canonical `u32` leaf index.  We deliberately accept any *possible* split:
/// the upstream format is inherently ambiguous for values such as `123`, and
/// rejecting those keys would make otherwise valid OpenMLS rows unrestorable.
fn canonical_epoch_key_payload(bytes: &[u8]) -> bool {
    let mut stream = serde_json::Deserializer::from_slice(bytes).into_iter::<serde_json::Value>();
    let Some(Ok(value)) = stream.next() else {
        return false;
    };
    let consumed = stream.byte_offset();
    if consumed == 0 || consumed >= bytes.len() {
        return false;
    }
    let Ok(encoded) = serde_json::to_vec(&value) else {
        return false;
    };
    if encoded.as_slice() != &bytes[..consumed] {
        return false;
    }
    let numeric_suffix = &bytes[consumed..];
    if numeric_suffix.len() < 2 || !numeric_suffix.iter().all(|byte| byte.is_ascii_digit()) {
        return false;
    }

    // There is no delimiter in the provider key. Enumerate the finite set of
    // split points and require both components to be canonical decimal
    // encodings within the concrete OpenMLS integer bounds.
    (1..numeric_suffix.len()).any(|split| {
        let epoch = parse_canonical_decimal(numeric_suffix[..split].as_ref(), u64::MAX);
        let leaf = parse_canonical_decimal(numeric_suffix[split..].as_ref(), u64::from(u32::MAX));
        epoch.is_some() && leaf.is_some()
    })
}

/// Parses one canonical, delimiter-free decimal integer.  A multi-byte value
/// may not start with `0`; overflow is rejected instead of truncating into a
/// different epoch or leaf index.
fn parse_canonical_decimal(bytes: &[u8], maximum: u64) -> Option<u64> {
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut value = 0_u64;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
        if value > maximum {
            return None;
        }
    }
    Some(value)
}

fn collect_rows(storage: &MemoryStorage) -> SecureResult<Vec<(SecretBytes, SecretBytes)>> {
    let values = storage
        .values
        .read()
        .map_err(|_| SecureCommunicationError::StorageCorrupt)?;
    if values.len() > MAX_PROVIDER_ROWS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut rows = Vec::with_capacity(values.len());
    let mut total = 0usize;
    for (key, value) in values.iter() {
        validate_storage_key(key)?;
        if key.len() > MAX_PROVIDER_ROW_KEY_BYTES
            || value.is_empty()
            || value.len() > MAX_PROVIDER_ROW_VALUE_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        total = total
            .checked_add(key.len())
            .and_then(|length| length.checked_add(value.len()))
            .ok_or(SecureCommunicationError::InvalidLength)?;
        if total > MAX_PLAINTEXT_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        rows.push((key.clone(), value.clone()));
    }
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    if rows
        .windows(2)
        .any(|pair| pair[0].0.as_ref() >= pair[1].0.as_ref())
    {
        return Err(SecureCommunicationError::NonCanonical);
    }
    Ok(rows)
}

fn validate_storage_key(key: &[u8]) -> SecureResult {
    if key.is_empty() || key.len() > MAX_PROVIDER_ROW_KEY_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    if key.len() < 2 {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    let version = u16::from_be_bytes([key[key.len() - 2], key[key.len() - 1]]);
    if version != STORAGE_VERSION {
        return Err(SecureCommunicationError::UnsupportedVersion);
    }
    Ok(())
}

pub(super) fn validate_identity_context(
    role: u8,
    generation: &[u8; 16],
    local_certificate_hash: &[u8; 32],
    peer_certificate_hash: &[u8; 32],
) -> SecureResult {
    if !matches!(role, SNAPSHOT_ROLE_INITIATOR | SNAPSHOT_ROLE_RECIPIENT)
        || generation.iter().all(|byte| *byte == 0)
        || local_certificate_hash.iter().all(|byte| *byte == 0)
        || peer_certificate_hash.iter().all(|byte| *byte == 0)
        || local_certificate_hash == peer_certificate_hash
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(())
}

fn build_aad(
    role: u8,
    generation: &[u8; 16],
    local_certificate_hash: &[u8; 32],
    peer_certificate_hash: &[u8; 32],
) -> SecureResult<Vec<u8>> {
    let mut aad = Vec::with_capacity(SNAPSHOT_AAD_DOMAIN.len() + 1 + 16 + 32 + 32 + 2);
    aad.extend_from_slice(SNAPSHOT_AAD_DOMAIN);
    aad.push(role);
    aad.extend_from_slice(generation);
    aad.extend_from_slice(local_certificate_hash);
    aad.extend_from_slice(peer_certificate_hash);
    aad.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
    if aad.len() > 1024 {
        return Err(SecureCommunicationError::InvalidLength);
    }
    Ok(aad)
}

pub(super) fn put_optional_vec(
    writer: &mut SecretWriter,
    value: Option<&[u8]>,
    maximum: usize,
) -> SecureResult {
    match value {
        Some(value) => {
            writer.put_u8(1)?;
            writer.put_bounded_vec(value, maximum)
        }
        None => writer.put_u8(0),
    }
}

pub(super) fn read_optional_vec(
    reader: &mut Reader<'_>,
    maximum: usize,
) -> SecureResult<Option<Zeroizing<Vec<u8>>>> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(reader.secret_bounded_vec(maximum)?)),
        _ => Err(SecureCommunicationError::NonCanonical),
    }
}

pub(super) fn validate_optional_wire(value: Option<&[u8]>) -> SecureResult {
    if let Some(value) = value
        && (value.is_empty() || value.len() > MAX_MLS_WIRE_BYTES)
    {
        return Err(SecureCommunicationError::InvalidLength);
    }
    Ok(())
}

pub(super) fn validate_pending_bindings(
    metadata: &MlsSessionSnapshot,
    pending_commit: Option<&[u8]>,
    bootstrap_ack_wire: Option<&[u8]>,
    commit_ack_wire: Option<&[u8]>,
) -> SecureResult {
    if let Some(commit) = pending_commit
        && Some(sha256(commit)) != metadata.pending_commit_digest()
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    match metadata.phase() {
        MlsSessionPhase::CommitPending => {
            if pending_commit.is_none() {
                return Err(SecureCommunicationError::Conflict);
            }
        }
        _ if pending_commit.is_some() => return Err(SecureCommunicationError::Conflict),
        _ => {}
    }
    if let Some(wire) = bootstrap_ack_wire
        && (metadata.phase() != MlsSessionPhase::BootstrapAwaitingAck
            || metadata.bootstrap_ack_ciphertext_digest() != Some(sha256(wire)))
    {
        return Err(SecureCommunicationError::Conflict);
    }
    if let Some(wire) = commit_ack_wire
        && (metadata.phase() != MlsSessionPhase::CommitAwaitingAck
            || metadata.pending_commit_ack_ciphertext_digest() != Some(sha256(wire)))
    {
        return Err(SecureCommunicationError::Conflict);
    }
    if bootstrap_ack_wire.is_some() && commit_ack_wire.is_some() {
        return Err(SecureCommunicationError::Conflict);
    }
    Ok(())
}

pub(crate) fn role_initiator() -> u8 {
    SNAPSHOT_ROLE_INITIATOR
}

pub(crate) fn role_recipient() -> u8 {
    SNAPSHOT_ROLE_RECIPIENT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::identity::provision_first_device;
    use crate::secure_communication::{
        MemoryCommunicationStorage, MlsSessionState, StorageRootKey,
    };

    #[test]
    fn snapshot_limits_leave_room_for_aead_overhead() {
        let plaintext_limit = MAX_PLAINTEXT_BYTES;
        let snapshot_limit = MAX_PROVIDER_SNAPSHOT_BYTES;
        let row_key_limit = MAX_PROVIDER_ROW_KEY_BYTES;
        assert!(plaintext_limit < snapshot_limit);
        assert!(row_key_limit >= 32);
    }

    fn storage_key(label: &[u8], payload: &[u8], version: u16) -> Vec<u8> {
        let mut key = Vec::with_capacity(label.len() + payload.len() + 2);
        key.extend_from_slice(label);
        key.extend_from_slice(payload);
        key.extend_from_slice(&version.to_be_bytes());
        key
    }

    #[test]
    fn storage_key_schema_requires_an_exact_label_boundary() {
        let valid = storage_key(b"KeyPackage", br#"{}"#, STORAGE_VERSION);
        assert!(storage_key_matches_label(&valid, b"KeyPackage"));

        let prefixed = storage_key(b"KeyPackageEvil", br#"{}"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(&prefixed, b"KeyPackage"));

        let wrong_version = storage_key(b"KeyPackage", br#"{}"#, STORAGE_VERSION + 1);
        assert!(!storage_key_matches_label(&wrong_version, b"KeyPackage"));

        let noncanonical = storage_key(b"KeyPackage", br#" {}"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(&noncanonical, b"KeyPackage"));
        let trailing = storage_key(b"KeyPackage", br#"{}{}"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(&trailing, b"KeyPackage"));

        let queued_proposal = storage_key(b"QueuedProposal", br#"{}{}"#, STORAGE_VERSION);
        assert!(storage_key_matches_label(
            &queued_proposal,
            b"QueuedProposal"
        ));
        let queued_proposal_missing_ref = storage_key(b"QueuedProposal", br#"{}"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(
            &queued_proposal_missing_ref,
            b"QueuedProposal"
        ));
    }

    #[test]
    fn epoch_key_schema_accepts_the_delimiter_free_numeric_suffix_only() {
        let valid = storage_key(b"EpochKeyPairs", br#"{}10"#, STORAGE_VERSION);
        assert!(storage_key_matches_label(&valid, b"EpochKeyPairs"));

        // Epoch 0 and leaf 1 serialize as `0` + `1` = `01`.  A leading zero
        // on the *whole* suffix is therefore not automatically non-canonical.
        let zero_epoch = storage_key(b"EpochKeyPairs", br#"{}01"#, STORAGE_VERSION);
        assert!(storage_key_matches_label(&zero_epoch, b"EpochKeyPairs"));

        let alphabetic = storage_key(b"EpochKeyPairs", br#"{}1x"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(&alphabetic, b"EpochKeyPairs"));
        let too_short = storage_key(b"EpochKeyPairs", br#"{}1"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(&too_short, b"EpochKeyPairs"));
        let leading_zero_components = storage_key(b"EpochKeyPairs", br#"{}001"#, STORAGE_VERSION);
        assert!(!storage_key_matches_label(
            &leading_zero_components,
            b"EpochKeyPairs"
        ));
        let no_bounded_split = storage_key(
            b"EpochKeyPairs",
            br#"{}9999999999999999999999999999999"#,
            STORAGE_VERSION,
        );
        assert!(!storage_key_matches_label(
            &no_bounded_split,
            b"EpochKeyPairs"
        ));
    }

    #[test]
    fn canonical_decimal_parser_rejects_noncanonical_and_overflow_values() {
        assert_eq!(parse_canonical_decimal(b"0", u64::MAX), Some(0));
        assert_eq!(parse_canonical_decimal(b"10", u64::MAX), Some(10));
        assert_eq!(parse_canonical_decimal(b"01", u64::MAX), None);
        assert_eq!(parse_canonical_decimal(b"", u64::MAX), None);
        assert_eq!(
            parse_canonical_decimal(b"18446744073709551616", u64::MAX),
            None
        );
        assert_eq!(
            parse_canonical_decimal(b"4294967296", u32::MAX.into()),
            None
        );
    }

    #[cfg(feature = "openmls-provider")]
    struct SnapshotFixture {
        identity: DeviceIdentity,
        metadata: MlsSessionSnapshot,
        receipt: StorageCommitReceipt,
        snapshot: OpenMlsProviderSnapshot,
        generation: [u8; 16],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
    }

    #[cfg(feature = "openmls-provider")]
    fn snapshot_fixture() -> SnapshotFixture {
        let (vault_key, vault, identity) = provision_first_device(1, 100).unwrap();
        let predecessor = identity.certificate().canonical_hash().unwrap();
        let peer = vault
            .issue_device(&vault_key, 2, predecessor, 1, 100)
            .unwrap();
        let generation = [0x21; 16];
        let local_certificate_hash = identity.certificate().canonical_hash().unwrap();
        let peer_certificate_hash = peer.certificate().canonical_hash().unwrap();
        let metadata = MlsSessionState::new(
            generation,
            local_certificate_hash,
            peer_certificate_hash,
            0,
            1,
        )
        .unwrap()
        .snapshot();
        let aggregate = MemoryCommunicationStorage::new(
            StorageRootKey::from_bytes([0x44; 32]).unwrap(),
            MlsSessionState::from_snapshot(metadata.clone()).unwrap(),
        )
        .unwrap();
        let receipt = aggregate.current_receipt().unwrap();
        let receipt_bytes = receipt.encode().unwrap();
        let storage = MemoryStorage::default();
        let snapshot = seal(SnapshotExportInput {
            identity: &identity,
            role: role_initiator(),
            conversation_generation: generation,
            local_certificate_hash,
            peer_certificate_hash,
            session_epoch: metadata.epoch(),
            metadata: &metadata,
            trusted_receipt: &receipt_bytes,
            group_id: &[],
            group_present: false,
            pending_commit: None,
            key_package_ref: None,
            bootstrap_ack_wire: None,
            commit_ack_wire: None,
            seen_application: &VecDeque::new(),
            storage: &storage,
        })
        .unwrap();
        SnapshotFixture {
            identity,
            metadata,
            receipt,
            snapshot,
            generation,
            local_certificate_hash,
            peer_certificate_hash,
        }
    }

    #[cfg(feature = "openmls-provider")]
    fn open_fixture(
        fixture: &SnapshotFixture,
        role: u8,
        generation: [u8; 16],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
        receipt: &StorageCommitReceipt,
        bytes: &[u8],
    ) -> SecureResult<SnapshotRestoreOutput> {
        let receipt_bytes = receipt.encode()?;
        open(
            &fixture.identity,
            role,
            generation,
            local_certificate_hash,
            peer_certificate_hash,
            &fixture.metadata,
            &receipt_bytes,
            bytes,
        )
    }

    #[cfg(feature = "openmls-provider")]
    fn assert_open_error(
        result: SecureResult<SnapshotRestoreOutput>,
        expected: SecureCommunicationError,
    ) {
        assert_eq!(result.err(), Some(expected));
    }

    #[cfg(feature = "openmls-provider")]
    #[expect(
        clippy::too_many_arguments,
        reason = "the test helper intentionally exercises every authenticated context field"
    )]
    fn assert_fixture_error(
        fixture: &SnapshotFixture,
        role: u8,
        generation: [u8; 16],
        local_certificate_hash: [u8; 32],
        peer_certificate_hash: [u8; 32],
        receipt: &StorageCommitReceipt,
        bytes: &[u8],
        expected: SecureCommunicationError,
    ) {
        assert_open_error(
            open_fixture(
                fixture,
                role,
                generation,
                local_certificate_hash,
                peer_certificate_hash,
                receipt,
                bytes,
            ),
            expected,
        );
    }

    #[cfg(feature = "openmls-provider")]
    fn rewrite_payload(
        fixture: &SnapshotFixture,
        mutate: impl FnOnce(&mut Vec<u8>),
    ) -> OpenMlsProviderSnapshot {
        let bytes = fixture.snapshot.as_bytes();
        let nonce: &[u8; NONCE_BYTES] = bytes[10..10 + NONCE_BYTES].try_into().unwrap();
        let aad = build_aad(
            role_initiator(),
            &fixture.generation,
            &fixture.local_certificate_hash,
            &fixture.peer_certificate_hash,
        )
        .unwrap();
        let key = fixture.identity.derive_session_snapshot_key();
        let mut plaintext = xchacha_decrypt(&key, nonce, &aad, &bytes[ENVELOPE_HEADER_BYTES..])
            .unwrap()
            .to_vec();
        mutate(&mut plaintext);
        let ciphertext = xchacha_encrypt(&key, nonce, &aad, &plaintext).unwrap();
        let ciphertext_len = u32::try_from(ciphertext.len()).unwrap();
        let mut envelope = Vec::with_capacity(ENVELOPE_HEADER_BYTES + ciphertext.len());
        envelope.extend_from_slice(&SNAPSHOT_MAGIC);
        envelope.extend_from_slice(&SNAPSHOT_VERSION.to_be_bytes());
        envelope.extend_from_slice(nonce);
        envelope.extend_from_slice(&ciphertext_len.to_be_bytes());
        envelope.extend_from_slice(&ciphertext);
        OpenMlsProviderSnapshot::new(envelope).unwrap()
    }

    #[test]
    #[cfg(feature = "openmls-provider")]
    fn encrypted_snapshot_rejects_outer_tamper_and_truncation() {
        let fixture = snapshot_fixture();
        let receipt = fixture.receipt;

        let mut ciphertext_tamper = fixture.snapshot.as_bytes().to_vec();
        *ciphertext_tamper.last_mut().unwrap() ^= 0x80;
        assert_fixture_error(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            &ciphertext_tamper,
            SecureCommunicationError::AuthenticationFailed,
        );

        let mut truncated = fixture.snapshot.as_bytes().to_vec();
        truncated.pop();
        let truncated_result = open_fixture(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            &truncated,
        );
        assert!(matches!(
            truncated_result,
            Err(SecureCommunicationError::NonCanonical)
                | Err(SecureCommunicationError::InvalidLength)
                | Err(SecureCommunicationError::AuthenticationFailed)
        ));

        let mut extended = fixture.snapshot.as_bytes().to_vec();
        extended.push(0);
        assert_fixture_error(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            &extended,
            SecureCommunicationError::NonCanonical,
        );
    }

    #[test]
    #[cfg(feature = "openmls-provider")]
    fn encrypted_snapshot_rejects_context_and_receipt_mismatch() {
        let fixture = snapshot_fixture();
        let receipt = fixture.receipt;
        let receipt_bytes = receipt.encode().unwrap();

        let mut wrong_generation = fixture.generation;
        wrong_generation[0] ^= 1;
        assert_fixture_error(
            &fixture,
            role_initiator(),
            wrong_generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            fixture.snapshot.as_bytes(),
            SecureCommunicationError::AuthenticationFailed,
        );
        assert_fixture_error(
            &fixture,
            role_recipient(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            fixture.snapshot.as_bytes(),
            SecureCommunicationError::AuthenticationFailed,
        );

        let mut wrong_peer = fixture.peer_certificate_hash;
        wrong_peer[0] ^= 1;
        assert_fixture_error(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            wrong_peer,
            &receipt,
            fixture.snapshot.as_bytes(),
            SecureCommunicationError::AuthenticationFailed,
        );

        let mut encoded_wrong_receipt = receipt_bytes.clone();
        encoded_wrong_receipt[10] ^= 1;
        let wrong_receipt = StorageCommitReceipt::decode(&encoded_wrong_receipt).unwrap();
        assert_fixture_error(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &wrong_receipt,
            fixture.snapshot.as_bytes(),
            SecureCommunicationError::RollbackDetected,
        );
    }

    #[test]
    #[cfg(feature = "openmls-provider")]
    fn encrypted_snapshot_rejects_authenticated_payload_semantic_tamper() {
        let fixture = snapshot_fixture();
        let receipt = fixture.receipt;

        // Re-encrypting a payload with a valid tag must still fail the
        // semantic checks.  This exercises the decoder independently of the
        // outer AEAD tamper check above.
        let payload_tamper = rewrite_payload(&fixture, |plaintext| {
            plaintext[1] = role_recipient();
        });
        assert_fixture_error(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            payload_tamper.as_bytes(),
            SecureCommunicationError::AuthenticationFailed,
        );

        let epoch_tamper = rewrite_payload(&fixture, |plaintext| {
            // flags + role + generation + local cert + peer cert
            let epoch_offset = 1 + 1 + 16 + 32 + 32;
            plaintext[epoch_offset + 7] = 1;
        });
        assert_fixture_error(
            &fixture,
            role_initiator(),
            fixture.generation,
            fixture.local_certificate_hash,
            fixture.peer_certificate_hash,
            &receipt,
            epoch_tamper.as_bytes(),
            SecureCommunicationError::Conflict,
        );
    }

    #[test]
    fn storage_allowlist_excludes_unlinked_optional_provider_features() {
        let disabled = storage_key(b"ApplicationExportTree", br#"{}"#, STORAGE_VERSION);
        assert_eq!(
            validate_storage_rows(&[(disabled, vec![1])], true),
            Err(SecureCommunicationError::UnsupportedValue)
        );
        let unknown = storage_key(b"FutureProviderRow", br#"{}"#, STORAGE_VERSION);
        assert_eq!(
            validate_storage_rows(&[(unknown, vec![1])], true),
            Err(SecureCommunicationError::UnsupportedValue)
        );
    }

    #[test]
    fn storage_rows_require_sorted_unique_nonempty_values() {
        let first = storage_key(b"Tree", br#"{}"#, STORAGE_VERSION);
        let second = storage_key(b"GroupState", br#"{}"#, STORAGE_VERSION);
        assert_eq!(
            validate_storage_rows(&[(first.clone(), vec![1]), (second.clone(), vec![1])], true),
            Err(SecureCommunicationError::NonCanonical)
        );
        assert_eq!(
            validate_storage_rows(&[(first.clone(), vec![1]), (first, vec![2])], true),
            Err(SecureCommunicationError::NonCanonical)
        );
        let empty = storage_key(b"Tree", br#"{}"#, STORAGE_VERSION);
        assert_eq!(
            validate_storage_rows(&[(empty, Vec::new())], true),
            Err(SecureCommunicationError::InvalidLength)
        );
    }
}
