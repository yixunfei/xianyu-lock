use crate::error::{NativeError, NativeResult};
use crate::password_kdf;
use zeroize::Zeroizing;

use super::suite::{CryptoSuite, MAX_SUITE_STAGES, NONCE_SEED_BYTES};

pub(crate) const CONTAINER_MAGIC: &[u8; 7] = b"CVTVLT1";
pub(crate) const WIRE_VERSION: u8 = 1;
/// Authenticated unlocked-session index wire format. It includes bounded
/// display metadata, but never the encrypted password value.
pub(crate) const INDEX_MAGIC: &[u8; 8] = b"CVT1IDX1";
pub(crate) const SNAPSHOT_MAGIC: &[u8; 8] = b"CVT1SNP1";
pub(crate) const LINEAGE_MAGIC: &[u8; 8] = b"CVT1LIN1";
pub(crate) const VAULT_ID_BYTES: usize = 16;
pub(crate) const VIEW_ID_BYTES: usize = 16;
pub(crate) const DIGEST_BYTES: usize = 32;
pub(crate) const SALT_BYTES: usize = 32;
pub(crate) const RECORD_ID_BYTES: usize = 16;
pub(crate) const KEY_BYTES: usize = 32;
pub(crate) const NONCE_BYTES: usize = NONCE_SEED_BYTES;
pub(crate) const TAG_BYTES: usize = 16;
pub(crate) const MAX_CONTAINER_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_RECORDS: usize = 500;
pub(crate) const MAX_PASSWORD_BYTES: usize = 64 * 1024;
const MAX_DART_DATETIME_UNIX_MS: u64 = 8_640_000_000_000_000;
pub(crate) const MAX_TITLE_BYTES: usize = 4 * 1024;
pub(crate) const MAX_USERNAME_BYTES: usize = 16 * 1024;
pub(crate) const MAX_URL_BYTES: usize = 16 * 1024;
pub(crate) const MAX_HINT_BYTES: usize = 8 * 1024;
pub(crate) const MAX_NOTES_BYTES: usize = 128 * 1024;
pub(crate) const CURRENT_FORMAT_REVISION: u8 = 1;
const NORMALIZATION_RAW_ID: u8 = 0;
const NORMALIZATION_NFC_ID: u8 = 1;
const FIXED_HEADER_BYTES: usize = 80;
const SLOT_PREFIX_BYTES: usize = 40;
const VIEW_PREFIX_BYTES: usize = 44;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KdfParams {
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
    pub(crate) parallelism: u32,
}

impl KdfParams {
    pub(crate) fn validate_for_wire(self) -> NativeResult {
        if self.memory_kib == 0 || self.iterations == 0 || self.parallelism == 0 {
            return Err(NativeError::InvalidParameter);
        }
        Ok(())
    }

    pub(crate) fn validate_for_device(self) -> NativeResult {
        self.validate_for_wire()?;
        if self.memory_kib < 19 * 1024
            || self.iterations < 2
            || self.iterations > 5
            || self.parallelism > 2
        {
            return Err(NativeError::InvalidParameter);
        }
        password_kdf::validate_device_cost(self.memory_kib, self.iterations, self.parallelism)
    }
}

#[derive(Clone)]
pub(crate) struct CredentialSlot {
    pub(crate) present: bool,
    pub(crate) nonce: [u8; NONCE_BYTES],
    pub(crate) ciphertext: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct EncryptedView {
    pub(crate) revision: u64,
    pub(crate) nonce: [u8; NONCE_BYTES],
    pub(crate) ciphertext: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct Container {
    pub(crate) format_revision: u8,
    pub(crate) password_normalization: password_kdf::PasswordNormalization,
    pub(crate) suite: CryptoSuite,
    pub(crate) vault_id: [u8; VAULT_ID_BYTES],
    pub(crate) salt: [u8; SALT_BYTES],
    pub(crate) kdf: KdfParams,
    pub(crate) slots: [CredentialSlot; 2],
    pub(crate) views: [EncryptedView; 2],
}

#[derive(Clone)]
pub(crate) struct Record {
    pub(crate) id: [u8; RECORD_ID_BYTES],
    pub(crate) revision: u64,
    pub(crate) created_at_unix_ms: u64,
    pub(crate) updated_at_unix_ms: u64,
    pub(crate) title: Zeroizing<String>,
    pub(crate) username: Zeroizing<String>,
    pub(crate) url: Zeroizing<String>,
    pub(crate) hint: Zeroizing<String>,
    pub(crate) notes: Zeroizing<String>,
    pub(crate) password_nonce: [u8; NONCE_BYTES],
    pub(crate) password_ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Lineage {
    pub(crate) view_id: [u8; VIEW_ID_BYTES],
    pub(crate) generation: u64,
    pub(crate) credential_generation: u64,
    pub(crate) commit_id: [u8; DIGEST_BYTES],
    pub(crate) parent_commit_id: [u8; DIGEST_BYTES],
    pub(crate) partition_root: [u8; DIGEST_BYTES],
}

pub(crate) struct Snapshot {
    pub(crate) lineage: Lineage,
    pub(crate) records: Vec<Record>,
}

pub(crate) fn encode_container(container: &Container) -> NativeResult<Vec<u8>> {
    if container.format_revision != CURRENT_FORMAT_REVISION {
        return Err(NativeError::InvalidParameter);
    }
    container.kdf.validate_for_wire()?;
    for slot in &container.slots {
        validate_slot(slot, &container.suite)?;
    }
    for view in &container.views {
        if view.ciphertext.len() < container.suite.tag_bytes()? {
            return Err(NativeError::InvalidLength);
        }
    }
    let estimated = FIXED_HEADER_BYTES
        .checked_add(SLOT_PREFIX_BYTES * 2)
        .and_then(|value| value.checked_add(container.slots[0].ciphertext.len()))
        .and_then(|value| value.checked_add(container.slots[1].ciphertext.len()))
        .and_then(|value| value.checked_add(VIEW_PREFIX_BYTES * 2))
        .and_then(|value| value.checked_add(container.views[0].ciphertext.len()))
        .and_then(|value| value.checked_add(container.views[1].ciphertext.len()))
        .ok_or(NativeError::InvalidLength)?;
    if estimated > MAX_CONTAINER_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let mut output = Vec::with_capacity(estimated);
    output.extend_from_slice(CONTAINER_MAGIC);
    output.push(WIRE_VERSION);
    output.push(u8::from(container.slots[0].present) | (u8::from(container.slots[1].present) << 1));
    output.push(container.format_revision);
    output
        .push(u8::try_from(container.suite.stage_count()).map_err(|_| NativeError::InvalidLength)?);
    let stage_ids = container.suite.wire_ids();
    for index in 0..MAX_SUITE_STAGES {
        output.push(stage_ids.get(index).copied().unwrap_or(0));
    }
    output.push(match container.password_normalization {
        password_kdf::PasswordNormalization::Raw => NORMALIZATION_RAW_ID,
        password_kdf::PasswordNormalization::Nfc => NORMALIZATION_NFC_ID,
    });
    output.extend_from_slice(&container.vault_id);
    output.extend_from_slice(&container.salt);
    push_u32(&mut output, container.kdf.memory_kib);
    push_u32(&mut output, container.kdf.iterations);
    push_u32(&mut output, container.kdf.parallelism);
    for slot in &container.slots {
        output.push(u8::from(slot.present));
        output.extend_from_slice(&[0_u8; 3]);
        output.extend_from_slice(&slot.nonce);
        push_len(&mut output, slot.ciphertext.len())?;
        output.extend_from_slice(&slot.ciphertext);
    }
    for view in &container.views {
        push_u64(&mut output, view.revision);
        output.extend_from_slice(&view.nonce);
        push_len(&mut output, view.ciphertext.len())?;
        output.extend_from_slice(&view.ciphertext);
    }
    if output.len() != estimated {
        return Err(NativeError::InternalPanic);
    }
    Ok(output)
}

pub(crate) fn decode_container(input: &[u8]) -> NativeResult<Container> {
    if input.len() > MAX_CONTAINER_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let mut reader = Reader::new(input);
    reader.expect(CONTAINER_MAGIC)?;
    if reader.u8()? != WIRE_VERSION {
        return Err(NativeError::InvalidParameter);
    }
    let flags = reader.u8()?;
    if flags & !0x03 != 0 {
        return Err(NativeError::InvalidParameter);
    }
    let format_revision = reader.u8()?;
    if format_revision != CURRENT_FORMAT_REVISION {
        return Err(NativeError::InvalidParameter);
    }
    let stage_count = usize::from(reader.u8()?);
    if stage_count == 0 || stage_count > MAX_SUITE_STAGES {
        return Err(NativeError::InvalidParameter);
    }
    let stage_storage = reader.bytes(MAX_SUITE_STAGES)?;
    if stage_storage[stage_count..].iter().any(|id| *id != 0) {
        return Err(NativeError::InvalidParameter);
    }
    let normalization = match (format_revision, reader.u8()?) {
        (CURRENT_FORMAT_REVISION, NORMALIZATION_RAW_ID) => password_kdf::PasswordNormalization::Raw,
        (CURRENT_FORMAT_REVISION, NORMALIZATION_NFC_ID) => password_kdf::PasswordNormalization::Nfc,
        _ => return Err(NativeError::InvalidParameter),
    };
    let suite = CryptoSuite::from_wire_ids(&stage_storage[..stage_count])?;
    let vault_id = reader.array()?;
    let salt = reader.array()?;
    let kdf = KdfParams {
        memory_kib: reader.u32()?,
        iterations: reader.u32()?,
        parallelism: reader.u32()?,
    };
    kdf.validate_for_wire()?;
    let slots = [
        decode_slot(&mut reader, &suite)?,
        decode_slot(&mut reader, &suite)?,
    ];
    if slots[0].present != (flags & 1 != 0) || slots[1].present != (flags & 2 != 0) {
        return Err(NativeError::InvalidParameter);
    }
    let views = [
        decode_view(&mut reader, &suite)?,
        decode_view(&mut reader, &suite)?,
    ];
    reader.finish()?;
    Ok(Container {
        format_revision,
        password_normalization: normalization,
        suite,
        vault_id,
        salt,
        kdf,
        slots,
        views,
    })
}

fn decode_slot(reader: &mut Reader<'_>, suite: &CryptoSuite) -> NativeResult<CredentialSlot> {
    let present = match reader.u8()? {
        0 => false,
        1 => true,
        _ => return Err(NativeError::InvalidParameter),
    };
    if reader.bytes(3)? != [0_u8; 3] {
        return Err(NativeError::InvalidParameter);
    }
    let nonce = reader.array()?;
    let expected = KEY_BYTES
        .checked_add(suite.tag_bytes()?)
        .ok_or(NativeError::InvalidLength)?;
    let ciphertext_len = reader.length(expected)?;
    if (present && ciphertext_len != expected) || (!present && ciphertext_len != 0) {
        return Err(NativeError::InvalidLength);
    }
    let ciphertext = reader.bytes(ciphertext_len)?.to_vec();
    if !present && (nonce.iter().any(|byte| *byte != 0) || ciphertext.iter().any(|byte| *byte != 0))
    {
        return Err(NativeError::InvalidParameter);
    }
    let slot = CredentialSlot {
        present,
        nonce,
        ciphertext,
    };
    validate_slot(&slot, suite)?;
    Ok(slot)
}

fn validate_slot(slot: &CredentialSlot, suite: &CryptoSuite) -> NativeResult {
    let expected = KEY_BYTES
        .checked_add(suite.tag_bytes()?)
        .ok_or(NativeError::InvalidLength)?;
    let invalid_present = slot.present
        && (slot.ciphertext.len() != expected || slot.nonce.iter().all(|byte| *byte == 0));
    let invalid_empty =
        !slot.present && (!slot.ciphertext.is_empty() || slot.nonce.iter().any(|byte| *byte != 0));
    if invalid_present || invalid_empty {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn decode_view(reader: &mut Reader<'_>, suite: &CryptoSuite) -> NativeResult<EncryptedView> {
    let revision = reader.u64()?;
    let nonce = reader.array()?;
    let ciphertext_len = reader.length(MAX_SNAPSHOT_BYTES + suite.tag_bytes()?)?;
    if ciphertext_len < suite.tag_bytes()? {
        return Err(NativeError::InvalidLength);
    }
    Ok(EncryptedView {
        revision,
        nonce,
        ciphertext: reader.bytes(ciphertext_len)?.to_vec(),
    })
}

pub(crate) fn encode_snapshot(
    lineage: &Lineage,
    records: &[Record],
    suite: &CryptoSuite,
) -> NativeResult<Vec<u8>> {
    if records.len() > MAX_RECORDS {
        return Err(NativeError::CapacityExceeded);
    }
    let mut output = Vec::new();
    output.extend_from_slice(SNAPSHOT_MAGIC);
    encode_lineage(&mut output, lineage);
    for record in records {
        validate_record_for_suite(record, suite)?;
    }
    output.extend_from_slice(&encode_record_set(records)?);
    if output.len() > MAX_SNAPSHOT_BYTES {
        return Err(NativeError::CapacityExceeded);
    }
    Ok(output)
}

pub(crate) fn encode_record_set(records: &[Record]) -> NativeResult<Vec<u8>> {
    if records.len() > MAX_RECORDS {
        return Err(NativeError::CapacityExceeded);
    }
    let mut output = Vec::new();
    push_len(&mut output, records.len())?;
    for record in records {
        encode_record(&mut output, record)?;
        if output.len() > MAX_SNAPSHOT_BYTES {
            return Err(NativeError::CapacityExceeded);
        }
    }
    Ok(output)
}

fn encode_lineage(output: &mut Vec<u8>, lineage: &Lineage) {
    output.extend_from_slice(&lineage.view_id);
    push_u64(output, lineage.generation);
    push_u64(output, lineage.credential_generation);
    output.extend_from_slice(&lineage.commit_id);
    output.extend_from_slice(&lineage.parent_commit_id);
    output.extend_from_slice(&lineage.partition_root);
}

fn encode_record(output: &mut Vec<u8>, record: &Record) -> NativeResult {
    validate_record(record)?;
    output.extend_from_slice(&record.id);
    push_u64(output, record.revision);
    push_u64(output, record.created_at_unix_ms);
    push_u64(output, record.updated_at_unix_ms);
    push_text(output, &record.title)?;
    push_text(output, &record.username)?;
    push_text(output, &record.url)?;
    push_text(output, &record.hint)?;
    push_text(output, &record.notes)?;
    output.extend_from_slice(&record.password_nonce);
    push_len(output, record.password_ciphertext.len())?;
    output.extend_from_slice(&record.password_ciphertext);
    Ok(())
}

pub(crate) fn decode_snapshot(input: &[u8], suite: &CryptoSuite) -> NativeResult<Snapshot> {
    if input.len() > MAX_SNAPSHOT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let mut reader = Reader::new(input);
    reader.expect(SNAPSHOT_MAGIC)?;
    let lineage = Lineage {
        view_id: reader.array()?,
        generation: reader.u64()?,
        credential_generation: reader.u64()?,
        commit_id: reader.array()?,
        parent_commit_id: reader.array()?,
        partition_root: reader.array()?,
    };
    let count = reader.length(MAX_RECORDS)?;
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        records.push(decode_record(&mut reader, suite)?);
    }
    reader.finish()?;
    records.sort_by_key(|record| record.id);
    if records.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(Snapshot { lineage, records })
}

pub(crate) fn encode_lineage_output(
    vault_id: &[u8; VAULT_ID_BYTES],
    lineage: &Lineage,
    partition_length: usize,
) -> Vec<u8> {
    let mut output = Vec::with_capacity(160);
    output.extend_from_slice(LINEAGE_MAGIC);
    output.extend_from_slice(vault_id);
    encode_lineage(&mut output, lineage);
    output.extend_from_slice(&(partition_length as u64).to_le_bytes());
    output
}

fn decode_record(reader: &mut Reader<'_>, suite: &CryptoSuite) -> NativeResult<Record> {
    let record = Record {
        id: reader.array()?,
        revision: reader.u64()?,
        created_at_unix_ms: reader.u64()?,
        updated_at_unix_ms: reader.u64()?,
        title: reader.text(MAX_TITLE_BYTES)?,
        username: reader.text(MAX_USERNAME_BYTES)?,
        url: reader.text(MAX_URL_BYTES)?,
        hint: reader.text(MAX_HINT_BYTES)?,
        notes: reader.text(MAX_NOTES_BYTES)?,
        password_nonce: reader.array()?,
        password_ciphertext: {
            let length = reader.length(MAX_PASSWORD_BYTES + TAG_BYTES * MAX_SUITE_STAGES)?;
            if length < suite.tag_bytes()? {
                return Err(NativeError::InvalidLength);
            }
            reader.bytes(length)?.to_vec()
        },
    };
    validate_record(&record)?;
    validate_record_for_suite(&record, suite)?;
    Ok(record)
}

pub(crate) fn encode_index(records: &[Record]) -> NativeResult<Vec<u8>> {
    let mut output = Vec::new();
    output.extend_from_slice(INDEX_MAGIC);
    push_len(&mut output, records.len())?;
    for record in records {
        output.extend_from_slice(&record.id);
        push_u64(&mut output, record.revision);
        push_u64(&mut output, record.created_at_unix_ms);
        push_u64(&mut output, record.updated_at_unix_ms);
        push_text(&mut output, &record.title)?;
        push_text(&mut output, &record.username)?;
        push_text(&mut output, &record.url)?;
        push_text(&mut output, &record.hint)?;
        push_text(&mut output, &record.notes)?;
        if output.len() > MAX_SNAPSHOT_BYTES {
            return Err(NativeError::CapacityExceeded);
        }
    }
    Ok(output)
}

pub(crate) fn validate_record(record: &Record) -> NativeResult {
    if record.id.iter().all(|byte| *byte == 0)
        || record.revision == 0
        || record.created_at_unix_ms == 0
        || record.created_at_unix_ms > MAX_DART_DATETIME_UNIX_MS
        || record.updated_at_unix_ms > MAX_DART_DATETIME_UNIX_MS
        || record.updated_at_unix_ms < record.created_at_unix_ms
        || record.title.len() > MAX_TITLE_BYTES
        || record.username.len() > MAX_USERNAME_BYTES
        || record.url.len() > MAX_URL_BYTES
        || record.hint.len() > MAX_HINT_BYTES
        || record.notes.len() > MAX_NOTES_BYTES
        || record.password_ciphertext.len() < TAG_BYTES
        || record.password_ciphertext.len() > MAX_PASSWORD_BYTES + TAG_BYTES * MAX_SUITE_STAGES
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn validate_record_for_suite(record: &Record, suite: &CryptoSuite) -> NativeResult {
    let tag_bytes = suite.tag_bytes()?;
    if record.password_ciphertext.len() < tag_bytes
        || record.password_ciphertext.len() > MAX_PASSWORD_BYTES + tag_bytes
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn push_text(output: &mut Vec<u8>, value: &str) -> NativeResult {
    push_len(output, value.len())?;
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn push_len(output: &mut Vec<u8>, value: usize) -> NativeResult {
    push_u32(
        output,
        u32::try_from(value).map_err(|_| NativeError::InvalidLength)?,
    );
    Ok(())
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn bytes(&mut self, length: usize) -> NativeResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(NativeError::InvalidLength)?;
        let value = self
            .input
            .get(self.offset..end)
            .ok_or(NativeError::InvalidLength)?;
        self.offset = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> NativeResult<[u8; N]> {
        self.bytes(N)?
            .try_into()
            .map_err(|_| NativeError::InvalidLength)
    }

    fn u8(&mut self) -> NativeResult<u8> {
        self.bytes(1)?
            .first()
            .copied()
            .ok_or(NativeError::InvalidLength)
    }

    fn u32(&mut self) -> NativeResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> NativeResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn length(&mut self, maximum: usize) -> NativeResult<usize> {
        let value = self.u32()? as usize;
        if value > maximum {
            return Err(NativeError::InvalidLength);
        }
        Ok(value)
    }

    fn text(&mut self, maximum: usize) -> NativeResult<Zeroizing<String>> {
        let length = self.length(maximum)?;
        let bytes = self.bytes(length)?;
        let value = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
        Ok(Zeroizing::new(value.to_owned()))
    }

    fn expect(&mut self, expected: &[u8]) -> NativeResult {
        if self.bytes(expected.len())? != expected {
            return Err(NativeError::InvalidParameter);
        }
        Ok(())
    }

    fn finish(self) -> NativeResult {
        if self.offset != self.input.len() {
            return Err(NativeError::InvalidLength);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_snapshot_view_accepts_all_cascade_tags() {
        let suite = CryptoSuite::from_native_ids(&[
            crate::aead::AeadAlgorithm::Aes256Gcm as u32,
            crate::aead::AeadAlgorithm::XChaCha20Poly1305 as u32,
        ])
        .unwrap();
        let length = MAX_SNAPSHOT_BYTES + suite.tag_bytes().unwrap();
        let mut encoded = vec![0; 8 + NONCE_BYTES];
        push_len(&mut encoded, length).unwrap();
        encoded.resize(encoded.len() + length, 7);
        let mut reader = Reader::new(&encoded);
        assert_eq!(
            decode_view(&mut reader, &suite).unwrap().ciphertext.len(),
            length
        );
        reader.finish().unwrap();
        let offset = 8 + NONCE_BYTES;
        encoded[offset..offset + 4].copy_from_slice(&((length + 1) as u32).to_le_bytes());
        assert_eq!(
            decode_view(&mut Reader::new(&encoded), &suite).err(),
            Some(NativeError::InvalidLength)
        );
    }

    #[test]
    fn aggregate_record_size_reports_capacity_exceeded() {
        let record = Record {
            id: [1; RECORD_ID_BYTES],
            revision: 1,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            title: "entry".to_owned().into(),
            username: String::new().into(),
            url: String::new().into(),
            hint: String::new().into(),
            notes: "x".repeat(MAX_NOTES_BYTES).into(),
            password_nonce: [2; NONCE_BYTES],
            password_ciphertext: vec![3; TAG_BYTES],
        };
        let records = vec![record; MAX_SNAPSHOT_BYTES / MAX_NOTES_BYTES + 1];
        assert_eq!(
            encode_record_set(&records).err(),
            Some(NativeError::CapacityExceeded)
        );
    }

    #[test]
    fn wire_kdf_range_is_separate_from_current_device_policy() {
        let future = KdfParams {
            memory_kib: 512 * 1024,
            iterations: 21,
            parallelism: 8,
        };
        assert!(future.validate_for_wire().is_ok());
        assert_eq!(
            future.validate_for_device(),
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(
            KdfParams {
                memory_kib: 0,
                iterations: 1,
                parallelism: 1,
            }
            .validate_for_wire(),
            Err(NativeError::InvalidParameter)
        );
    }

    fn sample_slot(present: bool) -> CredentialSlot {
        CredentialSlot {
            present,
            nonce: if present {
                [3_u8; NONCE_BYTES]
            } else {
                [0_u8; NONCE_BYTES]
            },
            ciphertext: if present {
                vec![7_u8; KEY_BYTES + TAG_BYTES]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn container_round_trip_rejects_trailing_bytes_and_old_magic() {
        let container = Container {
            format_revision: CURRENT_FORMAT_REVISION,
            password_normalization: password_kdf::PasswordNormalization::Nfc,
            suite: CryptoSuite::from_native_ids(&[2]).unwrap(),
            vault_id: [1_u8; VAULT_ID_BYTES],
            salt: [2_u8; SALT_BYTES],
            kdf: KdfParams {
                memory_kib: 32,
                iterations: 2,
                parallelism: 1,
            },
            slots: [sample_slot(true), sample_slot(false)],
            views: [
                EncryptedView {
                    revision: 1,
                    nonce: [4_u8; NONCE_BYTES],
                    ciphertext: vec![5_u8; TAG_BYTES],
                },
                EncryptedView {
                    revision: 1,
                    nonce: [6_u8; NONCE_BYTES],
                    ciphertext: vec![7_u8; TAG_BYTES],
                },
            ],
        };
        let encoded = encode_container(&container).unwrap();
        assert_eq!(
            encode_container(&decode_container(&encoded).unwrap()).unwrap(),
            encoded
        );

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_container(&trailing).is_err());
        let mut old_magic = encoded;
        old_magic[..7].copy_from_slice(b"CVTVLT5");
        assert!(decode_container(&old_magic).is_err());

        let mut obsolete_revision = encode_container(&container).unwrap();
        obsolete_revision[9] = 0;
        assert_eq!(
            decode_container(&obsolete_revision).err(),
            Some(NativeError::InvalidParameter)
        );
    }

    #[test]
    fn record_revision_must_be_positive() {
        let record = Record {
            id: [1_u8; RECORD_ID_BYTES],
            revision: 0,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            title: "entry".to_owned().into(),
            username: String::new().into(),
            url: String::new().into(),
            hint: String::new().into(),
            notes: String::new().into(),
            password_nonce: [2_u8; NONCE_BYTES],
            password_ciphertext: vec![3_u8; TAG_BYTES],
        };

        assert_eq!(validate_record(&record), Err(NativeError::InvalidLength));

        let mut future = record;
        future.revision = 1;
        future.created_at_unix_ms = MAX_DART_DATETIME_UNIX_MS + 1;
        future.updated_at_unix_ms = future.created_at_unix_ms;
        assert_eq!(validate_record(&future), Err(NativeError::InvalidLength));
    }

    #[test]
    fn shared_record_format_allows_an_empty_authenticator_issuer() {
        let record = Record {
            id: [1_u8; RECORD_ID_BYTES],
            revision: 1,
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            title: String::new().into(),
            username: "account@example.test".to_owned().into(),
            url: String::new().into(),
            hint: String::new().into(),
            notes: String::new().into(),
            password_nonce: [2_u8; NONCE_BYTES],
            password_ciphertext: vec![3_u8; TAG_BYTES],
        };

        assert_eq!(validate_record(&record), Ok(()));
    }
}
