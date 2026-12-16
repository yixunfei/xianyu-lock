mod rotation;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use subtle::ConstantTimeEq;
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::otp;
use crate::protected_secret;
use crate::secure_memory::{MemoryProtection, SecureRegion};

use super::authenticator;
use super::authenticator_extended_v1;
use super::crypto;
use super::format::{
    self, Container, CredentialSlot, EncryptedView, KdfParams, Lineage, NONCE_BYTES,
    RECORD_ID_BYTES,
};
use super::import::{ImportApplyStats, ImportMapping};
use super::lineage;
use super::suite::CryptoSuite;

const MAX_SESSIONS: usize = 64;

pub(crate) struct OpenResult {
    pub(crate) session_handle: u64,
    pub(crate) view_index: u8,
    pub(crate) key_protection: MemoryProtection,
    pub(crate) workspace_protection: MemoryProtection,
}

struct VaultSession {
    state: Mutex<VaultState>,
}

struct VaultState {
    envelope: super::envelope::Envelope,
    sealed_cache: Option<Vec<u8>>,
    container: Container,
    active_view: usize,
    view_key: SecureRegion,
    lineage: Lineage,
    records: Vec<format::Record>,
    data_dirty: bool,
    credential_dirty: bool,
}

static SESSION_TABLE: OnceLock<Mutex<HandleTable<VaultSession>>> = OnceLock::new();

fn session_table() -> &'static Mutex<HandleTable<VaultSession>> {
    SESSION_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

pub(crate) fn create(
    primary_credential: u64,
    decoy_credential: u64,
    params: KdfParams,
    suite: CryptoSuite,
) -> NativeResult<OpenResult> {
    params.validate_for_device()?;
    let vault_id = crypto::random_array()?;
    let salt = crypto::random_array()?;
    let primary_view_key = crypto::random_key_region()?;
    let decoy_view_key = crypto::random_key_region()?;

    let normalization = crate::password_kdf::PasswordNormalization::Nfc;
    let (primary_root, mut workspace_protection) =
        crypto::derive_root(primary_credential, &salt, params, normalization)?;
    let primary_slot = crypto::encrypt_slot(
        &suite,
        &primary_root,
        &primary_view_key,
        &vault_id,
        &salt,
        params,
        0,
        format::CURRENT_FORMAT_REVISION,
        normalization,
    )?;
    let mut decoy_root_for_envelope = None;
    let decoy_slot = if decoy_credential == 0 {
        empty_slot()
    } else {
        let (decoy_root, decoy_workspace) =
            crypto::derive_root(decoy_credential, &salt, params, normalization)?;
        if primary_root.with_bytes(|a| decoy_root.with_bytes(|b| bool::from(a.ct_eq(b)))) {
            return Err(NativeError::InvalidParameter);
        }
        workspace_protection = crypto::weaker_protection(workspace_protection, decoy_workspace);
        let slot = crypto::encrypt_slot(
            &suite,
            &decoy_root,
            &decoy_view_key,
            &vault_id,
            &salt,
            params,
            1,
            format::CURRENT_FORMAT_REVISION,
            normalization,
        )?;
        decoy_root_for_envelope = Some(decoy_root);
        slot
    };

    let (primary_lineage, primary_view) =
        initial_view(&suite, &primary_view_key, &vault_id, 0, &primary_slot)?;
    let (_, decoy_view) = initial_view(&suite, &decoy_view_key, &vault_id, 1, &decoy_slot)?;
    let container = Container {
        format_revision: format::CURRENT_FORMAT_REVISION,
        password_normalization: crate::password_kdf::PasswordNormalization::Nfc,
        suite,
        vault_id,
        salt,
        kdf: params,
        slots: [primary_slot, decoy_slot],
        views: [primary_view, decoy_view],
    };
    let envelope = super::envelope::Envelope::new(
        &container,
        &primary_root,
        decoy_root_for_envelope.as_ref(),
    )?;
    let key_protection =
        crypto::weaker_protection(primary_view_key.protection(), envelope.protection());
    let state = VaultState {
        container,
        envelope,
        sealed_cache: None,
        active_view: 0,
        view_key: primary_view_key,
        lineage: primary_lineage,
        records: Vec::new(),
        data_dirty: false,
        credential_dirty: false,
    };
    let session_handle = insert_session(state)?;
    Ok(OpenResult {
        session_handle,
        view_index: 0,
        key_protection,
        workspace_protection,
    })
}

pub(crate) fn unlock(container_bytes: &[u8], credential: u64) -> NativeResult<OpenResult> {
    let (container, envelope, root, workspace_protection) =
        super::envelope::open(container_bytes, credential)?;
    let primary = crypto::decrypt_slot(
        &container.suite,
        &root,
        &container.slots[0],
        &container.vault_id,
        &container.salt,
        container.kdf,
        0,
        container.format_revision,
        container.password_normalization,
    );
    let decoy = crypto::decrypt_slot(
        &container.suite,
        &root,
        &container.slots[1],
        &container.vault_id,
        &container.salt,
        container.kdf,
        1,
        container.format_revision,
        container.password_normalization,
    );
    let (active_view, view_key) = match (primary, decoy) {
        (Ok(_), Ok(_)) => return Err(NativeError::AuthenticationFailed),
        (Ok(primary), Err(NativeError::AuthenticationFailed)) => (0, primary),
        (Err(NativeError::AuthenticationFailed), Ok(decoy)) => (1, decoy),
        (Err(error), Ok(_)) | (Ok(_), Err(error)) => return Err(error),
        (Err(primary_error), Err(decoy_error)) => {
            return Err(preferred_slot_failure(primary_error, decoy_error));
        }
    };
    let encrypted_view = &container.views[active_view];
    let mut snapshot = crypto::decrypt_view(
        &container.suite,
        &view_key,
        &container.vault_id,
        active_view,
        encrypted_view.revision,
        &encrypted_view.nonce,
        &encrypted_view.ciphertext,
    )?;
    let decoded = format::decode_snapshot(&snapshot, &container.suite);
    snapshot.zeroize();
    let decoded = decoded?;
    lineage::validate_authenticated(
        &decoded.lineage,
        &container.vault_id,
        active_view,
        &container.slots[active_view],
        &decoded.records,
    )?;
    let key_protection = crypto::weaker_protection(view_key.protection(), envelope.protection());
    let session_handle = insert_session(VaultState {
        envelope,
        sealed_cache: Some(container_bytes.to_vec()),
        container,
        active_view,
        view_key,
        lineage: decoded.lineage,
        records: decoded.records,
        data_dirty: false,
        credential_dirty: false,
    })?;
    Ok(OpenResult {
        session_handle,
        view_index: active_view as u8,
        key_protection,
        workspace_protection,
    })
}

pub(crate) fn index(handle: u64) -> NativeResult<Vec<u8>> {
    let session = get_session(handle)?;
    let state = super::lock_unpoisoned(&session.state);
    format::encode_index(&state.records)
}

pub(crate) fn authenticator_index(handle: u64) -> NativeResult<Vec<u8>> {
    let session = get_session(handle)?;
    let state = super::lock_unpoisoned(&session.state);
    authenticator::encode_index(&state.records)
}

pub(crate) fn authenticator_extended_v1_index(handle: u64) -> NativeResult<Vec<u8>> {
    let session = get_session(handle)?;
    let state = super::lock_unpoisoned(&session.state);
    authenticator_extended_v1::encode_index(&state.records)
}

pub(crate) fn authenticator_extended_v1_code(
    handle: u64,
    id: &[u8; RECORD_ID_BYTES],
    counter: u64,
) -> NativeResult<Zeroizing<Vec<u8>>> {
    let session = get_session(handle)?;
    let state = super::lock_unpoisoned(&session.state);
    let index = state
        .records
        .binary_search_by_key(id, |record| record.id)
        .map_err(|_| NativeError::InvalidParameter)?;
    let record = &state.records[index];
    let account = authenticator_extended_v1::parse_account(record)?;
    let (seed_handle, _) = crypto::decrypt_record_password(
        &state.container.suite,
        &state.view_key,
        &state.container.vault_id,
        &record.id,
        record.revision,
        &record.password_nonce,
        &record.password_ciphertext,
    )?;
    let code_handle = otp::calculate_base32_credential(
        seed_handle,
        account.algorithm_id,
        counter,
        account.digits,
    );
    let result = match code_handle {
        Ok((handle, _)) => {
            let result = protected_secret::with_credential_bytes(handle, |bytes| {
                if !(6..=8).contains(&bytes.len()) {
                    return Err(NativeError::InvalidLength);
                }
                Ok(Zeroizing::new(bytes.to_vec()))
            });
            let _ = protected_secret::destroy(handle);
            result
        }
        Err(error) => Err(error),
    };
    let _ = protected_secret::destroy(seed_handle);
    result
}

pub(crate) struct UpsertRecord {
    pub(crate) id: Option<[u8; RECORD_ID_BYTES]>,
    pub(crate) title_handle: u64,
    pub(crate) username_handle: u64,
    pub(crate) url_handle: u64,
    pub(crate) hint_handle: u64,
    pub(crate) notes_handle: u64,
    pub(crate) password_handle: u64,
}

pub(crate) fn upsert(handle: u64, request: UpsertRecord) -> NativeResult<[u8; RECORD_ID_BYTES]> {
    let details = RecordDetails {
        title: detail_from_handle(request.title_handle, format::MAX_TITLE_BYTES)?,
        username: detail_from_handle(request.username_handle, format::MAX_USERNAME_BYTES)?,
        url: detail_from_handle(request.url_handle, format::MAX_URL_BYTES)?,
        hint: detail_from_handle(request.hint_handle, format::MAX_HINT_BYTES)?,
        notes: detail_from_handle(request.notes_handle, format::MAX_NOTES_BYTES)?,
    };
    upsert_details(handle, request.id, details, request.password_handle)
}

pub(crate) fn apply_import_plan(
    handle: u64,
    import_plan_handle: u64,
    mapping: ImportMapping,
) -> NativeResult<ImportApplyStats> {
    let session = get_session(handle)?;
    let mut state = super::lock_unpoisoned(&session.state);
    let existing_count = state.records.len();
    let mut next_records = state.records.clone();
    let now = current_unix_millis()?;
    let mut duplicate_count = 0_usize;
    let stats = super::import::with_plan(import_plan_handle, |plan| {
        plan.scan(mapping, |row| {
            if is_duplicate_import(&next_records, &row.username, &row.url) {
                duplicate_count += 1;
                return Ok(());
            }
            if next_records.len() >= format::MAX_RECORDS {
                return Err(NativeError::CapacityExceeded);
            }
            let id = unique_record_id(&next_records)?;
            let password = credential_from_import_bytes(row.password)?;
            let encrypted = crypto::encrypt_record_password(
                &state.container.suite,
                &state.view_key,
                &state.container.vault_id,
                &id,
                1,
                password,
            );
            let _ = protected_secret::destroy(password);
            let (password_nonce, password_ciphertext) = encrypted?;
            let record = format::Record {
                id,
                revision: 1,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                title: row.title,
                username: row.username,
                url: row.url,
                hint: row.hint,
                notes: row.notes,
                password_nonce,
                password_ciphertext,
            };
            let position = next_records
                .binary_search_by_key(&id, |record| record.id)
                .unwrap_err();
            next_records.insert(position, record);
            Ok(())
        })
    })?;
    let imported = next_records.len() - existing_count;
    let result = ImportApplyStats {
        imported,
        duplicates: duplicate_count,
        invalid: stats.invalid,
    };
    if imported == 0 {
        return Ok(result);
    }
    let mut encoded_candidate =
        format::encode_snapshot(&state.lineage, &next_records, &state.container.suite)?;
    encoded_candidate.zeroize();
    state.records = next_records;
    state.data_dirty = true;
    Ok(result)
}

pub(crate) fn upsert_authenticator(
    handle: u64,
    id: Option<[u8; RECORD_ID_BYTES]>,
    request: authenticator::UpsertAccount,
) -> NativeResult<[u8; RECORD_ID_BYTES]> {
    let password_handle = request.secret_handle;
    let details = authenticator::record_details(request)?;
    upsert_details(handle, id, details, password_handle)
}

pub(crate) fn upsert_authenticator_extended_v1(
    handle: u64,
    id: Option<[u8; RECORD_ID_BYTES]>,
    request: authenticator_extended_v1::UpsertAccount,
) -> NativeResult<[u8; RECORD_ID_BYTES]> {
    let password_handle = request.secret_handle;
    let details = authenticator_extended_v1::record_details(request)?;
    upsert_details(handle, id, details, password_handle)
}

pub(super) struct RecordDetails {
    pub(super) title: Zeroizing<String>,
    pub(super) username: Zeroizing<String>,
    pub(super) url: Zeroizing<String>,
    pub(super) hint: Zeroizing<String>,
    pub(super) notes: Zeroizing<String>,
}

fn upsert_details(
    handle: u64,
    requested_id: Option<[u8; RECORD_ID_BYTES]>,
    details: RecordDetails,
    password_handle: u64,
) -> NativeResult<[u8; RECORD_ID_BYTES]> {
    let session = get_session(handle)?;
    let mut state = super::lock_unpoisoned(&session.state);
    let id = match requested_id {
        Some(id) if id.iter().any(|byte| *byte != 0) => id,
        Some(_) => return Err(NativeError::InvalidParameter),
        None => unique_record_id(&state.records)?,
    };
    let position = state.records.binary_search_by_key(&id, |record| record.id);
    let now = current_unix_millis()?;
    let (revision, created_at_unix_ms, updated_at_unix_ms) = match position {
        Ok(index) => {
            let previous = &state.records[index];
            let revision = previous
                .revision
                .checked_add(1)
                .ok_or(NativeError::InvalidLength)?;
            let minimum_update = previous
                .updated_at_unix_ms
                .checked_add(1)
                .ok_or(NativeError::InvalidLength)?;
            (
                revision,
                previous.created_at_unix_ms,
                now.max(minimum_update),
            )
        }
        Err(_) => (1, now, now),
    };
    let (password_nonce, password_ciphertext) = crypto::encrypt_record_password(
        &state.container.suite,
        &state.view_key,
        &state.container.vault_id,
        &id,
        revision,
        password_handle,
    )?;
    let record = format::Record {
        id,
        revision,
        created_at_unix_ms,
        updated_at_unix_ms,
        title: details.title,
        username: details.username,
        url: details.url,
        hint: details.hint,
        notes: details.notes,
        password_nonce,
        password_ciphertext,
    };
    let mut next_records = state.records.clone();
    match position {
        Ok(index) => next_records[index] = record,
        Err(index) => {
            if next_records.len() >= format::MAX_RECORDS {
                return Err(NativeError::CapacityExceeded);
            }
            next_records.insert(index, record);
        }
    }
    let mut encoded_candidate =
        format::encode_snapshot(&state.lineage, &next_records, &state.container.suite)?;
    encoded_candidate.zeroize();
    state.records = next_records;
    state.data_dirty = true;
    Ok(id)
}

pub(crate) fn remove(handle: u64, id: &[u8; RECORD_ID_BYTES]) -> NativeResult {
    let session = get_session(handle)?;
    let mut state = super::lock_unpoisoned(&session.state);
    let index = state
        .records
        .binary_search_by_key(id, |record| record.id)
        .map_err(|_| NativeError::InvalidParameter)?;
    state.records.remove(index);
    state.data_dirty = true;
    Ok(())
}

pub(crate) enum RecordField {
    Title,
    Username,
    Url,
    Hint,
    Notes,
    Secret,
}

pub(crate) fn reveal_field(
    handle: u64,
    id: &[u8; RECORD_ID_BYTES],
    field: RecordField,
) -> NativeResult<(u64, MemoryProtection)> {
    let session = get_session(handle)?;
    let state = super::lock_unpoisoned(&session.state);
    let index = state
        .records
        .binary_search_by_key(id, |record| record.id)
        .map_err(|_| NativeError::InvalidParameter)?;
    let record = &state.records[index];
    match field {
        RecordField::Title => credential_from_detail(&record.title),
        RecordField::Username => credential_from_detail(&record.username),
        RecordField::Url => credential_from_detail(&record.url),
        RecordField::Hint => credential_from_detail(&record.hint),
        RecordField::Notes => credential_from_detail(&record.notes),
        RecordField::Secret => crypto::decrypt_record_password(
            &state.container.suite,
            &state.view_key,
            &state.container.vault_id,
            &record.id,
            record.revision,
            &record.password_nonce,
            &record.password_ciphertext,
        ),
    }
}

pub(super) fn detail_from_handle(handle: u64, maximum: usize) -> NativeResult<Zeroizing<String>> {
    if handle == 0 {
        return Ok(Zeroizing::new(String::new()));
    }
    protected_secret::with_credential_bytes(handle, |bytes| {
        if bytes.len() > maximum {
            return Err(NativeError::InvalidLength);
        }
        let value = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
        Ok(Zeroizing::new(value.to_owned()))
    })
}

fn credential_from_detail(detail: &str) -> NativeResult<(u64, MemoryProtection)> {
    let mut region = SecureRegion::allocate(detail.len().max(1))?;
    region.replace(detail.as_bytes())?;
    protected_secret::insert_credential_region(region)
}

fn credential_from_import_bytes(bytes: &[u8]) -> NativeResult<u64> {
    let mut region = SecureRegion::allocate(bytes.len().max(1))?;
    region.replace(bytes)?;
    let (handle, _) = protected_secret::insert_credential_region(region)?;
    Ok(handle)
}

fn is_duplicate_import(records: &[format::Record], username: &str, url: &str) -> bool {
    let normalized_username = username.trim();
    let normalized_url = normalize_import_url(url);
    if normalized_username.is_empty() && normalized_url.is_empty() {
        return false;
    }
    records.iter().any(|record| {
        record
            .username
            .trim()
            .eq_ignore_ascii_case(normalized_username)
            && normalize_import_url(&record.url) == normalized_url
    })
}

fn normalize_import_url(value: &str) -> String {
    let trimmed = value.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let bytes = without_query.as_bytes();
    let scheme_length = if bytes
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        8
    } else if bytes
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        7
    } else {
        0
    };
    let without_scheme = &without_query[scheme_length..];
    without_scheme.trim_end_matches('/').to_ascii_lowercase()
}

pub(crate) fn serialize(handle: u64) -> NativeResult<Vec<u8>> {
    let session = get_session(handle)?;
    let mut state = super::lock_unpoisoned(&session.state);
    if state.data_dirty || state.credential_dirty {
        refresh_active_view(&mut state)?;
    }
    if state.sealed_cache.is_none() {
        state.sealed_cache = Some(state.envelope.seal(&state.container)?);
    }
    Ok(state.sealed_cache.as_ref().unwrap().clone())
}

pub(crate) fn rewrap(handle: u64, credential: u64) -> NativeResult<MemoryProtection> {
    let session = get_session(handle)?;
    let mut state = super::lock_unpoisoned(&session.state);
    let (root, workspace_protection) = crypto::derive_root(
        credential,
        &state.container.salt,
        state.container.kdf,
        state.container.password_normalization,
    )?;
    let container = &state.container;
    let other = 1 - state.active_view;
    match crypto::decrypt_slot(
        &container.suite,
        &root,
        &container.slots[other],
        &container.vault_id,
        &container.salt,
        container.kdf,
        other,
        container.format_revision,
        container.password_normalization,
    ) {
        Ok(_) => return Err(NativeError::InvalidParameter),
        Err(NativeError::AuthenticationFailed) => {}
        Err(error) => return Err(error),
    }
    rotation::rotate(&mut state, &root)?;
    Ok(workspace_protection)
}

pub(crate) fn lineage(handle: u64) -> NativeResult<Vec<u8>> {
    let session = get_session(handle)?;
    let mut state = super::lock_unpoisoned(&session.state);
    if state.data_dirty || state.credential_dirty {
        refresh_active_view(&mut state)?;
    }
    Ok(format::encode_lineage_output(
        &state.container.vault_id,
        &state.lineage,
        state.container.views[state.active_view].ciphertext.len(),
    ))
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    super::lock_unpoisoned(session_table()).destroy(handle)
}

fn refresh_active_view(state: &mut VaultState) -> NativeResult {
    state.sealed_cache = None;
    let next_lineage = lineage::advance(
        &state.lineage,
        &state.container.vault_id,
        state.active_view,
        &state.container.slots[state.active_view],
        &state.records,
        state.data_dirty,
        state.credential_dirty,
    )?;
    let mut snapshot =
        format::encode_snapshot(&next_lineage, &state.records, &state.container.suite)?;
    let revision = state.container.views[state.active_view]
        .revision
        .checked_add(1)
        .ok_or(NativeError::InvalidLength)?;
    let encrypted = crypto::encrypt_view(
        &state.container.suite,
        &state.view_key,
        &state.container.vault_id,
        state.active_view,
        revision,
        &snapshot,
    );
    snapshot.zeroize();
    let (nonce, ciphertext) = encrypted?;
    state.container.views[state.active_view] = EncryptedView {
        revision,
        nonce,
        ciphertext,
    };
    state.lineage = next_lineage;
    state.data_dirty = false;
    state.credential_dirty = false;
    Ok(())
}

fn initial_view(
    suite: &CryptoSuite,
    key: &SecureRegion,
    vault_id: &[u8; format::VAULT_ID_BYTES],
    index: usize,
    slot: &CredentialSlot,
) -> NativeResult<(Lineage, EncryptedView)> {
    let lineage = lineage::initial(vault_id, crypto::random_array()?, index, slot, &[])?;
    let snapshot = Zeroizing::new(format::encode_snapshot(&lineage, &[], suite)?);
    let view = encrypt_empty_view(suite, key, vault_id, index, &snapshot)?;
    Ok((lineage, view))
}

fn encrypt_empty_view(
    suite: &CryptoSuite,
    key: &SecureRegion,
    vault_id: &[u8; format::VAULT_ID_BYTES],
    index: usize,
    snapshot: &[u8],
) -> NativeResult<EncryptedView> {
    let revision = 1;
    let (nonce, ciphertext) =
        crypto::encrypt_view(suite, key, vault_id, index, revision, snapshot)?;
    Ok(EncryptedView {
        revision,
        nonce,
        ciphertext,
    })
}

fn empty_slot() -> CredentialSlot {
    CredentialSlot {
        present: false,
        nonce: [0_u8; NONCE_BYTES],
        ciphertext: Vec::new(),
    }
}

fn preferred_slot_failure(primary: NativeError, decoy: NativeError) -> NativeError {
    if primary != NativeError::AuthenticationFailed {
        return primary;
    }
    if decoy != NativeError::AuthenticationFailed {
        return decoy;
    }
    NativeError::AuthenticationFailed
}

fn unique_record_id(records: &[format::Record]) -> NativeResult<[u8; RECORD_ID_BYTES]> {
    for _ in 0..16 {
        let candidate = crypto::random_array()?;
        if candidate.iter().any(|byte| *byte != 0)
            && records
                .binary_search_by_key(&candidate, |record| record.id)
                .is_err()
        {
            return Ok(candidate);
        }
    }
    Err(NativeError::CryptoFailure)
}

fn current_unix_millis() -> NativeResult<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| NativeError::InvalidLength)
}

fn insert_session(state: VaultState) -> NativeResult<u64> {
    super::lock_unpoisoned(session_table()).insert(Arc::new(VaultSession {
        state: Mutex::new(state),
    }))
}

fn get_session(handle: u64) -> NativeResult<Arc<VaultSession>> {
    super::lock_unpoisoned(session_table()).get(handle)
}

#[cfg(test)]
mod tests;
