//! Native publication policy for ciphertext send records and recovery barriers.

use super::{SecureCommunicationError as Error, send_origin};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

type Result<T = ()> = std::result::Result<T, Error>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u32,
    records: Vec<Record>,
    #[serde(default)]
    history: Vec<Archived>,
    checksum: String,
}

// Only an authenticated accepted record may become a compact ownership claim.
// The five fields are logical id, attempt, transport, artifact and business id.
#[derive(Deserialize, PartialEq)]
struct Archived(String, String, String, String, Option<String>);

fn hex_digest(bytes: [u8; 32]) -> String {
    format!("{:x}", sha2::digest::Output::<Sha256>::from(bytes))
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    version: u32,
    logical_operation_id: String,
    attempt_id: String,
    attempt_number: u32,
    transport_operation_id: Option<String>,
    selection: String,
    explicit_user_choice: bool,
    capsule: String,
    capsule_digest: String,
    capsule_length: usize,
    status: String,
    updated_at: u64,
    public_carrier: Option<PublicCarrier>,
    receipt: Option<Receipt>,
    native_origin: Option<String>,
    attempts: Vec<Attempt>,
}

/// One bounded transport attempt in a logical send. Earlier attempts are
/// immutable history; only the record's own attempt may still transition.
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attempt {
    attempt_id: String,
    attempt_number: u32,
    transport_operation_id: Option<String>,
    selection: String,
    explicit_user_choice: bool,
    status: String,
    updated_at: u64,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Receipt {
    operation_id: String,
    transport: String,
    status: String,
    capsule_digest: String,
    capsule_length: usize,
}

/// Public location plus locally computed carrier fingerprint. `verified` is
/// true only when read-back confirmed the exact carrier; an unverified value is
/// a recovery hint attached to an unsettled attempt and never a receipt.
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PublicCarrier {
    uri: String,
    fingerprint: String,
    verified: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Artifact {
    version: u32,
    kind: String,
    generation: String,
    sender_role: u32,
    slot: u64,
    ciphertext: String,
}

pub(super) fn validate(bytes: &[u8]) -> Result {
    parse(bytes).map(|_| ())
}

pub(super) fn validate_replacement(previous: &[u8], next: &[u8]) -> Result {
    let previous = parse(previous)?;
    let next_bytes = next.len();
    let next = parse(next)?;
    // Keep enough space for binding and terminal receipts before bytes leave
    // the process. Enforce the same reserve at the native publication boundary.
    let reserve = next
        .records
        .iter()
        .filter(|record| record.status != "accepted")
        .count()
        * 8192;
    if next_bytes > 16 * 1024 * 1024 - reserve {
        return Err(Error::CapacityExceeded);
    }
    if !next.history.starts_with(&previous.history) {
        return Err(Error::Conflict);
    }
    let mut newly_archived = next.history[previous.history.len()..].iter();
    for old in &previous.records {
        if next
            .records
            .iter()
            .any(|r| r.logical_operation_id == old.logical_operation_id)
        {
            continue;
        }
        if old.status != "accepted" {
            return Err(Error::Conflict);
        }
        let claim = newly_archived.next().ok_or(Error::Conflict)?;
        let (artifact, business) = validate_record(old)?;
        if claim.0 != old.logical_operation_id
            || claim.1 != old.attempt_id
            || Some(&claim.2) != old.transport_operation_id.as_ref()
            || claim.3 != hex_digest(artifact)
            || claim.4 != business.map(|value| URL_SAFE.encode(value))
        {
            return Err(Error::Conflict);
        }
    }
    if newly_archived.next().is_some() {
        return Err(Error::Conflict);
    }
    let mut changes = 0;
    for record in &next.records {
        let old = previous
            .records
            .iter()
            .find(|old| old.logical_operation_id == record.logical_operation_id);
        if old == Some(record) {
            continue;
        }
        changes += 1;
        transition(old, record)?;
    }
    if changes != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn parse(bytes: &[u8]) -> Result<Catalog> {
    if bytes.is_empty() {
        return Ok(Catalog {
            version: 1,
            records: vec![],
            history: vec![],
            checksum: String::new(),
        });
    }
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::InvalidLength);
    }
    let catalog: Catalog = serde_json::from_slice(bytes).map_err(|_| Error::StorageCorrupt)?;
    if catalog.version != (if catalog.history.is_empty() { 1 } else { 2 })
        || catalog.records.iter().any(|r| r.version != 1)
    {
        return Err(Error::UnsupportedVersion);
    }
    if catalog.records.len() > 64
        || catalog.history.len() > 32768
        || catalog.checksum.len() != 64
        || !catalog.checksum.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::StorageCorrupt);
    }
    let mut ids = HashSet::new();
    let mut attempts = HashSet::new();
    let mut operations = HashSet::new();
    let mut artifacts = HashSet::new();
    let mut business = HashSet::new();
    for Archived(id, attempt, op, artifact, origin) in &catalog.history {
        if !safe_id(id)
            || !safe_id(attempt)
            || !safe_id(op)
            || artifact.len() != 64
            || !artifact
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || !ids.insert(id)
            || !attempts.insert(attempt)
            || !operations.insert(op)
            || !artifacts.insert(artifact.clone())
        {
            return Err(Error::Conflict);
        }
        if let Some(value) = origin {
            if decode(value, 80)?.len() != 80 || !business.insert(value.clone()) {
                return Err(Error::Conflict);
            }
        }
    }
    for record in &catalog.records {
        let (artifact, origin) = validate_record(record)?;
        if !ids.insert(&record.logical_operation_id)
            || !attempts.insert(&record.attempt_id)
            || !artifacts.insert(hex_digest(artifact))
            || origin.is_some_and(|id| !business.insert(URL_SAFE.encode(id)))
            || record
                .transport_operation_id
                .as_ref()
                .is_some_and(|id| !operations.insert(id))
        {
            return Err(Error::Conflict);
        }
    }
    Ok(catalog)
}

fn validate_record(record: &Record) -> Result<([u8; 32], Option<[u8; 80]>)> {
    if !safe_id(&record.logical_operation_id)
        || !safe_id(&record.attempt_id)
        || !(1..=1024).contains(&record.attempt_number)
        || record
            .transport_operation_id
            .as_ref()
            .is_some_and(|id| !safe_id(id))
        || record.updated_at > 8_640_000_000_000_000
        || !matches!(
            record.status.as_str(),
            "pending" | "failed" | "accepted" | "indeterminate"
        )
        || !transport(&record.selection, true)
        || !valid_attempts(record)
    {
        return Err(Error::InvalidParameter);
    }
    let capsule = decode(&record.capsule, 768 * 1024)?;
    if capsule.len() != record.capsule_length
        || URL_SAFE.encode(Sha256::digest(&capsule)) != record.capsule_digest
    {
        return Err(Error::AuthenticationFailed);
    }
    let artifact: Artifact =
        serde_json::from_slice(&capsule).map_err(|_| Error::InvalidParameter)?;
    let generation = decode(&artifact.generation, 16)?;
    let wire = decode(&artifact.ciphertext, 524416)?;
    if artifact.version != 1
        || generation.len() != 16
        || generation.iter().all(|b| *b == 0)
        || !matches!(artifact.sender_role, 1 | 2)
        || artifact.slot > i64::MAX as u64
    {
        return Err(Error::InvalidParameter);
    }
    let business = if matches!(artifact.kind.as_str(), "invitation" | "snapshot") {
        if record.native_origin.is_some()
            || (artifact.kind == "snapshot" && record.selection != "airGap")
        {
            return Err(Error::InvalidParameter);
        }
        validate_local_artifact(&artifact.kind, &generation, &wire)?;
        None
    } else {
        let origin = record
            .native_origin
            .as_ref()
            .ok_or(Error::AuthenticationFailed)?;
        let facts = send_origin::verify(&decode(origin, send_origin::ORIGIN_BYTES)?)?;
        if !facts.matches(
            &artifact.kind,
            &generation,
            artifact.sender_role,
            artifact.slot,
            &wire,
        ) {
            return Err(Error::AuthenticationFailed);
        }
        Some(facts.business_id())
    };
    validate_receipt(record)?;
    let canonical = serde_json::to_vec(&artifact).map_err(|_| Error::InvalidParameter)?;
    Ok((Sha256::digest(canonical).into(), business))
}

/// The attempt history is a complete, ordered chain (1..=n) whose last entry is
/// the record's own attempt. Earlier entries carry attempt identity and status
/// only; the record's own fields remain authoritative for the live attempt.
fn valid_attempts(record: &Record) -> bool {
    if record.attempts.is_empty() || record.attempts.len() > 1024 {
        return false;
    }
    for (index, attempt) in record.attempts.iter().enumerate() {
        if attempt.attempt_number != index as u32 + 1
            || !safe_id(&attempt.attempt_id)
            || attempt
                .transport_operation_id
                .as_ref()
                .is_some_and(|id| !safe_id(id))
            || attempt.updated_at > 8_640_000_000_000_000
            || !matches!(
                attempt.status.as_str(),
                "pending" | "failed" | "accepted" | "indeterminate"
            )
            || !transport(&attempt.selection, true)
        {
            return false;
        }
    }
    let last = record.attempts.last().expect("non-empty checked above");
    last.attempt_id == record.attempt_id
        && last.attempt_number == record.attempt_number
        && last.status == record.status
        && last.transport_operation_id == record.transport_operation_id
}

/// A replacement may only append one attempt or refine the record's own last
/// attempt. Earlier history and any attempt identity are immutable.
fn attempt_history_preserved(previous: &[Attempt], next: &[Attempt]) -> bool {
    if next.len() < previous.len() || next.len() > previous.len() + 1 {
        return false;
    }
    if next.len() == previous.len() + 1 {
        next[..previous.len()] == *previous
    } else {
        let preserved = previous.len().saturating_sub(1);
        next[..preserved] == previous[..preserved]
    }
}

fn validate_receipt(record: &Record) -> Result {
    if (record.status == "accepted") != record.receipt.is_some() {
        return Err(Error::InvalidState);
    }
    if let Some(carrier) = &record.public_carrier {
        // The reference must be a bounded anonymous HTTPS location and its
        // fingerprint a canonical 32-byte digest. A verified reference without
        // an accepted receipt would claim read-back succeeded while leaving the
        // send unsettled, so it is rejected outright.
        validate_public_carrier(carrier)?;
        if record.receipt.is_none() && carrier.verified {
            return Err(Error::InvalidState);
        }
    }
    let Some(receipt) = &record.receipt else {
        return Ok(());
    };
    if Some(&receipt.operation_id) != record.transport_operation_id.as_ref()
        || receipt.status != "transportAccepted"
        || !transport(&receipt.transport, false)
        || receipt.capsule_digest != record.capsule_digest
        || receipt.capsule_length != record.capsule_length
        || (record.selection != "automatic" && record.selection != receipt.transport)
        || (record.selection == "automatic"
            && matches!(receipt.transport.as_str(), "airGap" | "publicCarrier"))
    {
        return Err(Error::InvalidParameter);
    }
    if (receipt.transport == "publicCarrier")
        != record.public_carrier.as_ref().is_some_and(|c| c.verified)
    {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

fn validate_public_carrier(carrier: &PublicCarrier) -> Result {
    if carrier.fingerprint.len() != 44 {
        return Err(Error::InvalidParameter);
    }
    let fingerprint = decode(&carrier.fingerprint, 32)?;
    if fingerprint.len() != 32 || fingerprint.iter().all(|byte| *byte == 0) {
        return Err(Error::InvalidParameter);
    }
    let uri = carrier.uri.as_str();
    let host = uri.strip_prefix("https://").unwrap_or("");
    if uri.len() > 4096
        || host.is_empty()
        || host.starts_with('/')
        || uri.contains('@')
        || uri.contains('#')
        || !uri.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

fn transition(previous: Option<&Record>, next: &Record) -> Result {
    let Some(old) = previous else {
        return if next.status == "pending"
            && next.attempt_number == 1
            && next.transport_operation_id.is_none()
        {
            Ok(())
        } else {
            Err(Error::InvalidState)
        };
    };
    if old.capsule != next.capsule || old.native_origin != next.native_origin {
        return Err(Error::Conflict);
    }
    if !attempt_history_preserved(&old.attempts, &next.attempts) {
        return Err(Error::Conflict);
    }
    let binding = old.status == "pending"
        && next.status == "pending"
        && old.attempt_id == next.attempt_id
        && old.attempt_number == next.attempt_number
        && old.transport_operation_id.is_none()
        && next.transport_operation_id.is_some();
    if next.status == "pending" && !binding {
        if old.status != "failed"
            || next.attempt_id == old.attempt_id
            || next.attempt_number != old.attempt_number + 1
            || next.transport_operation_id.is_some()
        {
            return Err(Error::InvalidState);
        }
    } else if old.status != "pending"
        || old.attempt_id != next.attempt_id
        || old.attempt_number != next.attempt_number
        || old.selection != next.selection
        || old.explicit_user_choice != next.explicit_user_choice
        || (!binding && old.transport_operation_id != next.transport_operation_id)
    {
        return Err(Error::InvalidState);
    }
    Ok(())
}

fn decode(text: &str, maximum: usize) -> Result<Vec<u8>> {
    if text.is_empty() || text.len() > maximum.div_ceil(3) * 4 {
        return Err(Error::InvalidLength);
    }
    let bytes = URL_SAFE.decode(text).map_err(|_| Error::NonCanonical)?;
    if bytes.len() > maximum || URL_SAFE.encode(&bytes) != text {
        return Err(Error::NonCanonical);
    }
    Ok(bytes)
}

fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.chars().all(|c| {
            !matches!(c as u32,
            0..=0x1f | 0x7f..=0x9f | 0x061c | 0x200b..=0x200f |
            0x2028..=0x202e | 0x2066..=0x2069 | 0xfeff)
        })
}

// These formats are outside the command journal. Check their public framing
// so changing a business envelope's label cannot remove its origin requirement.
fn validate_local_artifact(kind: &str, generation: &[u8], wire: &[u8]) -> Result {
    let valid = match kind {
        "invitation" => {
            (wire.len() > 64
                && wire.len() <= super::limits::MAX_INVITATION_BYTES + 64
                && wire.starts_with(b"CVTINVX1"))
                || (wire.len() > 60
                    && wire.len() <= 128 * 1024
                    && wire.starts_with(b"CVTORI01")
                    && u32::from_be_bytes(wire[40..44].try_into().unwrap()) as usize
                        == wire.len() - 44)
        }
        "snapshot" => {
            wire.len() == 128
                && wire.starts_with(b"CVTDRT01\0\x01")
                && wire[10..16] == [0; 6]
                && wire[16..32] == *generation
                && (1..=6).contains(&wire[120])
                && wire[121..128] == [0; 7]
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidParameter)
    }
}

fn transport(value: &str, automatic: bool) -> bool {
    matches!(
        value,
        "lan" | "direct" | "ble" | "relay" | "mailbox" | "airGap" | "publicCarrier"
    ) || (automatic && value == "automatic")
}
