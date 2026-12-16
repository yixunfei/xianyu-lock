//! Inbox state transitions retain terminal fingerprints and prohibit replay.

use super::SecureCommunicationError as Error;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

type Result<T = ()> = std::result::Result<T, Error>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Catalog {
    version: u32,
    replay_floor: i64,
    archive_high_slot: i64,
    records: Vec<Record>,
    archived: Vec<String>,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    slot: u64,
    status: String,
    #[serde(deserialize_with = "Option::deserialize")]
    capsule: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    command: Option<Command>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Command {
    id: String,
    admission_id: String,
    identity_hash: String,
    generation: String,
    wire_digest: String,
    role: u32,
    operation: u32,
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
    let old = parse(previous)?;
    let next = parse(next)?;
    let old_records: HashMap<_, _> = old.records.iter().map(|r| (&r.id, r)).collect();
    let next_records: HashMap<_, _> = next.records.iter().map(|r| (&r.id, r)).collect();
    let old_archive: HashSet<_> = old.archived.iter().collect();
    let compacted = validate_retention(&old, &next)?;
    let mut changes = 0;
    for record in &old.records {
        let Some(replacement) = next_records.get(&record.id) else {
            continue;
        };
        if *replacement == record {
            continue;
        }
        changes += 1;
        let valid = match (record.status.as_str(), replacement.status.as_str()) {
            ("pending", "processing") => record.capsule == replacement.capsule,
            ("pending" | "processing", "discarded") | ("processing", "completed") => {
                record.command == replacement.command
            }
            _ => false,
        };
        if !valid || record.slot != replacement.slot {
            return Err(Error::InvalidState);
        }
    }
    for record in &next.records {
        if old_records.contains_key(&record.id) {
            continue;
        }
        changes += 1;
        if record.status != "pending"
            || old.records.iter().any(active)
            || old_archive.contains(&record.id)
            || record.slot as i64 <= next.replay_floor
            || record.slot > current_slot()?
        {
            return Err(Error::InvalidState);
        }
    }
    if changes > 1 || (changes == 0 && compacted == 0) {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn current_slot() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() / 60)
        .map_err(|_| Error::InvalidState)
}

/// Match product compaction exactly: a full archive may be retired only when
/// its highest slot becomes a permanent rejection floor. No arbitrary eviction.
fn validate_retention(old: &Catalog, next: &Catalog) -> Result<usize> {
    let retained: HashSet<_> = next.records.iter().map(|record| &record.id).collect();
    let mut archive: HashSet<_> = old.archived.iter().collect();
    let mut high = old.archive_high_slot;
    let mut compacted = 0;
    for record in &old.records {
        if !retained.contains(&record.id) {
            if active(record) {
                return Err(Error::Conflict);
            }
            archive.insert(&record.id);
            high = high.max(record.slot as i64);
            compacted += 1;
        }
    }
    let remaining = old.records.len() - compacted;
    let added = next
        .records
        .iter()
        .any(|record| !old.records.iter().any(|previous| previous.id == record.id));
    let mut floor = old.replay_floor;
    if next.replay_floor != floor {
        if !added || remaining + archive.len() < 4096 || high <= floor {
            return Err(Error::Conflict);
        }
        floor = high;
        archive.clear();
    }
    if next.replay_floor != floor
        || next.archive_high_slot != high
        || archive != next.archived.iter().collect()
    {
        return Err(Error::Conflict);
    }
    Ok(compacted)
}

fn active(record: &Record) -> bool {
    matches!(record.status.as_str(), "pending" | "processing")
}

fn parse(bytes: &[u8]) -> Result<Catalog> {
    if bytes.is_empty() {
        return Ok(Catalog {
            version: 1,
            replay_floor: -1,
            archive_high_slot: -1,
            records: Vec::new(),
            archived: Vec::new(),
        });
    }
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::InvalidLength);
    }
    let catalog: Catalog = serde_json::from_slice(bytes).map_err(|_| Error::StorageCorrupt)?;
    if catalog.version != 1 {
        return Err(Error::UnsupportedVersion);
    }
    if catalog.replay_floor < -1
        || catalog.archive_high_slot < catalog.replay_floor
        || (!catalog.archived.is_empty() && catalog.archive_high_slot < 0)
    {
        return Err(Error::InvalidParameter);
    }
    if catalog.records.len() > 64
        || catalog.records.len() + catalog.archived.len() > 4096
        || catalog.records.iter().filter(|r| active(r)).count() > 1
    {
        return Err(Error::InvalidLength);
    }
    let mut ids = HashSet::new();
    for id in &catalog.archived {
        if decode(id, 32)?.len() != 32 || !ids.insert(id) {
            return Err(Error::Conflict);
        }
    }
    for record in &catalog.records {
        if record.slot > i64::MAX as u64
            || decode(&record.id, 32)?.len() != 32
            || !ids.insert(&record.id)
        {
            return Err(Error::Conflict);
        }
        if active(record) {
            let capsule = decode(
                record.capsule.as_ref().ok_or(Error::InvalidState)?,
                768 * 1024,
            )?;
            let artifact = parse_artifact(&capsule)?;
            if artifact.slot != record.slot {
                return Err(Error::AuthenticationFailed);
            }
            let canonical = serde_json::to_vec(&artifact).map_err(|_| Error::InvalidParameter)?;
            if URL_SAFE.encode(Sha256::digest(canonical)) != record.id {
                return Err(Error::AuthenticationFailed);
            }
            validate_binding(record, &artifact)?;
        } else if !matches!(record.status.as_str(), "completed" | "discarded")
            || record.capsule.is_some()
        {
            return Err(Error::InvalidState);
        }
        if let Some(command) = &record.command {
            validate_command(command)?;
        }
    }
    Ok(catalog)
}

fn parse_artifact(capsule: &[u8]) -> Result<Artifact> {
    let artifact: Artifact =
        serde_json::from_slice(capsule).map_err(|_| Error::InvalidParameter)?;
    let generation = decode(&artifact.generation, 16)?;
    let wire = decode(&artifact.ciphertext, 524416)?;
    if artifact.version != 1
        || generation.len() != 16
        || generation.iter().all(|b| *b == 0)
        || !matches!(artifact.sender_role, 1 | 2)
        || artifact.slot > i64::MAX as u64
        || wire.is_empty()
        || !matches!(
            artifact.kind.as_str(),
            "invitation"
                | "bootstrap"
                | "bootstrapAck"
                | "message"
                | "commit"
                | "commitAck"
                | "updateRequest"
        )
    {
        return Err(Error::InvalidParameter);
    }
    Ok(artifact)
}

fn validate_command(command: &Command) -> Result {
    for (value, length) in [
        (&command.id, 16),
        (&command.admission_id, 16),
        (&command.identity_hash, 32),
        (&command.generation, 16),
        (&command.wire_digest, 32),
    ] {
        let bytes = decode(value, length)?;
        if bytes.len() != length || bytes.iter().all(|b| *b == 0) {
            return Err(Error::InvalidParameter);
        }
    }
    if !matches!(command.role, 1 | 2) || !matches!(command.operation, 3 | 4 | 6 | 8 | 9 | 17) {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

fn validate_binding(record: &Record, artifact: &Artifact) -> Result {
    if record.status == "pending" || artifact.kind == "invitation" {
        return if record.command.is_none() {
            Ok(())
        } else {
            Err(Error::InvalidState)
        };
    }
    let command = record.command.as_ref().ok_or(Error::InvalidState)?;
    let operation = match artifact.kind.as_str() {
        "bootstrap" => 3,
        "bootstrapAck" => 4,
        "message" => 6,
        "commit" => 8,
        "commitAck" => 9,
        "updateRequest" => 17,
        _ => return Err(Error::InvalidState),
    };
    if command.operation != operation
        || command.role == artifact.sender_role
        || command.generation != artifact.generation
        || command.wire_digest
            != URL_SAFE.encode(Sha256::digest(decode(&artifact.ciphertext, 524416)?))
    {
        return Err(Error::AuthenticationFailed);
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

#[cfg(test)]
#[path = "inbox_catalog_policy_tests.rs"]
mod tests;
