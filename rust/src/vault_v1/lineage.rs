use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};

use super::format::{
    self, CredentialSlot, DIGEST_BYTES, Lineage, Record, VAULT_ID_BYTES, VIEW_ID_BYTES,
};

const PARTITION_DOMAIN: &[u8] = b"CVT/Vault-v1/partition-root/v1";
const COMMIT_DOMAIN: &[u8] = b"CVT/Vault-v1/commit/v1";
const MAX_COUNTER: u64 = 0x1f_ffff_ffff_ffff;

pub(crate) fn initial(
    vault_id: &[u8; VAULT_ID_BYTES],
    view_id: [u8; VIEW_ID_BYTES],
    active_view: usize,
    slot: &CredentialSlot,
    records: &[Record],
) -> NativeResult<Lineage> {
    if view_id.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    let partition_root = partition_root(active_view, slot, records)?;
    let parent_commit_id = [0_u8; DIGEST_BYTES];
    let commit_id = commit_id(vault_id, &view_id, 1, 1, &parent_commit_id, &partition_root);
    Ok(Lineage {
        view_id,
        generation: 1,
        credential_generation: 1,
        commit_id,
        parent_commit_id,
        partition_root,
    })
}

pub(crate) fn advance(
    current: &Lineage,
    vault_id: &[u8; VAULT_ID_BYTES],
    active_view: usize,
    slot: &CredentialSlot,
    records: &[Record],
    data_changed: bool,
    credential_changed: bool,
) -> NativeResult<Lineage> {
    if !data_changed && !credential_changed {
        return Ok(current.clone());
    }
    validate(current, vault_id, active_view, slot, records, false)?;
    let generation = if data_changed {
        increment(current.generation)?
    } else {
        current.generation
    };
    let credential_generation = if credential_changed {
        increment(current.credential_generation)?
    } else {
        current.credential_generation
    };
    let partition_root = partition_root(active_view, slot, records)?;
    let parent_commit_id = current.commit_id;
    let commit_id = commit_id(
        vault_id,
        &current.view_id,
        generation,
        credential_generation,
        &parent_commit_id,
        &partition_root,
    );
    Ok(Lineage {
        view_id: current.view_id,
        generation,
        credential_generation,
        commit_id,
        parent_commit_id,
        partition_root,
    })
}

pub(crate) fn validate_authenticated(
    lineage: &Lineage,
    vault_id: &[u8; VAULT_ID_BYTES],
    active_view: usize,
    slot: &CredentialSlot,
    records: &[Record],
) -> NativeResult {
    validate(lineage, vault_id, active_view, slot, records, true)
}

fn validate(
    lineage: &Lineage,
    vault_id: &[u8; VAULT_ID_BYTES],
    active_view: usize,
    slot: &CredentialSlot,
    records: &[Record],
    verify_partition: bool,
) -> NativeResult {
    if lineage.view_id.iter().all(|byte| *byte == 0)
        || lineage.generation == 0
        || lineage.generation > MAX_COUNTER
        || lineage.credential_generation == 0
        || lineage.credential_generation > MAX_COUNTER
        || lineage.commit_id.iter().all(|byte| *byte == 0)
    {
        return Err(NativeError::InvalidParameter);
    }
    let is_origin = lineage.generation == 1 && lineage.credential_generation == 1;
    if is_origin != lineage.parent_commit_id.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    if verify_partition {
        let expected_root = partition_root(active_view, slot, records)?;
        if expected_root != lineage.partition_root {
            return Err(NativeError::AuthenticationFailed);
        }
    }
    let expected_commit = commit_id(
        vault_id,
        &lineage.view_id,
        lineage.generation,
        lineage.credential_generation,
        &lineage.parent_commit_id,
        &lineage.partition_root,
    );
    if expected_commit != lineage.commit_id {
        return Err(NativeError::AuthenticationFailed);
    }
    Ok(())
}

fn partition_root(
    active_view: usize,
    slot: &CredentialSlot,
    records: &[Record],
) -> NativeResult<[u8; DIGEST_BYTES]> {
    let view_index = u8::try_from(active_view).map_err(|_| NativeError::InvalidParameter)?;
    if view_index > 1 {
        return Err(NativeError::InvalidParameter);
    }
    let mut encoded_records = format::encode_record_set(records)?;
    let mut hash = Sha256::new();
    hash.update(PARTITION_DOMAIN);
    hash.update([view_index, u8::from(slot.present)]);
    hash.update(slot.nonce);
    hash.update(&slot.ciphertext);
    hash.update(&encoded_records);
    let output = hash.finalize().into();
    encoded_records.zeroize();
    Ok(output)
}

fn commit_id(
    vault_id: &[u8; VAULT_ID_BYTES],
    view_id: &[u8; VIEW_ID_BYTES],
    generation: u64,
    credential_generation: u64,
    parent_commit_id: &[u8; DIGEST_BYTES],
    partition_root: &[u8; DIGEST_BYTES],
) -> [u8; DIGEST_BYTES] {
    let mut hash = Sha256::new();
    hash.update(COMMIT_DOMAIN);
    hash.update(vault_id);
    hash.update(view_id);
    hash.update(generation.to_le_bytes());
    hash.update(credential_generation.to_le_bytes());
    hash.update(parent_commit_id);
    hash.update(partition_root);
    hash.finalize().into()
}

fn increment(value: u64) -> NativeResult<u64> {
    value
        .checked_add(1)
        .filter(|next| *next <= MAX_COUNTER)
        .ok_or(NativeError::InvalidLength)
}
