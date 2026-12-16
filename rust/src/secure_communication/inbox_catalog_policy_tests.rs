use super::*;
use serde_json::{Value, json};

fn artifact(kind: &str, byte: u8) -> Vec<u8> {
    serde_json::to_vec(&Artifact {
        version: 1,
        kind: kind.into(),
        generation: URL_SAFE.encode([7; 16]),
        sender_role: 1,
        slot: 12,
        ciphertext: URL_SAFE.encode([byte; 4]),
    })
    .unwrap()
}

fn record(byte: u8) -> Value {
    let bytes = artifact("message", byte);
    json!({"id": fingerprint(&bytes).unwrap(), "slot": 12, "status": "pending", "capsule": URL_SAFE.encode(bytes), "command": null})
}

fn fingerprint(bytes: &[u8]) -> Result<String> {
    Ok(URL_SAFE.encode(Sha256::digest(
        serde_json::to_vec(&parse_artifact(bytes)?).unwrap(),
    )))
}

fn command(byte: u8) -> Value {
    json!({"id": URL_SAFE.encode([3;16]), "admissionId": URL_SAFE.encode([4;16]),
        "identityHash": URL_SAFE.encode([5;32]), "generation": URL_SAFE.encode([7;16]),
        "wireDigest": URL_SAFE.encode(Sha256::digest([byte;4])), "role": 2, "operation": 6})
}

fn catalog(records: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"version": 1, "replayFloor": -1, "archiveHighSlot": -1, "records": records, "archived": []})).unwrap()
}

#[test]
fn inbox_catalog_requires_persisted_processing_and_irreversible_terminal_states() {
    let pending = record(1);
    let mut processing = pending.clone();
    processing["status"] = json!("processing");
    processing["command"] = command(1);
    let mut completed = processing.clone();
    completed["status"] = json!("completed");
    completed["capsule"] = Value::Null;
    let p = catalog(vec![pending.clone()]);
    let b = catalog(vec![processing.clone()]);
    let c = catalog(vec![completed.clone()]);
    assert!(validate_replacement(&[], &p).is_ok());
    assert!(validate_replacement(&[], &b).is_err());
    assert!(validate_replacement(&p, &c).is_err());
    assert!(validate_replacement(&p, &b).is_ok());
    assert!(validate_replacement(&b, &p).is_err());
    assert!(validate_replacement(&b, &c).is_ok());
    assert!(validate_replacement(&c, &p).is_err());
    assert!(validate_replacement(&c, &catalog(vec![])).is_err());
    assert!(validate_replacement(&c, &catalog(vec![completed, record(2)])).is_ok());
}

#[test]
fn inbox_catalog_discard_erases_payload_without_removing_replay_fingerprint() {
    let pending = record(1);
    let mut discarded = pending.clone();
    discarded["status"] = json!("discarded");
    assert!(validate(&catalog(vec![discarded.clone()])).is_err());
    discarded["capsule"] = Value::Null;
    let before = catalog(vec![pending.clone()]);
    let after = catalog(vec![discarded.clone()]);
    assert!(validate_replacement(&before, &after).is_ok());
    assert!(validate_replacement(&after, &before).is_err());
    assert!(validate(&catalog(vec![discarded, pending])).is_err());
}

#[test]
fn inbox_catalog_rejects_snapshots_malformed_framing_and_forged_fingerprints() {
    assert!(fingerprint(&artifact("snapshot", 1)).is_err());
    let mut forged = record(1);
    forged["capsule"] = json!(URL_SAFE.encode(artifact("message", 2)));
    assert!(validate(&catalog(vec![forged])).is_err());
    let duplicate = b"{\"version\":1,\"version\":1,\"records\":[]}";
    assert!(validate(duplicate).is_err());
    let mut unknown = record(1);
    unknown["state"] = json!("pending");
    assert!(validate(&catalog(vec![unknown])).is_err());
}

#[test]
fn inbox_catalog_canonical_identity_preserves_exact_processing_bytes() {
    let original = artifact("message", 1);
    let value: Value = serde_json::from_slice(&original).unwrap();
    let reordered = serde_json::to_vec_pretty(&value).unwrap();
    assert_eq!(fingerprint(&original), fingerprint(&reordered));
    let pending = record(1);
    let mut changed = pending.clone();
    changed["status"] = json!("processing");
    changed["command"] = command(1);
    changed["capsule"] = json!(URL_SAFE.encode(reordered));
    assert!(validate_replacement(&catalog(vec![pending]), &catalog(vec![changed])).is_err());
}

#[test]
fn inbox_catalog_bounds_capacity_and_only_one_unresolved_object() {
    assert!(validate(&catalog(vec![record(1), record(2)])).is_err());
    let terminal: Vec<_> = (0..64)
        .map(|b| {
            let mut r = record(b);
            r["status"] = json!("discarded");
            r["capsule"] = Value::Null;
            r
        })
        .collect();
    assert!(validate(&catalog(terminal.clone())).is_ok());
    let mut full = terminal;
    full.push(record(65));
    assert!(validate(&catalog(full)).is_err());
}

#[test]
fn inbox_catalog_accepts_epoch_update_request_processing_binding() {
    let bytes = artifact("updateRequest", 1);
    let mut pending = record(1);
    pending["id"] = json!(fingerprint(&bytes).unwrap());
    pending["capsule"] = json!(URL_SAFE.encode(bytes));
    let mut processing = pending.clone();
    processing["status"] = json!("processing");
    processing["command"] = command(1);
    processing["command"]["operation"] = json!(17);
    assert!(
        validate_replacement(&catalog(vec![pending.clone()]), &catalog(vec![processing])).is_ok()
    );
    let mut wrong = pending;
    wrong["command"] = command(1);
    wrong["command"]["operation"] = json!(16);
    wrong["status"] = json!("processing");
    assert!(validate(&catalog(vec![wrong])).is_err());
}

fn archived(records: Vec<Value>, ids: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"version": 1, "replayFloor": -1, "archiveHighSlot": 12, "records": records, "archived": ids})).unwrap()
}

#[test]
fn inbox_catalog_archive_is_monotonic_and_cannot_remove_active_or_resurrect() {
    let pending = record(1);
    let mut terminal = pending.clone();
    terminal["status"] = json!("discarded");
    terminal["capsule"] = Value::Null;
    let original = catalog(vec![terminal.clone()]);
    let compact = archived(vec![], vec![pending["id"].clone()]);
    assert!(validate_replacement(&original, &compact).is_ok());
    assert!(validate_replacement(&catalog(vec![pending.clone()]), &compact).is_err());
    assert!(validate_replacement(&compact, &catalog(vec![])).is_err());
    assert!(validate_replacement(&compact, &catalog(vec![pending.clone()])).is_err());
    assert!(validate_replacement(&compact, &original).is_err());
    assert!(
        validate_replacement(
            &original,
            &archived(vec![record(2)], vec![pending["id"].clone()])
        )
        .is_ok()
    );
    assert!(
        validate_replacement(&original, &archived(vec![], vec![record(2)["id"].clone()])).is_err()
    );
    assert!(
        validate(&archived(
            vec![pending.clone()],
            vec![pending["id"].clone()]
        ))
        .is_err()
    );
    assert!(
        validate(&archived(
            vec![],
            vec![pending["id"].clone(), pending["id"].clone()]
        ))
        .is_err()
    );
}

#[test]
fn inbox_catalog_archive_bound_never_evicts_fingerprints() {
    let ids: Vec<_> = (0u32..4096)
        .map(|i| json!(URL_SAFE.encode(Sha256::digest(i.to_be_bytes()))))
        .collect();
    let full = archived(vec![], ids.clone());
    assert!(validate(&full).is_ok());
    assert!(validate(&archived(vec![record(1)], ids.clone())).is_err());
    assert!(validate_replacement(&full, &archived(vec![record(1)], ids[1..].to_vec())).is_err());
}

#[test]
fn inbox_catalog_processing_binding_rejects_changed_input_role_kind_and_identifiers() {
    let pending = record(1);
    let mut processing = pending.clone();
    processing["status"] = json!("processing");
    assert!(validate(&catalog(vec![processing.clone()])).is_err());
    processing["command"] = command(1);
    for (field, value) in [
        ("operation", json!(8)),
        ("role", json!(1)),
        ("wireDigest", json!(URL_SAFE.encode([9; 32]))),
        ("generation", json!(URL_SAFE.encode([9; 16]))),
        ("id", json!(URL_SAFE.encode([0; 16]))),
        ("admissionId", json!(URL_SAFE.encode([0; 16]))),
        ("identityHash", json!(URL_SAFE.encode([0; 32]))),
    ] {
        let mut forged = processing.clone();
        forged["command"][field] = value;
        assert!(
            validate_replacement(&catalog(vec![pending.clone()]), &catalog(vec![forged])).is_err()
        );
    }
    let mut changed = processing.clone();
    changed["status"] = json!("completed");
    changed["capsule"] = Value::Null;
    changed["command"]["id"] = json!(URL_SAFE.encode([8; 16]));
    assert!(validate_replacement(&catalog(vec![processing]), &catalog(vec![changed])).is_err());
}

#[test]
fn v1_retention_requires_exact_full_archive_floor_and_rejects_old_slots() {
    let ids: Vec<_> = (0u32..4096)
        .map(|i| json!(URL_SAFE.encode(Sha256::digest(i.to_be_bytes()))))
        .collect();
    let full = archived(vec![], ids);
    let mut capsule: Value = serde_json::from_slice(&artifact("message", 1)).unwrap();
    capsule["slot"] = json!(13);
    let bytes = serde_json::to_vec(&capsule).unwrap();
    let newer = json!({"id":fingerprint(&bytes).unwrap(), "slot":13,
        "status":"pending", "capsule":URL_SAFE.encode(&bytes), "command":null});
    let next = json!({"version":1, "replayFloor":12, "archiveHighSlot":12,
        "records":[newer], "archived":[]});
    let encode = |value: &Value| serde_json::to_vec(value).unwrap();
    assert!(validate_replacement(&full, &encode(&next)).is_ok());
    assert!(validate_replacement(&archived(vec![], vec![]), &encode(&next)).is_err());
    let mut forged = next.clone();
    forged["replayFloor"] = json!(11);
    assert!(validate_replacement(&full, &encode(&forged)).is_err());
    forged = next.clone();
    forged["records"] = json!([record(1)]);
    assert!(validate_replacement(&full, &encode(&forged)).is_err());
    forged = next.clone();
    forged["records"][0]["slot"] = json!(14);
    assert!(validate(&encode(&forged)).is_err());
    forged = next.clone();
    forged["version"] = json!(2);
    assert!(validate(&encode(&forged)).is_err());
}

#[test]
fn v1_terminal_transition_cannot_forge_slot_or_retention_watermark() {
    let pending = record(1);
    let before = catalog(vec![pending.clone()]);
    let mut discarded = pending;
    discarded["status"] = json!("discarded");
    discarded["capsule"] = Value::Null;
    discarded["slot"] = json!(13);
    assert!(validate_replacement(&before, &catalog(vec![discarded.clone()])).is_err());
    discarded["slot"] = json!(12);
    let terminal = catalog(vec![discarded.clone()]);
    let mut compact: Value =
        serde_json::from_slice(&archived(vec![], vec![discarded["id"].clone()])).unwrap();
    compact["archiveHighSlot"] = json!(13);
    assert!(validate_replacement(&terminal, &serde_json::to_vec(&compact).unwrap()).is_err());
}
