use super::with_hosts;
use crate::secure_communication::{send_catalog_policy as policy, send_origin};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub(super) fn catalog(records: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"version": 1, "checksum": "0".repeat(64), "records": records}))
        .unwrap()
}

pub(super) fn record(kind: &str, slot: u64) -> Value {
    let invitation = [b"CVTINVX1".as_slice(), &[1; 80]].concat();
    let wire = if kind == "invitation" {
        invitation.as_slice()
    } else {
        b"exported protocol ciphertext"
    };
    let capsule = serde_json::to_vec(&json!({"version": 1, "kind": kind,
        "generation": URL_SAFE.encode([1; 16]), "senderRole": 1,
        "slot": slot, "ciphertext": URL_SAFE.encode(wire)}))
    .unwrap();
    let origin = if kind == "message" {
        Some(
            URL_SAFE.encode(
                send_origin::attest(&send_origin::SendOriginFacts {
                    operation: 5,
                    role: 1,
                    conversation: [1; 16],
                    identity: [2; 32],
                    command: [3; 16],
                    object: Sha256::digest(wire).into(),
                    slot,
                    wire_length: wire.len() as u32,
                })
                .unwrap(),
            ),
        )
    } else {
        None
    };
    json!({"version": 1, "logicalOperationId": "logical", "attemptId": "attempt",
        "attemptNumber": 1, "transportOperationId": null, "selection": "mailbox",
        "explicitUserChoice": true, "capsule": URL_SAFE.encode(&capsule),
        "capsuleDigest": URL_SAFE.encode(Sha256::digest(&capsule)), "capsuleLength": capsule.len(),
        "status": "pending", "updatedAt": 1, "receipt": null, "publicCarrier": null,
        "nativeOrigin": origin,
        "attempts": [attempt("attempt", 1, "pending")]})
}

pub(super) fn attempt(attempt_id: &str, attempt_number: u32, status: &str) -> Value {
    json!({"attemptId": attempt_id, "attemptNumber": attempt_number,
        "transportOperationId": null, "selection": "mailbox", "explicitUserChoice": true,
        "status": status, "updatedAt": 1})
}

#[test]
fn send_origin_binds_every_fact_and_rejects_modified_mac_or_device() {
    with_hosts(|_| {
        let original = record("message", 12);
        let origin = URL_SAFE
            .decode(original["nativeOrigin"].as_str().unwrap())
            .unwrap();
        let facts = send_origin::verify(&origin).unwrap();
        assert!(facts.matches("message", &[1; 16], 1, 12, b"exported protocol ciphertext"));
        for offset in [8, 12, 16, 32, 64, 80, 112, 120, 128, 159] {
            let mut changed = origin.clone();
            changed[offset] ^= 1;
            assert!(send_origin::verify(&changed).is_err());
        }
        super::device::select_storage_scope(1);
        assert!(send_origin::verify(&origin).is_err());
    });
}

#[test]
fn catalog_rejects_missing_origin_and_changed_envelope_facts_even_with_new_checksums() {
    with_hosts(|_| {
        let original = record("message", 12);
        assert!(policy::validate_replacement(&[], &catalog(vec![original.clone()])).is_ok());
        let mut missing = original.clone();
        missing["nativeOrigin"] = Value::Null;
        assert!(policy::validate(&catalog(vec![missing])).is_err());
        for (field, value) in [
            ("slot", json!(13)),
            ("senderRole", json!(2)),
            ("generation", json!(URL_SAFE.encode([9; 16]))),
            ("kind", json!("commit")),
            (
                "ciphertext",
                json!(URL_SAFE.encode(b"different ciphertext")),
            ),
        ] {
            let mut changed = original.clone();
            let bytes = URL_SAFE
                .decode(changed["capsule"].as_str().unwrap())
                .unwrap();
            let mut envelope: Value = serde_json::from_slice(&bytes).unwrap();
            envelope[field] = value;
            let bytes = serde_json::to_vec(&envelope).unwrap();
            changed["capsule"] = json!(URL_SAFE.encode(&bytes));
            changed["capsuleLength"] = json!(bytes.len());
            changed["capsuleDigest"] = json!(URL_SAFE.encode(Sha256::digest(bytes)));
            assert!(policy::validate(&catalog(vec![changed])).is_err());
        }
    });
}

#[test]
fn same_outbox_cannot_be_claimed_again_with_a_new_valid_attestation_and_slot() {
    with_hosts(|_| {
        let first = record("message", 12);
        let mut later = record("message", 13);
        later["logicalOperationId"] = json!("later");
        later["attemptId"] = json!("later-attempt");
        later["attempts"][0]["attemptId"] = json!("later-attempt");
        assert!(policy::validate(&catalog(vec![later.clone()])).is_ok());
        assert!(
            policy::validate_replacement(
                &catalog(vec![first.clone()]),
                &catalog(vec![first, later])
            )
            .is_err()
        );
    });
}

#[test]
fn native_catalog_protects_pending_binding_receipt_and_terminal_barriers() {
    with_hosts(|_| {
        let pending = record("message", 12);
        let mut bound = pending.clone();
        bound["transportOperationId"] = json!("transport");
        bound["attempts"][0]["transportOperationId"] = json!("transport");
        assert!(
            policy::validate_replacement(
                &catalog(vec![pending.clone()]),
                &catalog(vec![bound.clone()])
            )
            .is_ok()
        );
        let mut accepted = bound.clone();
        accepted["status"] = json!("accepted");
        accepted["attempts"][0]["status"] = json!("accepted");
        accepted["receipt"] = json!({"operationId": "transport", "transport": "mailbox",
            "status": "transportAccepted", "capsuleDigest": accepted["capsuleDigest"],
            "capsuleLength": accepted["capsuleLength"]});
        assert!(
            policy::validate_replacement(&catalog(vec![bound]), &catalog(vec![accepted.clone()]))
                .is_ok()
        );
        assert!(
            policy::validate_replacement(
                &catalog(vec![accepted.clone()]),
                &catalog(vec![pending.clone()])
            )
            .is_err()
        );
        assert!(policy::validate_replacement(&catalog(vec![pending]), &catalog(vec![])).is_err());
        accepted["receipt"]["operationId"] = json!("forged");
        assert!(policy::validate(&catalog(vec![accepted])).is_err());
    });
}

#[test]
fn failed_retry_keeps_source_and_uncertain_attempt_cannot_retry() {
    with_hosts(|_| {
        let pending = record("message", 12);
        let mut failed = pending.clone();
        failed["status"] = json!("failed");
        failed["attempts"][0]["status"] = json!("failed");
        assert!(
            policy::validate_replacement(
                &catalog(vec![pending.clone()]),
                &catalog(vec![failed.clone()])
            )
            .is_ok()
        );
        let mut retry = pending.clone();
        retry["attemptId"] = json!("retry");
        retry["attemptNumber"] = json!(2);
        retry["attempts"] = json!([
            attempt("attempt", 1, "failed"),
            attempt("retry", 2, "pending")
        ]);
        assert!(
            policy::validate_replacement(&catalog(vec![failed]), &catalog(vec![retry.clone()]))
                .is_ok()
        );
        assert!(
            policy::validate_replacement(&catalog(vec![pending]), &catalog(vec![retry])).is_err()
        );
    });
}

#[test]
fn attempt_history_is_bounded_ordered_and_immutable_across_transitions() {
    with_hosts(|_| {
        let pending = record("message", 12);
        assert!(policy::validate(&catalog(vec![pending.clone()])).is_ok());

        let mut no_history = pending.clone();
        no_history["attempts"] = json!([]);
        assert!(policy::validate(&catalog(vec![no_history])).is_err());

        let mut misordered = pending.clone();
        misordered["attempts"] = json!([attempt("attempt", 2, "pending")]);
        assert!(policy::validate(&catalog(vec![misordered])).is_err());

        let mut detached = pending.clone();
        detached["attempts"] = json!([attempt("other", 1, "pending")]);
        assert!(policy::validate(&catalog(vec![detached])).is_err());

        // A replacement cannot drop or rewrite earlier attempts.
        let mut failed = pending.clone();
        failed["status"] = json!("failed");
        let mut retry = pending.clone();
        retry["attemptId"] = json!("retry");
        retry["attemptNumber"] = json!(2);
        retry["attempts"] = json!([attempt("retry", 2, "pending")]);
        assert!(
            policy::validate_replacement(&catalog(vec![failed]), &catalog(vec![retry])).is_err()
        );
    });
}

#[test]
fn native_catalog_rejects_legacy_records_instead_of_erasing_them() {
    with_hosts(|_| {
        let mut legacy = record("invitation", 12);
        legacy["version"] = json!(3);
        legacy.as_object_mut().unwrap().remove("nativeOrigin");
        assert!(policy::validate(&catalog(vec![legacy.clone()])).is_err());
        assert!(policy::validate_replacement(&catalog(vec![legacy]), &catalog(vec![])).is_err());
    });
}

#[test]
fn catalog_local_formats_reject_business_wire_relabeling() {
    with_hosts(|_| {
        for kind in ["invitation", "snapshot"] {
            let mut record = record("message", 12);
            let bytes = URL_SAFE
                .decode(record["capsule"].as_str().unwrap())
                .unwrap();
            let mut envelope: Value = serde_json::from_slice(&bytes).unwrap();
            envelope["kind"] = json!(kind);
            let bytes = serde_json::to_vec(&envelope).unwrap();
            record["capsule"] = json!(URL_SAFE.encode(&bytes));
            record["capsuleDigest"] = json!(URL_SAFE.encode(Sha256::digest(&bytes)));
            record["capsuleLength"] = json!(bytes.len());
            record["nativeOrigin"] = Value::Null;
            record["selection"] = json!("airGap");
            assert!(policy::validate(&catalog(vec![record])).is_err());
        }
    });
}

#[test]
fn online_return_can_be_recorded_but_truncated_or_relabeled_wire_cannot() {
    with_hosts(|_| {
        let valid = [
            b"CVTORI01".as_slice(),
            &[3; 32],
            &17u32.to_be_bytes(),
            &[4; 17],
        ]
        .concat();
        for (wire, accepted) in [
            (valid.clone(), true),
            (valid[..60].to_vec(), false),
            ([valid.as_slice(), &[0]].concat(), false),
            ([b"CVTORI02".as_slice(), &valid[8..]].concat(), false),
        ] {
            let mut record = record("invitation", 12);
            let capsule = URL_SAFE
                .decode(record["capsule"].as_str().unwrap())
                .unwrap();
            let mut artifact: Value = serde_json::from_slice(&capsule).unwrap();
            artifact["ciphertext"] = json!(URL_SAFE.encode(wire));
            let capsule = serde_json::to_vec(&artifact).unwrap();
            record["capsule"] = json!(URL_SAFE.encode(&capsule));
            record["capsuleDigest"] = json!(URL_SAFE.encode(Sha256::digest(&capsule)));
            record["capsuleLength"] = json!(capsule.len());
            assert_eq!(policy::validate(&catalog(vec![record])).is_ok(), accepted);
        }
    });
}

#[test]
fn native_operation_ids_follow_the_shared_safe_utf8_contract() {
    with_hosts(|_| {
        for (id, accepted) in [
            ("\u{53d1}\u{9001}:1".to_owned(), true),
            ("x".repeat(128), true),
            ("x".repeat(129), false),
            ("\u{53d1}".repeat(43), false),
            ("bad\u{202e}id".to_owned(), false),
        ] {
            let mut record = record("invitation", 12);
            record["logicalOperationId"] = json!(id);
            assert_eq!(policy::validate(&catalog(vec![record])).is_ok(), accepted);
        }
    });
}

/// The reference is a recovery hint attached to an unsettled attempt. It must
/// never be accepted as a receipt, and a verified reference must never appear
/// without the matching transport-accepted public receipt.
#[test]
fn public_carrier_reference_is_a_recovery_hint_only() {
    with_hosts(|_| {
        let uri = "https://filebin.net/bin/carrier.png";
        let fingerprint = URL_SAFE.encode([9; 32]);
        let reference =
            |verified: bool| json!({"uri": uri, "fingerprint": fingerprint, "verified": verified});
        let accepted = |record: &mut Value| {
            record["status"] = json!("accepted");
            record["attempts"][0]["status"] = json!("accepted");
            record["transportOperationId"] = json!("transport");
            record["attempts"][0]["transportOperationId"] = json!("transport");
            record["selection"] = json!("publicCarrier");
            record["attempts"][0]["selection"] = json!("publicCarrier");
            record["receipt"] = json!({"operationId": "transport",
                "transport": "publicCarrier", "status": "transportAccepted",
                "capsuleDigest": record["capsuleDigest"],
                "capsuleLength": record["capsuleLength"]});
        };

        // Unverified hint on an unsettled attempt is accepted.
        let mut hint = record("message", 12);
        hint["selection"] = json!("publicCarrier");
        hint["attempts"][0]["selection"] = json!("publicCarrier");
        hint["publicCarrier"] = reference(false);
        assert!(policy::validate(&catalog(vec![hint.clone()])).is_ok());

        // A verified reference without the public receipt is contradictory.
        let mut orphan = hint.clone();
        orphan["publicCarrier"] = reference(true);
        assert!(policy::validate(&catalog(vec![orphan])).is_err());

        // A public receipt requires the verified reference.
        let mut settled = hint.clone();
        accepted(&mut settled);
        assert!(policy::validate(&catalog(vec![settled.clone()])).is_err());
        settled["publicCarrier"] = reference(true);
        assert!(policy::validate(&catalog(vec![settled.clone()])).is_ok());

        // Malformed locations and fingerprints fail closed.
        for changed in [
            json!({"uri": "http://filebin.net/x", "fingerprint": fingerprint, "verified": false}),
            json!({"uri": "https://user@filebin.net/x", "fingerprint": fingerprint, "verified": false}),
            json!({"uri": "https://filebin.net/x#f", "fingerprint": fingerprint, "verified": false}),
            json!({"uri": uri, "fingerprint": URL_SAFE.encode([0; 32]), "verified": false}),
            json!({"uri": uri, "fingerprint": "short", "verified": false}),
        ] {
            let mut broken = hint.clone();
            broken["publicCarrier"] = changed;
            assert!(policy::validate(&catalog(vec![broken])).is_err());
        }
    });
}
