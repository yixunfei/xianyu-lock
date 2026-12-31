use super::policy_tests::{catalog, record};
use super::*;
use crate::secure_communication::send_catalog_policy;
use serde_json::json;

#[test]
fn native_catalog_reserves_terminal_capacity_before_publication() {
    with_hosts(|_| {
        let pending = catalog(vec![record("invitation", 1)]);
        let mut boundary = pending.clone();
        boundary.resize(MAX_CATALOG_BYTES - 8192, b' ');
        assert!(send_catalog_policy::validate_replacement(&[], &boundary).is_ok());
        boundary.push(b' ');
        assert_eq!(
            send_catalog_policy::validate_replacement(&[], &boundary),
            Err(SecureCommunicationError::CapacityExceeded)
        );
    });
}

#[test]
fn native_catalog_record_limit_preserves_pending_and_allows_terminal_receipts() {
    with_hosts(|_| {
        let mut records = (0..64)
            .map(|slot| {
                let mut entry = record("invitation", slot);
                entry["logicalOperationId"] = json!(format!("logical-{slot}"));
                entry["attemptId"] = json!(format!("attempt-{slot}"));
                entry["attempts"][0]["attemptId"] = json!(format!("attempt-{slot}"));
                entry["transportOperationId"] = json!(format!("transport-{slot}"));
                entry["attempts"][0]["transportOperationId"] = json!(format!("transport-{slot}"));
                entry
            })
            .collect::<Vec<_>>();
        let before = catalog(records.clone());
        let entry = &mut records[0];
        entry["status"] = json!("accepted");
        entry["attempts"][0]["status"] = json!("accepted");
        entry["receipt"] = json!({"operationId": "transport-0", "transport": "mailbox",
            "status": "transportAccepted", "capsuleDigest": entry["capsuleDigest"],
            "capsuleLength": entry["capsuleLength"]});
        assert!(
            send_catalog_policy::validate_replacement(&before, &catalog(records.clone())).is_ok()
        );
        let settled = catalog(records.clone());
        let capsule = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE,
            records[0]["capsule"].as_str().unwrap(),
        )
        .unwrap();
        let artifact: serde_json::Value = serde_json::from_slice(&capsule).unwrap();
        let canonical = format!(
            r#"{{"version":1,"kind":"invitation","generation":{},"senderRole":1,"slot":0,"ciphertext":{}}}"#,
            artifact["generation"], artifact["ciphertext"]
        );
        use sha2::{Digest, Sha256};
        let digest = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        let mut compact = records[1..].to_vec();
        compact.push(record("invitation", 65));
        let mut next = json!({"version":2,"checksum":"0".repeat(64),"records":compact,
          "history":[["logical-0","attempt-0","transport-0",digest,null]]});
        let valid = serde_json::to_vec(&next).unwrap();
        assert!(send_catalog_policy::validate_replacement(&settled, &valid).is_ok());
        assert!(send_catalog_policy::validate_replacement(&before, &valid).is_err());
        next["history"][0][1] = json!("different");
        assert!(
            send_catalog_policy::validate_replacement(
                &settled,
                &serde_json::to_vec(&next).unwrap()
            )
            .is_err()
        );
        records.push(record("invitation", 65));
        assert!(send_catalog_policy::validate_replacement(&before, &catalog(records)).is_err());
    });
}

#[cfg(windows)]
fn locked_boundary(pending: bool) {
    use std::os::windows::fs::OpenOptionsExt;
    with_hosts(|fixture| {
        let mut store = fixture.open();
        let first = store.compare_and_write(0, b"earlier").unwrap();
        let generation = store.compare_and_write(first, b"pending-original").unwrap();
        let name = if pending {
            "records.b.pending"
        } else {
            "records.b.cvs2"
        };
        let path = fixture.directory.join(name);
        if pending {
            fs::write(&path, b"stale-pending").unwrap();
        }
        let blocker = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .unwrap();
        assert_eq!(
            store.compare_and_write(generation, b"accepted"),
            Err(SecureCommunicationError::Unavailable)
        );
        assert_eq!(store.read().unwrap().0, generation);
        assert_eq!(&**store.read().unwrap().1, b"pending-original");
        drop(blocker);
        drop(store);
        let mut reopened = fixture.open();
        assert_eq!(&**reopened.read().unwrap().1, b"pending-original");
        reopened
            .compare_and_write(generation, b"indeterminate")
            .unwrap();
    });
}

#[test]
#[cfg(windows)]
fn windows_pending_file_lock_cannot_drop_send_barrier() {
    locked_boundary(true);
}

#[test]
#[cfg(windows)]
fn windows_slot_replacement_lock_cannot_drop_send_barrier() {
    locked_boundary(false);
}
