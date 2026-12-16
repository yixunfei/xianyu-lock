use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde_json::json;
use sha2::{Digest, Sha256};

fn payload(status: &str) -> Vec<u8> {
    let artifact = format!(
        "{{\"version\":1,\"kind\":\"message\",\"generation\":\"{}\",\"senderRole\":1,\"slot\":12,\"ciphertext\":\"AQID\"}}",
        URL_SAFE.encode([7; 16])
    );
    serde_json::to_vec(&json!({"version": 1, "replayFloor": -1, "archiveHighSlot": -1, "archived": [], "records": [{
        "id": URL_SAFE.encode(Sha256::digest(artifact.as_bytes())), "status": status, "slot": 12,
        "capsule": URL_SAFE.encode(artifact.as_bytes()),
        "command": if status == "processing" { json!({
            "id": URL_SAFE.encode([3;16]), "admissionId": URL_SAFE.encode([4;16]),
            "identityHash": URL_SAFE.encode([5;32]), "generation": URL_SAFE.encode([7;16]),
            "wireDigest": URL_SAFE.encode(Sha256::digest([1,2,3])), "role": 2, "operation": 6,
        }) } else { serde_json::Value::Null },
    }]}))
    .unwrap()
}

#[test]
fn public_reception_catalog_ffi_round_trip_processing_policy_and_runtime_revocation() {
    with_hosts(|fixture| {
        admit();
        let mut call = Call::read(&fixture.directory);
        call.kind = CatalogKind::PublicReception;
        assert_eq!(call.invoke(), 0);
        let pending = payload("pending");
        assert_eq!(call.write(0, &pending), 0);
        let generation = call.result.generation;
        assert_eq!(call.write(generation, &payload("processing")), 0);
        let processing = call.result.generation;
        assert_ne!(call.write(processing, &pending), 0);
        let mut read = Call::read(&fixture.directory);
        read.kind = CatalogKind::PublicReception;
        assert_eq!(read.invoke(), 0);
        assert_eq!(
            &read.output[..read.result.output_len],
            payload("processing")
        );
        runtime::cvt_secure_communication_runtime_revoke();
        assert_eq!(read.invoke(), NativeError::Unavailable.code());
        assert_eq!(read.result.output_len, 0);
        assert_eq!(
            call.write(processing, &pending),
            NativeError::Unavailable.code()
        );
    });
}

#[test]
fn public_reception_catalog_ffi_rejects_invalid_requests_without_creating_directory() {
    with_hosts(|fixture| {
        let mut call = Call::read(&fixture.directory);
        call.kind = CatalogKind::PublicReception;
        call.request.reserved = 1;
        assert_eq!(call.invoke(), NativeError::InvalidParameter.code());
        call.request.reserved = 0;
        call.request.output_capacity -= 1;
        assert_eq!(call.invoke(), NativeError::InvalidLength.code());
        assert!(!fixture.directory.exists());
    });
}
