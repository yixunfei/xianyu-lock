pub const PROTOCOL_MAJOR: u32 = 1;
pub const WIRE_FORMAT_VERSION_U16: u16 = 1;
pub const WIRE_FORMAT_VERSION_U32: u32 = WIRE_FORMAT_VERSION_U16 as u32;

/// MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 (RFC 9420).
pub const MLS_SUITE_ID: u16 = 0x0003;

pub const MAX_INVITATION_BYTES: usize = 64 * 1024;
pub const MAX_QR_INVITATION_BYTES: usize = 2 * 1024;
pub const MAX_KEY_PACKAGE_BYTES: usize = 32 * 1024;
/// Maximum canonical device-certificate encoding accepted at an MLS
/// credential boundary.  Keep this independent from invitation and
/// application limits so a hostile credential cannot consume an unrelated
/// budget.
pub const MAX_DEVICE_CERTIFICATE_BYTES: usize = 512;
pub const MAX_TRANSPORT_OFFER_BYTES: usize = 8 * 1024;
pub const MAX_APPLICATION_BYTES: usize = 64 * 1024;
/// Handshake messages (Welcome/Commit) are larger than application payloads,
/// but remain bounded before any provider/parser allocation.
pub const MAX_MLS_WIRE_BYTES: usize = 256 * 1024;
/// Metadata-only session snapshots are intentionally tiny.  A provider
/// ratchet/tree snapshot must use a separate approved encrypted format; this
/// bound prevents callers from smuggling arbitrary provider state through the
/// metadata ABI.
/// Covers the fully populated post-bootstrap CommitAck state (277 bytes)
/// while retaining a small fixed allocation ceiling.
pub const MAX_SESSION_SNAPSHOT_BYTES: usize = 512;
/// Bootstrap carries one Welcome with the ratchet-tree extension and an
/// optional bounded application message. The Add Commit is not sent to the
/// joining member because Welcome already represents the post-Commit state.
pub const MAX_BOOTSTRAP_BUNDLE_BYTES: usize = MAX_MLS_WIRE_BYTES * 2 + 128;
/// Exporter labels and contexts are protocol metadata, not arbitrary
/// application payloads.  Keeping separate budgets prevents a provider from
/// allocating based on attacker-controlled exporter input.
pub const MAX_EXPORT_LABEL_BYTES: usize = 64;
pub const MAX_EXPORT_CONTEXT_BYTES: usize = 256;
pub const MAX_EXPORT_SECRET_BYTES: usize = 1024;
pub const MAX_CONTROL_BYTES: usize = 16 * 1024;
pub const MAX_ATTACHMENT_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;
/// Multi-chunk files cannot turn a bounded payload into unbounded filesystem
/// metadata work. Tiny files may use one small chunk.
pub const MIN_ATTACHMENT_CHUNK_BYTES: u32 = 64 * 1024;
pub const MAX_ATTACHMENT_CHUNKS: u64 = 4096;
pub const MAX_ATTACHMENT_SPOOL_BYTES: u64 = MAX_ATTACHMENT_BYTES + 64 * 1024 * 1024;
pub const ATTACHMENT_IMPORT_TIMEOUT_SECS: u64 = 5 * 60;
pub const MAX_DISPLAY_NAME_BYTES: usize = 255;
pub const MAX_MIME_BYTES: usize = 128;
pub const MAX_CRITICAL_FEATURES: usize = 32;
pub const MAX_APPLICATION_EXTENSIONS: usize = 32;
pub const MAX_APPLICATION_EXTENSION_BYTES: usize = 4096;
pub const MAX_CAPSULE_BYTES: usize = 1024 * 1024 + 16 + 24 + 1 + 16;
pub const FORWARD_WINDOW: u64 = 512;
pub const LATE_WINDOW: u64 = 128;
pub const MAX_ROUTE_INDEX_ENTRIES: usize = (FORWARD_WINDOW + LATE_WINDOW + 1) as usize;
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
pub const MAX_RECORDS: usize = 4096;
pub const MAX_STORE_BYTES: usize = 64 * 1024 * 1024;

pub const ROUTE_TAG_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 24;
pub const AEAD_TAG_BYTES: usize = 16;
pub const OBJECT_ID_BYTES: usize = 16;
pub const CONVERSATION_GENERATION_BYTES: usize = 16;
/// RFC 9420 KeyPackageRef for the mandatory SHA-256 ciphersuite.
pub const KEY_PACKAGE_REF_BYTES: usize = 32;
pub const SECRET_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 64;
pub const PUBLIC_KEY_BYTES: usize = 32;
pub const CAPSULE_INNER_HEADER_BYTES: usize = 40;

pub const CAPSULE_BUCKETS: [usize; 6] = [
    1024,
    4 * 1024,
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1024 * 1024,
];

pub const DEFAULT_ATTACHMENT_CHUNK_BYTES: u32 =
    (CAPSULE_BUCKETS[4] - CAPSULE_INNER_HEADER_BYTES - AEAD_TAG_BYTES) as u32;

pub const CAPSULE_MAGIC: [u8; 8] = *b"CVTP2P01";
pub const CAPSULE_VERSION: u16 = WIRE_FORMAT_VERSION_U16;

pub fn bucket_size(bucket_id: u8) -> Option<usize> {
    CAPSULE_BUCKETS.get(bucket_id as usize).copied()
}

pub fn bucket_for_payload(payload_len: usize) -> Option<u8> {
    CAPSULE_BUCKETS
        .iter()
        .position(|size| payload_len <= size.saturating_sub(CAPSULE_INNER_HEADER_BYTES))
        .and_then(|index| u8::try_from(index).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_suite_and_attachment_geometry_match_the_protocol() {
        assert_eq!(MLS_SUITE_ID, 0x0003);
        assert_eq!(DEFAULT_ATTACHMENT_CHUNK_BYTES, 262_088);
        assert_eq!(
            bucket_for_payload(DEFAULT_ATTACHMENT_CHUNK_BYTES as usize + AEAD_TAG_BYTES),
            Some(4)
        );
    }
}
