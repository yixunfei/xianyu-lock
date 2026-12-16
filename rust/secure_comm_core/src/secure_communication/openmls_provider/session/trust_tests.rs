use std::sync::Arc;

use super::*;
use crate::secure_communication::identity::provision_first_device;
use crate::secure_communication::{
    DeviceCertificateV1, MemoryCommunicationStorage, MlsSessionState, StorageCommitReceipt,
    StorageRootKey,
};

struct IndependentRootFixture {
    local: Arc<DeviceIdentity>,
    peer: Arc<DeviceIdentity>,
    peer_predecessor: DeviceCertificateV1,
    wrong_peer_predecessor: DeviceCertificateV1,
    unrelated_root: [u8; PUBLIC_KEY_BYTES],
}

impl IndependentRootFixture {
    fn new() -> Self {
        let (_, _, local) = provision_first_device(1, 100).unwrap();
        let (peer_vault_key, peer_vault, peer_predecessor) =
            provision_first_device(1, 100).unwrap();
        let predecessor_hash = peer_predecessor.certificate().canonical_hash().unwrap();
        let peer = peer_vault
            .issue_device(&peer_vault_key, 2, predecessor_hash, 1, 100)
            .unwrap();
        let wrong_peer_predecessor = peer_vault
            .issue_device(&peer_vault_key, 1, [0; 32], 1, 100)
            .unwrap();
        let (_, _, unrelated) = provision_first_device(1, 100).unwrap();
        assert_ne!(local.root_public_key(), peer.root_public_key());
        Self {
            local: Arc::new(local),
            peer: Arc::new(peer),
            peer_predecessor: peer_predecessor.certificate().clone(),
            wrong_peer_predecessor: wrong_peer_predecessor.certificate().clone(),
            unrelated_root: unrelated.root_public_key(),
        }
    }

    fn create(
        &self,
        peer_leaf: [u8; PUBLIC_KEY_BYTES],
        peer_root: [u8; PUBLIC_KEY_BYTES],
        predecessor: Option<&DeviceCertificateV1>,
    ) -> SecureResult<OpenMlsSession> {
        OpenMlsSession::create_with_generation(
            Arc::clone(&self.local),
            &self.peer.certificate().encode()?,
            peer_leaf,
            peer_root,
            predecessor,
            [0x91; 16],
            10,
            1,
            SessionRole::Initiator,
        )
    }
}

#[test]
fn create_uses_only_the_peer_root_for_peer_admission() {
    let fixture = IndependentRootFixture::new();
    assert!(
        fixture
            .create(
                fixture.peer.mls_leaf_public_key(),
                fixture.peer.root_public_key(),
                Some(&fixture.peer_predecessor),
            )
            .is_ok()
    );
    assert!(matches!(
        fixture.create(
            fixture.peer.mls_leaf_public_key(),
            fixture.unrelated_root,
            Some(&fixture.peer_predecessor),
        ),
        Err(SecureCommunicationError::SignatureInvalid)
    ));
    assert!(matches!(
        fixture.create(
            fixture.local.mls_leaf_public_key(),
            fixture.peer.root_public_key(),
            Some(&fixture.peer_predecessor),
        ),
        Err(SecureCommunicationError::AuthenticationFailed)
    ));
    assert!(matches!(
        fixture.create(
            fixture.peer.mls_leaf_public_key(),
            fixture.peer.root_public_key(),
            Some(&fixture.wrong_peer_predecessor),
        ),
        Err(SecureCommunicationError::Conflict)
    ));
}

#[test]
fn provider_restore_reauthenticates_independent_peer_trust_inputs() {
    let fixture = IndependentRootFixture::new();
    let session = fixture
        .create(
            fixture.peer.mls_leaf_public_key(),
            fixture.peer.root_public_key(),
            Some(&fixture.peer_predecessor),
        )
        .unwrap();
    let metadata = session.snapshot().unwrap();
    let receipt = trusted_receipt_for(&session);
    let snapshot = session.export_provider_snapshot(&receipt).unwrap();

    let restore = |peer_leaf, peer_root, predecessor| {
        OpenMlsSession::restore_provider_snapshot(
            Arc::clone(&fixture.local),
            &fixture.peer.certificate().encode().unwrap(),
            peer_leaf,
            peer_root,
            predecessor,
            11,
            SessionRole::Initiator,
            &metadata,
            &receipt,
            snapshot.as_bytes(),
        )
    };
    assert!(
        restore(
            fixture.peer.mls_leaf_public_key(),
            fixture.peer.root_public_key(),
            Some(&fixture.peer_predecessor),
        )
        .is_ok()
    );
    assert!(matches!(
        restore(
            fixture.peer.mls_leaf_public_key(),
            fixture.unrelated_root,
            Some(&fixture.peer_predecessor),
        ),
        Err(SecureCommunicationError::SignatureInvalid)
    ));
    assert!(matches!(
        restore(
            fixture.local.mls_leaf_public_key(),
            fixture.peer.root_public_key(),
            Some(&fixture.peer_predecessor),
        ),
        Err(SecureCommunicationError::AuthenticationFailed)
    ));
    assert!(matches!(
        restore(
            fixture.peer.mls_leaf_public_key(),
            fixture.peer.root_public_key(),
            Some(&fixture.wrong_peer_predecessor),
        ),
        Err(SecureCommunicationError::Conflict)
    ));
}

fn trusted_receipt_for(session: &OpenMlsSession) -> StorageCommitReceipt {
    let state = MlsSessionState::from_snapshot(session.snapshot().unwrap()).unwrap();
    MemoryCommunicationStorage::new(StorageRootKey::from_bytes([0x92; 32]).unwrap(), state)
        .unwrap()
        .current_receipt()
        .unwrap()
}
