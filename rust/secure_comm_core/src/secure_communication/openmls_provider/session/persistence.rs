//! Persistence adapters for the OpenMLS session wrapper.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use super::super::memory_storage::MemoryStorage;
use openmls::prelude::{GroupId, KeyPackageBundle, KeyPackageRef, MlsGroup};
use openmls_traits::{
    OpenMlsProvider as OpenMlsProviderTrait, crypto::OpenMlsCrypto as _,
    storage::StorageProvider as _,
};
use tls_codec::{Deserialize as _, Serialize as _, VLBytes};

use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_DEVICE_CERTIFICATE_BYTES, PUBLIC_KEY_BYTES,
};
use crate::secure_communication::session_state::MlsPendingWireSnapshot;
use crate::secure_communication::{
    DeviceCertificateV1, MlsCredentialBinding, MlsSessionPhase, MlsSessionSnapshot,
    MlsSessionState, MlsTwoMemberOrchestrator, RootTrustAnchor, StorageCommitReceipt,
};

use super::super::{
    OpenMlsSessionDurableState, StrictOpenMlsProvider,
    runtime_snapshot::{self, RuntimeSnapshotExportInput, RuntimeSnapshotRestoreOutput},
    snapshot::{self, OpenMlsProviderSnapshot, SnapshotExportInput},
};
use super::{
    MlsDeviceSigner, OpenMlsSession, REQUIRED_CIPHERSUITE, SessionProvider, SessionRole,
    local_binding_for_identity,
};

struct CapturedSessionPersistence {
    metadata: MlsSessionSnapshot,
    group_present: bool,
    pending: MlsPendingWireSnapshot,
    key_package_ref: Option<[u8; KEY_PACKAGE_REF_BYTES]>,
    seen_application: VecDeque<[u8; 32]>,
}

struct AuthenticatedRestoreContext {
    identity: Arc<crate::secure_communication::DeviceIdentity>,
    local: MlsCredentialBinding,
    peer: MlsCredentialBinding,
    role: SessionRole,
}

struct RestoredSessionRuntime {
    metadata: MlsSessionSnapshot,
    group_present: bool,
    pending_commit: Option<Vec<u8>>,
    key_package_ref: Option<[u8; KEY_PACKAGE_REF_BYTES]>,
    bootstrap_ack_wire: Option<Vec<u8>>,
    commit_ack_wire: Option<Vec<u8>>,
    seen_application: VecDeque<[u8; 32]>,
}

impl<P: OpenMlsProviderTrait> OpenMlsSession<P> {
    /// Captures wrapper-owned state for an atomic durable-provider commit.
    /// OpenMLS group secrets stay in `P::StorageProvider`; this sidecar is not
    /// a standalone backup and has no rollback authority by itself.
    pub fn export_durable_state(&self) -> SecureResult<OpenMlsSessionDurableState> {
        let captured = self.capture_persistence_state()?;
        let provider = self.orchestrator.provider();
        let runtime = runtime_snapshot::seal(RuntimeSnapshotExportInput {
            identity: &self.local_identity,
            role: role_code(self.role),
            metadata: &captured.metadata,
            group_present: captured.group_present,
            pending_commit: captured.pending.commit.as_deref(),
            key_package_ref: captured.key_package_ref.as_ref(),
            bootstrap_ack_wire: captured.pending.bootstrap_ack.as_deref(),
            commit_ack_wire: captured.pending.commit_ack.as_deref(),
            seen_application: &captured.seen_application,
        })?;
        validate_key_package_state(
            &provider.provider,
            self.role,
            captured.group_present,
            provider.key_package_ref.as_ref(),
        )?;
        OpenMlsSessionDurableState::new(captured.metadata, runtime)
    }

    /// Restores a session over caller-owned provider rows. The provider must
    /// remain inside the same verified transaction for the returned session's
    /// whole lifetime. `runtime_snapshot_bytes` must come from that aggregate.
    #[expect(
        clippy::too_many_arguments,
        reason = "restore mirrors the explicit identity and trust boundary"
    )]
    pub fn restore_with_provider(
        provider: P,
        identity: Arc<crate::secure_communication::DeviceIdentity>,
        peer_certificate: &[u8],
        peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
        peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
        predecessor: Option<&DeviceCertificateV1>,
        current_slot: u64,
        role: SessionRole,
        expected_metadata: &MlsSessionSnapshot,
        runtime_snapshot_bytes: &[u8],
    ) -> SecureResult<Self> {
        let context = authenticate_restore_context(
            identity,
            peer_certificate,
            peer_leaf_signature_public_key,
            peer_trusted_root_public_key,
            predecessor,
            current_slot,
            role,
            expected_metadata,
        )?;
        let restored = runtime_snapshot::open(
            &context.identity,
            role_code(role),
            expected_metadata.conversation_generation(),
            expected_metadata.local_certificate_hash(),
            expected_metadata.peer_certificate_hash(),
            expected_metadata,
            runtime_snapshot_bytes,
        )?;
        restore_session(provider, context, restored.into())
    }

    fn capture_persistence_state(&self) -> SecureResult<CapturedSessionPersistence> {
        let metadata = self.state().snapshot();
        let provider = self.orchestrator.provider();
        let pending = self.orchestrator.pending_wire_snapshot();
        if pending.commit.as_deref() != provider.pending_commit.as_deref() {
            return Err(SecureCommunicationError::Conflict);
        }
        let group_present = match provider.group.as_ref() {
            Some(group) => {
                SessionProvider::<P>::validate_group_members(
                    group,
                    &provider.local,
                    &provider.peer,
                )?;
                if group.group_id().as_slice() != metadata.conversation_generation()
                    || group.epoch().as_u64() != metadata.epoch()
                    || group.pending_commit().is_some()
                        != (metadata.phase() == MlsSessionPhase::CommitPending)
                {
                    return Err(SecureCommunicationError::Conflict);
                }
                if !metadata.transcript_hash().iter().all(|byte| *byte == 0)
                    && SessionProvider::<P>::transcript_hash(group)? != metadata.transcript_hash()
                {
                    return Err(SecureCommunicationError::Conflict);
                }
                true
            }
            None => false,
        };
        let key_package_ref = provider
            .key_package_ref
            .as_ref()
            .map(SessionProvider::<P>::key_package_ref_bytes)
            .transpose()?;
        validate_key_package_state(
            &provider.provider,
            self.role,
            group_present,
            provider.key_package_ref.as_ref(),
        )?;
        Ok(CapturedSessionPersistence {
            metadata,
            group_present,
            pending,
            key_package_ref,
            seen_application: provider.seen_application.clone(),
        })
    }
}

impl<P> OpenMlsSession<P>
where
    P: OpenMlsProviderTrait<StorageProvider = MemoryStorage>,
{
    /// Exports the complete encrypted memory-provider candidate. Durable
    /// providers use [`Self::export_durable_state`] and keep provider rows in
    /// their transactional storage instead of duplicating them here.
    pub fn export_provider_snapshot(
        &self,
        trusted_receipt: &StorageCommitReceipt,
    ) -> SecureResult<OpenMlsProviderSnapshot> {
        let captured = self.capture_persistence_state()?;
        let provider = self.orchestrator.provider();
        let trusted_receipt_bytes = trusted_receipt.encode()?;
        let generation = captured.metadata.conversation_generation();
        snapshot::seal(SnapshotExportInput {
            identity: &self.local_identity,
            role: role_code(self.role),
            conversation_generation: generation,
            local_certificate_hash: captured.metadata.local_certificate_hash(),
            peer_certificate_hash: captured.metadata.peer_certificate_hash(),
            session_epoch: captured.metadata.epoch(),
            metadata: &captured.metadata,
            trusted_receipt: &trusted_receipt_bytes,
            group_id: if captured.group_present {
                &generation
            } else {
                &[]
            },
            group_present: captured.group_present,
            pending_commit: captured.pending.commit.as_deref(),
            key_package_ref: captured.key_package_ref.as_ref(),
            bootstrap_ack_wire: captured.pending.bootstrap_ack.as_deref(),
            commit_ack_wire: captured.pending.commit_ack.as_deref(),
            seen_application: &captured.seen_application,
            storage: provider.provider.storage(),
        })
    }
}

impl OpenMlsSession<StrictOpenMlsProvider> {
    /// Restores the standalone memory-provider candidate from a snapshot that
    /// is bound to a separately durable, rollback-aware aggregate receipt.
    #[expect(
        clippy::too_many_arguments,
        reason = "restore mirrors the explicit identity and trust boundary"
    )]
    pub fn restore_provider_snapshot(
        identity: Arc<crate::secure_communication::DeviceIdentity>,
        peer_certificate: &[u8],
        peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
        peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
        predecessor: Option<&DeviceCertificateV1>,
        current_slot: u64,
        role: SessionRole,
        expected_metadata: &MlsSessionSnapshot,
        trusted_receipt: &StorageCommitReceipt,
        snapshot_bytes: &[u8],
    ) -> SecureResult<Self> {
        let context = authenticate_restore_context(
            identity,
            peer_certificate,
            peer_leaf_signature_public_key,
            peer_trusted_root_public_key,
            predecessor,
            current_slot,
            role,
            expected_metadata,
        )?;
        let restored = snapshot::open(
            &context.identity,
            role_code(role),
            expected_metadata.conversation_generation(),
            expected_metadata.local_certificate_hash(),
            expected_metadata.peer_certificate_hash(),
            expected_metadata,
            &trusted_receipt.encode()?,
            snapshot_bytes,
        )?;
        let expected_group_id = expected_metadata.conversation_generation();
        let expected_group_id = if restored.group_present {
            expected_group_id.as_slice()
        } else {
            &[]
        };
        if restored.trusted_receipt != *trusted_receipt
            || restored.group_id.as_slice() != expected_group_id
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let provider = StrictOpenMlsProvider::from_storage(restored.storage);
        restore_session(
            provider,
            context,
            RestoredSessionRuntime {
                metadata: restored.metadata,
                group_present: restored.group_present,
                pending_commit: restored.pending_commit.map(|bytes| bytes.to_vec()),
                key_package_ref: restored.key_package_ref,
                bootstrap_ack_wire: restored.bootstrap_ack_wire.map(|bytes| bytes.to_vec()),
                commit_ack_wire: restored.commit_ack_wire.map(|bytes| bytes.to_vec()),
                seen_application: restored.seen_application,
            },
        )
    }
}

impl From<RuntimeSnapshotRestoreOutput> for RestoredSessionRuntime {
    fn from(restored: RuntimeSnapshotRestoreOutput) -> Self {
        Self {
            metadata: restored.metadata,
            group_present: restored.group_present,
            pending_commit: restored.pending_commit.map(|bytes| bytes.to_vec()),
            key_package_ref: restored.key_package_ref,
            bootstrap_ack_wire: restored.bootstrap_ack_wire.map(|bytes| bytes.to_vec()),
            commit_ack_wire: restored.commit_ack_wire.map(|bytes| bytes.to_vec()),
            seen_application: restored.seen_application,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "authentication validates every independent trust input"
)]
fn authenticate_restore_context(
    identity: Arc<crate::secure_communication::DeviceIdentity>,
    peer_certificate: &[u8],
    peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
    predecessor: Option<&DeviceCertificateV1>,
    current_slot: u64,
    role: SessionRole,
    expected_metadata: &MlsSessionSnapshot,
) -> SecureResult<AuthenticatedRestoreContext> {
    if peer_certificate.is_empty() || peer_certificate.len() > MAX_DEVICE_CERTIFICATE_BYTES {
        return Err(SecureCommunicationError::InvalidLength);
    }
    if current_slot < expected_metadata.last_update_slot() {
        return Err(SecureCommunicationError::Conflict);
    }
    let anchor = RootTrustAnchor::from_trusted_public_key(peer_trusted_root_public_key)?;
    let local = local_binding_for_identity(&identity, current_slot)?;
    let peer = MlsCredentialBinding::validate_peer(
        peer_certificate,
        &peer_leaf_signature_public_key,
        current_slot,
        &anchor,
        predecessor,
    )?;
    if expected_metadata.local_certificate_hash() != local.certificate_hash()?
        || expected_metadata.peer_certificate_hash() != peer.certificate_hash()?
    {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    MlsSessionState::from_snapshot(expected_metadata.clone())?;
    Ok(AuthenticatedRestoreContext {
        identity,
        local,
        peer,
        role,
    })
}

fn restore_session<P: OpenMlsProviderTrait>(
    provider: P,
    context: AuthenticatedRestoreContext,
    runtime: RestoredSessionRuntime,
) -> SecureResult<OpenMlsSession<P>> {
    provider
        .crypto()
        .supports(REQUIRED_CIPHERSUITE)
        .map_err(|_| SecureCommunicationError::UnsupportedSuite)?;
    if context.role.is_initiator() && runtime.bootstrap_ack_wire.is_some() {
        return Err(SecureCommunicationError::Conflict);
    }
    let group = if runtime.group_present {
        let group_id = GroupId::from_slice(&runtime.metadata.conversation_generation());
        let group = MlsGroup::load(provider.storage(), &group_id)
            .map_err(|_| SecureCommunicationError::StorageCorrupt)?
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        SessionProvider::<P>::validate_group_members(&group, &context.local, &context.peer)?;
        if group.epoch().as_u64() != runtime.metadata.epoch()
            || group.pending_commit().is_some()
                != (runtime.metadata.phase() == MlsSessionPhase::CommitPending)
            || SessionProvider::<P>::transcript_hash(&group)? != runtime.metadata.transcript_hash()
        {
            return Err(SecureCommunicationError::Conflict);
        }
        Some(group)
    } else {
        if runtime.metadata.phase() != MlsSessionPhase::PendingBootstrap {
            return Err(SecureCommunicationError::Conflict);
        }
        None
    };
    let key_package_ref = runtime
        .key_package_ref
        .map(|reference| key_package_ref_from_bytes(&reference))
        .transpose()?;
    validate_key_package_state(
        &provider,
        context.role,
        runtime.group_present,
        key_package_ref.as_ref(),
    )?;

    let pending_for_provider = runtime.pending_commit.clone();
    let seen_application_set = runtime
        .seen_application
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    let state = MlsSessionState::from_snapshot(runtime.metadata.clone())?;
    let provider_state = SessionProvider {
        provider,
        signer: MlsDeviceSigner::new(Arc::clone(&context.identity)),
        local: context.local,
        peer: context.peer,
        conversation_generation: runtime.metadata.conversation_generation(),
        target_epoch: runtime.metadata.epoch(),
        role: context.role,
        group,
        pending_commit: pending_for_provider,
        key_package_ref,
        seen_application: runtime.seen_application,
        seen_application_set,
    };
    let mut orchestrator = MlsTwoMemberOrchestrator::new(provider_state, state);
    orchestrator.restore_pending_wire_snapshot(MlsPendingWireSnapshot {
        bootstrap_ack: runtime.bootstrap_ack_wire,
        commit: runtime.pending_commit,
        commit_ack: runtime.commit_ack_wire,
    })?;
    Ok(OpenMlsSession {
        orchestrator,
        local_identity: context.identity,
        role: context.role,
    })
}

pub(super) fn key_package_ref_from_bytes(
    bytes: &[u8; KEY_PACKAGE_REF_BYTES],
) -> SecureResult<KeyPackageRef> {
    let encoded = VLBytes::new(bytes.to_vec())
        .tls_serialize_detached()
        .map_err(|_| SecureCommunicationError::NonCanonical)?;
    KeyPackageRef::tls_deserialize_exact(&encoded)
        .map_err(|_| SecureCommunicationError::NonCanonical)
}

fn validate_key_package_state<P: OpenMlsProviderTrait>(
    provider: &P,
    role: SessionRole,
    group_present: bool,
    reference: Option<&KeyPackageRef>,
) -> SecureResult {
    let stored = reference
        .map(|reference| {
            provider
                .storage()
                .key_package::<_, KeyPackageBundle>(reference)
                .map_err(|_| SecureCommunicationError::StorageCorrupt)
        })
        .transpose()?
        .flatten();
    match (group_present, role, reference.is_some(), stored.is_some()) {
        (true, _, true, false) => Ok(()),
        (true, _, _, _) => Err(SecureCommunicationError::Conflict),
        (false, SessionRole::Initiator, false, false) => Ok(()),
        (false, SessionRole::Initiator, _, _) => Err(SecureCommunicationError::Conflict),
        (false, SessionRole::Recipient, true, true) => Ok(()),
        (false, SessionRole::Recipient, _, _) => Err(SecureCommunicationError::Conflict),
    }
}

fn role_code(role: SessionRole) -> u8 {
    if role.is_initiator() {
        snapshot::role_initiator()
    } else {
        snapshot::role_recipient()
    }
}
