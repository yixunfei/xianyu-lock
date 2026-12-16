use std::rc::Rc;

use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};
use rusqlite::Connection;

use crate::error::DurableStorageError;

#[derive(Default)]
pub(crate) struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

pub struct DurableOpenMlsStorage {
    connection: Rc<Connection>,
    inner: SqliteStorageProvider<JsonCodec, Rc<Connection>>,
}

impl DurableOpenMlsStorage {
    pub(crate) fn new(connection: Rc<Connection>) -> Self {
        let inner = SqliteStorageProvider::new(Rc::clone(&connection));
        Self { connection, inner }
    }

    pub(crate) fn connection(&self) -> &Connection {
        self.connection.as_ref()
    }

    pub(crate) fn require_transaction(&self) -> Result<(), DurableStorageError> {
        if self.connection.is_autocommit() {
            Err(DurableStorageError::AccessOutsideTransaction)
        } else {
            Ok(())
        }
    }
}

macro_rules! delegate_write {
    (
        $name:ident,
        [$($type:ident : $bound:ident),+],
        [$($argument:ident : $argument_type:ident),+]
    ) => {
        fn $name<$($type: traits::$bound<CURRENT_VERSION>),+>(
            &self,
            $($argument: &$argument_type),+
        ) -> Result<(), Self::Error> {
            self.require_transaction()?;
            self.inner.$name($($argument),+)?;
            Ok(())
        }
    };
}

macro_rules! delegate_optional {
    (
        $name:ident,
        [$($type:ident : $bound:ident),+],
        $argument:ident : $argument_type:ident,
        $result:ident
    ) => {
        fn $name<$($type: traits::$bound<CURRENT_VERSION>),+>(
            &self,
            $argument: &$argument_type,
        ) -> Result<Option<$result>, Self::Error> {
            self.require_transaction()?;
            Ok(self.inner.$name($argument)?)
        }
    };
}

macro_rules! delegate_delete {
    (
        $name:ident,
        [$($type:ident : $bound:ident),+],
        [$($argument:ident : $argument_type:ident),+]
    ) => {
        fn $name<$($type: traits::$bound<CURRENT_VERSION>),+>(
            &self,
            $($argument: &$argument_type),+
        ) -> Result<(), Self::Error> {
            self.require_transaction()?;
            self.inner.$name($($argument),+)?;
            Ok(())
        }
    };
}

impl StorageProvider<CURRENT_VERSION> for DurableOpenMlsStorage {
    type Error = DurableStorageError;

    delegate_write!(
        write_mls_join_config,
        [GroupId: GroupId, MlsGroupJoinConfig: MlsGroupJoinConfig],
        [group_id: GroupId, config: MlsGroupJoinConfig]
    );
    delegate_write!(
        append_own_leaf_node,
        [GroupId: GroupId, LeafNode: LeafNode],
        [group_id: GroupId, leaf_node: LeafNode]
    );
    delegate_write!(
        queue_proposal,
        [
            GroupId: GroupId,
            ProposalRef: ProposalRef,
            QueuedProposal: QueuedProposal
        ],
        [
            group_id: GroupId,
            proposal_ref: ProposalRef,
            proposal: QueuedProposal
        ]
    );
    delegate_write!(
        write_tree,
        [GroupId: GroupId, TreeSync: TreeSync],
        [group_id: GroupId, tree: TreeSync]
    );
    delegate_write!(
        write_interim_transcript_hash,
        [
            GroupId: GroupId,
            InterimTranscriptHash: InterimTranscriptHash
        ],
        [
            group_id: GroupId,
            interim_transcript_hash: InterimTranscriptHash
        ]
    );
    delegate_write!(
        write_context,
        [GroupId: GroupId, GroupContext: GroupContext],
        [group_id: GroupId, group_context: GroupContext]
    );
    delegate_write!(
        write_confirmation_tag,
        [GroupId: GroupId, ConfirmationTag: ConfirmationTag],
        [group_id: GroupId, confirmation_tag: ConfirmationTag]
    );
    delegate_write!(
        write_group_state,
        [GroupState: GroupState, GroupId: GroupId],
        [group_id: GroupId, group_state: GroupState]
    );
    delegate_write!(
        write_message_secrets,
        [GroupId: GroupId, MessageSecrets: MessageSecrets],
        [group_id: GroupId, message_secrets: MessageSecrets]
    );
    delegate_write!(
        write_resumption_psk_store,
        [GroupId: GroupId, ResumptionPskStore: ResumptionPskStore],
        [group_id: GroupId, resumption_psk_store: ResumptionPskStore]
    );
    delegate_write!(
        write_own_leaf_index,
        [GroupId: GroupId, LeafNodeIndex: LeafNodeIndex],
        [group_id: GroupId, own_leaf_index: LeafNodeIndex]
    );
    delegate_write!(
        write_group_epoch_secrets,
        [GroupId: GroupId, GroupEpochSecrets: GroupEpochSecrets],
        [group_id: GroupId, group_epoch_secrets: GroupEpochSecrets]
    );
    delegate_write!(
        write_signature_key_pair,
        [
            SignaturePublicKey: SignaturePublicKey,
            SignatureKeyPair: SignatureKeyPair
        ],
        [
            public_key: SignaturePublicKey,
            signature_key_pair: SignatureKeyPair
        ]
    );
    delegate_write!(
        write_encryption_key_pair,
        [EncryptionKey: EncryptionKey, HpkeKeyPair: HpkeKeyPair],
        [public_key: EncryptionKey, key_pair: HpkeKeyPair]
    );

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        self.require_transaction()?;
        self.inner
            .write_encryption_epoch_key_pairs(group_id, epoch, leaf_index, key_pairs)?;
        Ok(())
    }

    delegate_write!(
        write_key_package,
        [HashReference: HashReference, KeyPackage: KeyPackage],
        [hash_ref: HashReference, key_package: KeyPackage]
    );
    delegate_write!(
        write_psk,
        [PskId: PskId, PskBundle: PskBundle],
        [psk_id: PskId, psk: PskBundle]
    );

    delegate_optional!(
        mls_group_join_config,
        [GroupId: GroupId, MlsGroupJoinConfig: MlsGroupJoinConfig],
        group_id: GroupId,
        MlsGroupJoinConfig
    );

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.require_transaction()?;
        Ok(self.inner.own_leaf_nodes(group_id)?)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.require_transaction()?;
        Ok(self.inner.queued_proposal_refs(group_id)?)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        self.require_transaction()?;
        Ok(self.inner.queued_proposals(group_id)?)
    }

    delegate_optional!(
        tree,
        [GroupId: GroupId, TreeSync: TreeSync],
        group_id: GroupId,
        TreeSync
    );
    delegate_optional!(
        group_context,
        [GroupId: GroupId, GroupContext: GroupContext],
        group_id: GroupId,
        GroupContext
    );
    delegate_optional!(
        interim_transcript_hash,
        [
            GroupId: GroupId,
            InterimTranscriptHash: InterimTranscriptHash
        ],
        group_id: GroupId,
        InterimTranscriptHash
    );
    delegate_optional!(
        confirmation_tag,
        [GroupId: GroupId, ConfirmationTag: ConfirmationTag],
        group_id: GroupId,
        ConfirmationTag
    );
    delegate_optional!(
        group_state,
        [GroupState: GroupState, GroupId: GroupId],
        group_id: GroupId,
        GroupState
    );
    delegate_optional!(
        message_secrets,
        [GroupId: GroupId, MessageSecrets: MessageSecrets],
        group_id: GroupId,
        MessageSecrets
    );
    delegate_optional!(
        resumption_psk_store,
        [GroupId: GroupId, ResumptionPskStore: ResumptionPskStore],
        group_id: GroupId,
        ResumptionPskStore
    );
    delegate_optional!(
        own_leaf_index,
        [GroupId: GroupId, LeafNodeIndex: LeafNodeIndex],
        group_id: GroupId,
        LeafNodeIndex
    );
    delegate_optional!(
        group_epoch_secrets,
        [GroupId: GroupId, GroupEpochSecrets: GroupEpochSecrets],
        group_id: GroupId,
        GroupEpochSecrets
    );
    delegate_optional!(
        signature_key_pair,
        [
            SignaturePublicKey: SignaturePublicKey,
            SignatureKeyPair: SignatureKeyPair
        ],
        public_key: SignaturePublicKey,
        SignatureKeyPair
    );
    delegate_optional!(
        encryption_key_pair,
        [HpkeKeyPair: HpkeKeyPair, EncryptionKey: EncryptionKey],
        public_key: EncryptionKey,
        HpkeKeyPair
    );

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        self.require_transaction()?;
        Ok(self
            .inner
            .encryption_epoch_key_pairs(group_id, epoch, leaf_index)?)
    }

    delegate_optional!(
        key_package,
        [KeyPackageRef: HashReference, KeyPackage: KeyPackage],
        hash_ref: KeyPackageRef,
        KeyPackage
    );
    delegate_optional!(
        psk,
        [PskBundle: PskBundle, PskId: PskId],
        psk_id: PskId,
        PskBundle
    );

    delegate_delete!(
        remove_proposal,
        [GroupId: GroupId, ProposalRef: ProposalRef],
        [group_id: GroupId, proposal_ref: ProposalRef]
    );
    delegate_delete!(
        delete_own_leaf_nodes,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(
        delete_group_config,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(delete_tree, [GroupId: GroupId], [group_id: GroupId]);
    delegate_delete!(
        delete_confirmation_tag,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(
        delete_group_state,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(delete_context, [GroupId: GroupId], [group_id: GroupId]);
    delegate_delete!(
        delete_interim_transcript_hash,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(
        delete_message_secrets,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(
        delete_all_resumption_psk_secrets,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(
        delete_own_leaf_index,
        [GroupId: GroupId],
        [group_id: GroupId]
    );
    delegate_delete!(
        delete_group_epoch_secrets,
        [GroupId: GroupId],
        [group_id: GroupId]
    );

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.require_transaction()?;
        self.inner
            .clear_proposal_queue::<GroupId, ProposalRef>(group_id)?;
        Ok(())
    }

    delegate_delete!(
        delete_signature_key_pair,
        [SignaturePublicKey: SignaturePublicKey],
        [public_key: SignaturePublicKey]
    );
    delegate_delete!(
        delete_encryption_key_pair,
        [EncryptionKey: EncryptionKey],
        [public_key: EncryptionKey]
    );

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        self.require_transaction()?;
        self.inner
            .delete_encryption_epoch_key_pairs(group_id, epoch, leaf_index)?;
        Ok(())
    }

    delegate_delete!(
        delete_key_package,
        [KeyPackageRef: HashReference],
        [hash_ref: KeyPackageRef]
    );
    delegate_delete!(delete_psk, [PskKey: PskId], [psk_id: PskKey]);
}
