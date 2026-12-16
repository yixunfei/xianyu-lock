#![allow(dead_code)]

use super::super::limits::MAX_BOOTSTRAP_BUNDLE_BYTES;

pub const DURABLE_JOB_ABI_VERSION: u32 = 1;
pub const COMMIT_NOT_APPLICABLE: u32 = 0;
pub const COMMIT_NOT_COMMITTED: u32 = 1;
pub const COMMIT_COMMITTED: u32 = 2;
pub const COMMIT_RECOVERY_REQUIRED: u32 = 3;
pub const MAX_DATABASE_PATH_BYTES: usize = 4096;
pub const MAX_JOB_OUTPUT_BYTES: usize = MAX_BOOTSTRAP_BUNDLE_BYTES;
pub const RECOVERY_TOKEN_BYTES: usize = 128;

pub const OP_RECIPIENT_KEY_PACKAGE: u32 = 1;
pub const OP_INITIATOR_BOOTSTRAP: u32 = 2;
pub const OP_RECIPIENT_JOIN: u32 = 3;
pub const OP_INITIATOR_BOOTSTRAP_ACK: u32 = 4;
pub const OP_APPLICATION_SEND: u32 = 5;
pub const OP_APPLICATION_RECEIVE: u32 = 6;
pub const OP_COMMIT_PREPARE: u32 = 7;
pub const OP_COMMIT_RECEIVE: u32 = 8;
pub const OP_COMMIT_ACK: u32 = 9;
pub const OP_SNAPSHOT_EXPORT: u32 = 10;
pub const OP_SNAPSHOT_RESTORE: u32 = 11;
pub const OP_OUTBOX_READ: u32 = 12;
pub const OP_COMMAND_RESULT_READ: u32 = 13;
pub const OP_OUTBOX_LIST: u32 = 14;
pub const OP_INBOX_RESULT_READ: u32 = 15;
pub const OP_UPDATE_REQUEST_SEND: u32 = 16;
pub const OP_UPDATE_REQUEST_RECEIVE: u32 = 17;

pub const STATUS_QUEUED: u32 = 1;
pub const STATUS_RUNNING: u32 = 2;
pub const STATUS_COMMITTING: u32 = 3;
pub const STATUS_SUCCEEDED: u32 = 4;
pub const STATUS_FAILED: u32 = 5;
pub const STATUS_CANCELLED: u32 = 6;
pub const STATUS_RESULT_TAKEN: u32 = 7;

pub const PHASE_QUEUED: u32 = 1;
pub const PHASE_PREFLIGHT: u32 = 2;
pub const PHASE_COMMITTING: u32 = 3;
pub const PHASE_COMPLETE: u32 = 4;

pub const CANCEL_ACCEPTED: u32 = 1;
pub const CANCEL_ALREADY_REQUESTED: u32 = 2;
pub const CANCEL_TOO_LATE: u32 = 3;
pub const CANCEL_TERMINAL: u32 = 4;

pub const RESULT_HAS_WIRE: u32 = 1 << 0;
pub const RESULT_HAS_RECEIPT: u32 = 1 << 1;
pub const RESULT_HAS_PRIMARY_OBJECT_ID: u32 = 1 << 2;
pub const RESULT_HAS_SECONDARY_OBJECT_ID: u32 = 1 << 3;
pub const RESULT_HAS_PROTOCOL_DIGEST: u32 = 1 << 4;
pub const RESULT_HAS_KEY_PACKAGE_REF: u32 = 1 << 5;
pub const RESULT_HAS_EPOCH: u32 = 1 << 6;
pub const RESULT_HAS_PROTECTED_MESSAGE: u32 = 1 << 7;
pub const RESULT_HAS_SESSION_PHASE: u32 = 1 << 8;
pub const RESULT_IS_RECOVERY_TOKEN: u32 = 1 << 9;
pub const RESULT_HAS_OUTBOX_HISTORY: u32 = 1 << 10;
pub const RESULT_UPDATE_DUE: u32 = 1 << 11;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum OperationKind {
    RecipientKeyPackage = OP_RECIPIENT_KEY_PACKAGE,
    InitiatorBootstrap = OP_INITIATOR_BOOTSTRAP,
    RecipientJoin = OP_RECIPIENT_JOIN,
    InitiatorBootstrapAck = OP_INITIATOR_BOOTSTRAP_ACK,
    ApplicationSend = OP_APPLICATION_SEND,
    ApplicationReceive = OP_APPLICATION_RECEIVE,
    CommitPrepare = OP_COMMIT_PREPARE,
    CommitReceive = OP_COMMIT_RECEIVE,
    CommitAck = OP_COMMIT_ACK,
    SnapshotExport = OP_SNAPSHOT_EXPORT,
    SnapshotRestore = OP_SNAPSHOT_RESTORE,
    OutboxRead = OP_OUTBOX_READ,
    CommandResultRead = OP_COMMAND_RESULT_READ,
    OutboxList = OP_OUTBOX_LIST,
    InboxResultRead = OP_INBOX_RESULT_READ,
    UpdateRequestSend = OP_UPDATE_REQUEST_SEND,
    UpdateRequestReceive = OP_UPDATE_REQUEST_RECEIVE,
}

impl OperationKind {
    pub(crate) fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            OP_RECIPIENT_KEY_PACKAGE => Self::RecipientKeyPackage,
            OP_INITIATOR_BOOTSTRAP => Self::InitiatorBootstrap,
            OP_RECIPIENT_JOIN => Self::RecipientJoin,
            OP_INITIATOR_BOOTSTRAP_ACK => Self::InitiatorBootstrapAck,
            OP_APPLICATION_SEND => Self::ApplicationSend,
            OP_APPLICATION_RECEIVE => Self::ApplicationReceive,
            OP_COMMIT_PREPARE => Self::CommitPrepare,
            OP_COMMIT_RECEIVE => Self::CommitReceive,
            OP_COMMIT_ACK => Self::CommitAck,
            OP_SNAPSHOT_EXPORT => Self::SnapshotExport,
            OP_SNAPSHOT_RESTORE => Self::SnapshotRestore,
            OP_OUTBOX_READ => Self::OutboxRead,
            OP_COMMAND_RESULT_READ => Self::CommandResultRead,
            OP_OUTBOX_LIST => Self::OutboxList,
            OP_INBOX_RESULT_READ => Self::InboxResultRead,
            OP_UPDATE_REQUEST_SEND => Self::UpdateRequestSend,
            OP_UPDATE_REQUEST_RECEIVE => Self::UpdateRequestReceive,
            _ => return None,
        })
    }

    pub(crate) const fn creates_session(self) -> bool {
        matches!(self, Self::RecipientKeyPackage | Self::InitiatorBootstrap)
    }

    pub(crate) const fn journals_result(self) -> bool {
        matches!(
            self as u32,
            OP_INITIATOR_BOOTSTRAP
                ..=OP_COMMIT_ACK | OP_UPDATE_REQUEST_SEND | OP_UPDATE_REQUEST_RECEIVE
        )
    }

    pub(crate) const fn reads_command(self) -> bool {
        matches!(self, Self::CommandResultRead | Self::InboxResultRead)
    }
}

#[repr(C)]
pub struct DurableJobStartRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub operation: u32,
    pub role: u8,
    pub reserved_bytes: [u8; 3],
    pub local_identity_handle: u64,
    /// Opaque durable pairing admission. This is the only source of peer
    /// certificate, trusted root, MLS leaf and predecessor material for a
    /// session job. It must be zero for local KeyPackage publication and
    /// nonzero for every peer-bound operation.
    pub admission_handle: u64,
    pub database_path: *const u8,
    pub database_path_len: usize,
    pub conversation_generation: *const u8,
    pub current_slot: u64,
    pub update_slot: u64,
    pub initial_epoch: u64,
    pub input: *const u8,
    pub input_len: usize,
    pub plaintext_handle: u64,
    /// Nonzero stable ID for each peer mutation or command-result lookup.
    /// Read-only snapshot/outbox and local publication requests require zero.
    pub command_id: [u8; 16],
}

#[repr(C)]
pub struct DurableJobStartResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub job_handle: u64,
}

#[repr(C)]
pub struct DurableJobRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub job_handle: u64,
}

#[repr(C)]
pub struct DurableJobPollResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub operation: u32,
    pub status: u32,
    pub phase: u32,
    pub error_code: i32,
    pub result_flags: u32,
    /// COMMIT_* outcome in ABI v1, independent of worker status and phase.
    pub commit_outcome: u32,
    pub result_bytes: u64,
}

#[repr(C)]
pub struct DurableJobCancelResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub disposition: u32,
    pub reserved_u32: u32,
}

#[repr(C)]
pub struct DurableJobTakeResultRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub job_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_length: *mut usize,
}

#[repr(C)]
pub struct DurableJobTakeResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub operation: u32,
    pub result_flags: u32,
    pub receipt: [u8; 48],
    pub primary_object_id: [u8; 32],
    pub secondary_object_id: [u8; 32],
    pub protocol_digest: [u8; 32],
    pub key_package_ref: [u8; 32],
    pub epoch: u64,
    pub protected_message_handle: u64,
    pub protected_message_length: u64,
    pub protected_message_protection: u8,
    pub session_phase: u8,
    pub reserved_bytes: [u8; 6],
}

impl DurableJobStartResultV1 {
    pub(crate) fn reset_payload(&mut self) {
        self.job_handle = 0;
    }
}

impl DurableJobPollResultV1 {
    pub(crate) fn reset_payload(&mut self) {
        self.operation = 0;
        self.status = 0;
        self.phase = 0;
        self.error_code = 0;
        self.result_flags = 0;
        self.commit_outcome = COMMIT_NOT_APPLICABLE;
        self.result_bytes = 0;
    }
}

impl DurableJobCancelResultV1 {
    pub(crate) fn reset_payload(&mut self) {
        self.disposition = 0;
        self.reserved_u32 = 0;
    }
}

impl DurableJobTakeResultV1 {
    pub(crate) fn reset_payload(&mut self) {
        self.operation = 0;
        self.result_flags = 0;
        self.receipt = [0; 48];
        self.primary_object_id = [0; 32];
        self.secondary_object_id = [0; 32];
        self.protocol_digest = [0; 32];
        self.key_package_ref = [0; 32];
        self.epoch = 0;
        self.protected_message_handle = 0;
        self.protected_message_length = 0;
        self.protected_message_protection = 0;
        self.session_phase = 0;
        self.reserved_bytes = [0; 6];
    }
}
