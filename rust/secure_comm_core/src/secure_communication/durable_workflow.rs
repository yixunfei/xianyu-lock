//! Encrypted restart index. Intent publication precedes MLS mutation; completion
//! follows its SQL checkpoint. An incomplete intent is never a retry instruction.

use std::collections::BTreeMap;
use zeroize::Zeroizing;

use super::codec::{Reader, Writer, nonzero_id};
use super::{
    DurableIdentityRegistry, FileDurabilityBarrier, RecordDomain, RollbackAnchorStore,
    SecureCommunicationError, SecureResult,
};

const RECORD_ID: [u8; 16] = *b"cvt.workflow/001";
const MAGIC: &[u8; 8] = b"CVTWFL01";
pub const MAX_DURABLE_WORKFLOWS: usize = 32;
pub const MAX_WORKFLOW_PATH_BYTES: usize = 4096;
const MAX_BYTES: usize = MAX_DURABLE_WORKFLOWS * (MAX_WORKFLOW_PATH_BYTES + 160) + 16;

#[path = "durable_public_card_workflow.rs"]
mod public_card;

#[derive(Clone, Eq, PartialEq)]
pub struct DurableWorkflowEntry {
    pub conversation_generation: [u8; 16],
    pub admission_id: [u8; 16],
    pub role: u8,
    pub database_path: String,
    pub command_id: [u8; 16],
    pub operation: u32,
    /// Keyed digest remains inside native encrypted storage.
    pub request_digest: [u8; 32],
    pub base_receipt: [u8; 48],
    pub completed: bool,
    pub aborted: bool,
}

impl DurableWorkflowEntry {
    fn validate(&self) -> SecureResult {
        nonzero_id(&self.conversation_generation)?;
        nonzero_id(&self.admission_id)?;
        nonzero_id(&self.command_id)?;
        if !(1..=2).contains(&self.role)
            || !matches!(self.operation, 2..=9 | 16 | 17)
            || self.database_path.is_empty()
            || self.database_path.len() > MAX_WORKFLOW_PATH_BYTES
            || self.database_path.contains('\0')
            || self.request_digest == [0; 32]
            || self.base_receipt == [0; 48]
            || (self.completed && self.aborted)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }

    fn same_session(&self, other: &Self) -> bool {
        self.conversation_generation == other.conversation_generation
            && self.admission_id == other.admission_id
            && self.role == other.role
            && self.database_path == other.database_path
    }

    fn encode(&self, writer: &mut Writer) -> SecureResult {
        self.validate()?;
        writer.put_fixed(&self.conversation_generation)?;
        writer.put_fixed(&self.admission_id)?;
        writer.put_u8(self.role)?;
        writer.put_string(&self.database_path, MAX_WORKFLOW_PATH_BYTES)?;
        writer.put_fixed(&self.command_id)?;
        writer.put_u32(self.operation)?;
        writer.put_fixed(&self.request_digest)?;
        writer.put_fixed(&self.base_receipt)?;
        writer.put_u8(if self.aborted {
            2
        } else {
            u8::from(self.completed)
        })
    }

    fn decode(reader: &mut Reader<'_>) -> SecureResult<Self> {
        let mut entry = Self {
            conversation_generation: reader.fixed()?,
            admission_id: reader.fixed()?,
            role: reader.u8()?,
            database_path: reader.string(MAX_WORKFLOW_PATH_BYTES)?,
            command_id: reader.fixed()?,
            operation: reader.u32()?,
            request_digest: reader.fixed()?,
            base_receipt: reader.fixed()?,
            completed: false,
            aborted: false,
        };
        match reader.u8()? {
            0 => {}
            1 => entry.completed = true,
            2 => entry.aborted = true,
            _ => return Err(SecureCommunicationError::NonCanonical),
        }
        entry.validate()?;
        Ok(entry)
    }
}

#[derive(Default)]
struct WorkflowCatalog(BTreeMap<[u8; 16], DurableWorkflowEntry>);

impl WorkflowCatalog {
    fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.fixed::<8>()? != *MAGIC || reader.u16()? != 1 {
            return Err(SecureCommunicationError::NonCanonical);
        }
        let count = usize::from(reader.u16()?);
        if count > MAX_DURABLE_WORKFLOWS {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        let mut catalog = Self::default();
        let mut previous = None;
        for _ in 0..count {
            let entry = DurableWorkflowEntry::decode(&mut reader)?;
            let id = entry.conversation_generation;
            if previous.is_some_and(|value| value >= id) {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous = Some(id);
            catalog.0.insert(id, entry);
        }
        reader.finish()?;
        Ok(catalog)
    }

    fn encode(&self) -> SecureResult<Zeroizing<Vec<u8>>> {
        let mut writer = Writer::new(MAX_BYTES);
        writer.put_fixed(MAGIC)?;
        writer.put_u16(1)?;
        writer.put_u16(self.0.len() as u16)?;
        for entry in self.0.values() {
            entry.encode(&mut writer)?;
        }
        Ok(Zeroizing::new(writer.finish()))
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableIdentityRegistry<A, B> {
    /// P0 gives each admitted peer one durable conversation and database.
    /// A different path cannot bypass SQL-local invitation consumption.
    pub fn verify_workflow_binding(
        &mut self,
        generation: &[u8; 16],
        admission: &[u8; 16],
        role: u8,
        path: &str,
    ) -> SecureResult<Option<DurableWorkflowEntry>> {
        let catalog = self.load_workflow_catalog()?;
        for entry in catalog.0.values() {
            if entry.conversation_generation == *generation {
                if entry.admission_id != *admission
                    || entry.role != role
                    || entry.database_path != path
                {
                    return Err(SecureCommunicationError::Conflict);
                }
            } else if entry.admission_id == *admission || entry.database_path == path {
                return Err(SecureCommunicationError::Conflict);
            }
        }
        Ok(catalog.0.get(generation).cloned())
    }

    pub fn begin_workflow_command(&mut self, entry: DurableWorkflowEntry) -> SecureResult {
        entry.validate()?;
        if entry.completed || entry.aborted {
            return Err(SecureCommunicationError::InvalidState);
        }
        self.verify_workflow_binding(
            &entry.conversation_generation,
            &entry.admission_id,
            entry.role,
            &entry.database_path,
        )?;
        self.publish_workflow_intent(entry)
    }

    fn publish_workflow_intent(&mut self, entry: DurableWorkflowEntry) -> SecureResult {
        let mut catalog = self.load_workflow_catalog()?;
        if let Some(previous) = catalog.0.get(&entry.conversation_generation) {
            if !previous.same_session(&entry) {
                return Err(SecureCommunicationError::Conflict);
            }
            if previous.command_id == entry.command_id {
                if previous.operation != entry.operation
                    || previous.request_digest != entry.request_digest
                {
                    return Err(SecureCommunicationError::Conflict);
                }
                if previous.completed || previous.base_receipt != entry.base_receipt {
                    return Err(SecureCommunicationError::Conflict);
                }
                if !previous.aborted {
                    return Ok(());
                }
            }
            if !previous.completed && !previous.aborted {
                return Err(SecureCommunicationError::Conflict);
            }
        } else if catalog.0.len() >= MAX_DURABLE_WORKFLOWS {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        catalog.0.insert(entry.conversation_generation, entry);
        self.publish_workflow_catalog(&catalog)
    }

    /// Only the native executor calls this after authenticating a committed
    /// command outcome. Recovering an older command never replaces the latest.
    pub fn complete_workflow_command(
        &mut self,
        generation: &[u8; 16],
        command: &[u8; 16],
    ) -> SecureResult {
        self.settle_workflow_command(generation, command, true)
    }

    /// Called only after the native executor proves that the SQL checkpoint
    /// is unchanged and the attempted command has no committed outcome.
    pub fn abort_workflow_command(
        &mut self,
        generation: &[u8; 16],
        command: &[u8; 16],
    ) -> SecureResult {
        self.settle_workflow_command(generation, command, false)
    }

    fn settle_workflow_command(
        &mut self,
        generation: &[u8; 16],
        command: &[u8; 16],
        completed: bool,
    ) -> SecureResult {
        let mut catalog = self.load_workflow_catalog()?;
        let Some(entry) = catalog.0.get_mut(generation) else {
            return Ok(());
        };
        if entry.command_id != *command || entry.completed || entry.aborted {
            return Ok(());
        }
        entry.completed = completed;
        entry.aborted = !completed;
        self.publish_workflow_catalog(&catalog)
    }

    pub fn workflow_at(
        &mut self,
        index: usize,
        expected_generation: u64,
    ) -> SecureResult<Option<DurableWorkflowEntry>> {
        self.verify_anchor()?;
        if index > MAX_DURABLE_WORKFLOWS || (index != 0 && expected_generation == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if expected_generation != 0 && expected_generation != self.generation() {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(self.load_workflow_catalog()?.0.values().nth(index).cloned())
    }

    pub fn workflow_for_session(
        &mut self,
        generation: &[u8; 16],
    ) -> SecureResult<Option<DurableWorkflowEntry>> {
        Ok(self.load_workflow_catalog()?.0.get(generation).cloned())
    }

    fn load_workflow_catalog(&mut self) -> SecureResult<WorkflowCatalog> {
        match self.store.get(RecordDomain::Workflow, &RECORD_ID) {
            Ok(encoded) => WorkflowCatalog::decode(&encoded),
            Err(SecureCommunicationError::NotFound) => Ok(WorkflowCatalog::default()),
            Err(error) => Err(error),
        }
    }

    fn publish_workflow_catalog(&mut self, catalog: &WorkflowCatalog) -> SecureResult {
        self.store
            .put_or_replace(RecordDomain::Workflow, RECORD_ID, &catalog.encode()?)
    }
}
