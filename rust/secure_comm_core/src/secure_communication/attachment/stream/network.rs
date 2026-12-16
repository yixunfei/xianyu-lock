//! Sequential upload journal. A pending PUT survives process death; a 404
//! never clears it. Only verified exact remote bytes may advance the cursor.
use super::*;

const NETWORK_RECORD: [u8; 16] = *b"cvt.att.network2";
const MAGIC: &[u8; 8] = b"CVTATN01";
const LENGTH: usize = 49;

impl<A: RollbackAnchorStore> AttachmentTransfer<A> {
    pub fn upload_state(&mut self, binding: &[u8; 32]) -> SecureResult<(u64, bool)> {
        self.require_status(AttachmentTransferStatus::Sending)?;
        if binding.iter().all(|byte| *byte == 0) {
            return Err(Error::InvalidParameter);
        }
        let bytes = match self.store.get(RecordDomain::Attachment, &NETWORK_RECORD) {
            Ok(bytes) => bytes,
            Err(Error::NotFound) => return Ok((0, false)),
            Err(error) => return Err(error),
        };
        if bytes.len() != LENGTH || &bytes[..8] != MAGIC || bytes[48] > 1 {
            return Err(Error::StorageCorrupt);
        }
        if &bytes[8..40] != binding {
            return Err(Error::Conflict);
        }
        let next = u64::from_be_bytes(bytes[40..48].try_into().unwrap());
        if next > self.manifest.chunk_count || (next == self.manifest.chunk_count && bytes[48] != 0)
        {
            return Err(Error::StorageCorrupt);
        }
        Ok((next, bytes[48] == 1))
    }

    pub fn begin_upload(&mut self, binding: &[u8; 32], index: u64) -> SecureResult {
        let (next, pending) = self.upload_state(binding)?;
        if index != next || pending || index >= self.manifest.chunk_count {
            return Err(Error::Conflict);
        }
        self.write_upload_state(binding, next, true)
    }

    pub fn abandon_unsent_upload(&mut self, binding: &[u8; 32], index: u64) -> SecureResult {
        let (next, pending) = self.upload_state(binding)?;
        if next != index || !pending {
            return Err(Error::Conflict);
        }
        self.write_upload_state(binding, next, false)
    }

    pub fn confirm_upload(&mut self, binding: &[u8; 32], index: u64) -> SecureResult {
        let (next, pending) = self.upload_state(binding)?;
        if index != next || !pending {
            return Err(Error::Conflict);
        }
        self.write_upload_state(binding, next + 1, false)
    }

    fn write_upload_state(&mut self, binding: &[u8; 32], next: u64, pending: bool) -> SecureResult {
        let mut bytes = [0; LENGTH];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..40].copy_from_slice(binding);
        bytes[40..48].copy_from_slice(&next.to_be_bytes());
        bytes[48] = u8::from(pending);
        self.store
            .put_or_replace(RecordDomain::Attachment, NETWORK_RECORD, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::Fixture;
    use super::*;

    #[test]
    fn pending_upload_survives_reopen_and_cannot_be_reissued_or_rebound() {
        let source = Fixture::new();
        let sender = Fixture::new();
        let path = source.directory.join("data.bin");
        fs::write(&path, b"123456789").unwrap();
        let mut send = sender.prepare(&path);
        send.begin_upload(&[8; 32], 0).unwrap();
        drop(send);
        let mut send = sender.recover().unwrap();
        assert_eq!(send.upload_state(&[8; 32]).unwrap(), (0, true));
        assert_eq!(send.begin_upload(&[8; 32], 0), Err(Error::Conflict));
        assert_eq!(send.upload_state(&[9; 32]), Err(Error::Conflict));
        send.confirm_upload(&[8; 32], 0).unwrap();
        drop(send);
        let mut send = sender.recover().unwrap();
        assert_eq!(send.upload_state(&[8; 32]).unwrap(), (1, false));
        assert_eq!(send.confirm_upload(&[8; 32], 0), Err(Error::Conflict));
    }
}
