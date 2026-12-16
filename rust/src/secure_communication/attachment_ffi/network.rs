use super::{AttachmentRequest, AttachmentResult};
use crate::error::{NativeError, NativeResult};
use crate::secure_communication::{attachment_native, ffi::map_error};

pub(super) unsafe fn execute(
    request: &AttachmentRequest,
    result: &mut AttachmentResult,
) -> NativeResult {
    if request.operation == 20 {
        result.state = attachment_native::with_transfer(request.handle, |transfer| {
            transfer
                .has_received_chunk(request.index)
                .map(u32::from)
                .map_err(map_error)
        })?;
        return Ok(());
    }
    if request.operation == 16 {
        if request.output.is_null() || request.capacity != 20 {
            return Err(NativeError::InvalidLength);
        }
        let metadata = attachment_native::with_transfer(request.handle, |transfer| {
            result.length = transfer.declared_length();
            result.chunks = transfer.chunk_count();
            result.state = transfer.status() as u32;
            let mut bytes = [0; 20];
            bytes[..16].copy_from_slice(&transfer.file_id());
            bytes[16..].copy_from_slice(&transfer.chunk_size().to_be_bytes());
            Ok(bytes)
        })?;
        unsafe {
            std::ptr::copy_nonoverlapping(metadata.as_ptr(), request.output, metadata.len());
        }
        result.output_len = metadata.len();
        return Ok(());
    }
    if request.input.is_null() || request.input_len != 32 {
        return Err(NativeError::InvalidLength);
    }
    let binding: [u8; 32] = unsafe { std::slice::from_raw_parts(request.input, 32) }
        .try_into()
        .unwrap();
    attachment_native::with_transfer(request.handle, |transfer| {
        match request.operation {
            17 => {
                let (next, pending) = transfer.upload_state(&binding).map_err(map_error)?;
                result.next = next;
                result.state = u32::from(pending);
            }
            18 => transfer
                .begin_upload(&binding, request.index)
                .map_err(map_error)?,
            21 => transfer
                .abandon_unsent_upload(&binding, request.index)
                .map_err(map_error)?,
            19 => transfer
                .confirm_upload(&binding, request.index)
                .map_err(map_error)?,
            _ => return Err(NativeError::InvalidParameter),
        }
        Ok(())
    })
}
