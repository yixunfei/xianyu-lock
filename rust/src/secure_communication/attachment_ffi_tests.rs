use super::*;

fn result() -> AttachmentResult {
    AttachmentResult {
        size: size_of::<AttachmentResult>() as u32,
        version: 1,
        handle: 11,
        message: 12,
        length: 13,
        chunks: 14,
        next: 15,
        state: 16,
        reserved: 17,
        output_len: 18,
    }
}
fn request() -> AttachmentRequest {
    AttachmentRequest {
        size: size_of::<AttachmentRequest>() as u32,
        version: 1,
        operation: 0,
        reserved: 0,
        handle: 0,
        message: 0,
        index: 0,
        directory: std::ptr::null(),
        directory_len: 0,
        path: std::ptr::null(),
        path_len: 0,
        input: std::ptr::null(),
        input_len: 0,
        output: std::ptr::null_mut(),
        capacity: 0,
    }
}

#[test]
fn null_and_bad_headers_do_not_return_owned_handles() {
    let mut output = result();
    assert_eq!(
        unsafe { cvt_secure_communication_attachment(std::ptr::null(), &mut output) },
        NativeError::NullPointer.code()
    );
    let mut input = request();
    input.version = 99;
    assert_eq!(
        unsafe { cvt_secure_communication_attachment(&input, &mut output) },
        NativeError::InvalidParameter.code()
    );
    assert_eq!(
        (
            output.handle,
            output.message,
            output.length,
            output.output_len
        ),
        (0, 0, 0, 0)
    );
}

#[test]
fn reserved_request_fields_fail_without_dereferencing_buffers() {
    let mut input = request();
    input.reserved = 1;
    input.directory = std::ptr::dangling();
    input.directory_len = usize::MAX;
    let mut output = result();
    assert_eq!(
        unsafe { cvt_secure_communication_attachment(&input, &mut output) },
        NativeError::InvalidParameter.code()
    );
    assert_eq!(
        (output.handle, output.message, output.output_len),
        (0, 0, 0)
    );
}
