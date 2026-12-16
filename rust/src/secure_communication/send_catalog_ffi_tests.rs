use super::with_hosts;
use crate::error::NativeError;
use crate::secure_communication::{runtime_capabilities as runtime, send_catalog_ffi::*};

struct Call {
    kind: CatalogKind,
    request: CatalogRequestV1,
    result: CatalogResultV1,
    _path: Vec<u8>,
    output: Vec<u8>,
}

impl Call {
    fn read(path: &std::path::Path) -> Self {
        let path = path.to_str().unwrap().as_bytes().to_vec();
        let mut output = vec![0xa5; 16 * 1024 * 1024];
        Self {
            kind: CatalogKind::Send,
            request: CatalogRequestV1 {
                size: size_of::<CatalogRequestV1>() as u32,
                version: 1,
                operation: 1,
                reserved: 0,
                directory: path.as_ptr(),
                directory_len: path.len(),
                expected_generation: 0,
                input: std::ptr::null(),
                input_len: 0,
                output: output.as_mut_ptr(),
                output_capacity: output.len(),
            },
            result: CatalogResultV1 {
                size: size_of::<CatalogResultV1>() as u32,
                version: 1,
                generation: u64::MAX,
                output_len: usize::MAX,
            },
            _path: path,
            output,
        }
    }

    fn invoke(&mut self) -> i32 {
        unsafe {
            match self.kind {
                CatalogKind::Inbox => crate::secure_communication::inbox_catalog_ffi::cvt_secure_communication_inbox_catalog(&self.request, &mut self.result),
                CatalogKind::PublicReception => crate::secure_communication::public_reception_catalog_ffi::cvt_secure_communication_public_reception_catalog(&self.request, &mut self.result),
                CatalogKind::Send => cvt_secure_communication_send_catalog(&self.request, &mut self.result),
            }
        }
    }

    fn write(&mut self, expected: u64, bytes: &[u8]) -> i32 {
        self.request.operation = 2;
        self.request.expected_generation = expected;
        self.request.input = bytes.as_ptr();
        self.request.input_len = bytes.len();
        self.request.output = std::ptr::null_mut();
        self.request.output_capacity = 0;
        let code = self.invoke();
        self.request.input = std::ptr::null();
        code
    }
}

fn admit() {
    runtime::cvt_secure_communication_runtime_revoke();
    assert!(runtime::storage_verified(
        runtime::begin_storage_probe().unwrap(),
        false
    ));
}

#[path = "inbox_catalog_ffi_tests.rs"]
mod inbox_tests;
#[path = "public_reception_catalog_ffi_tests.rs"]
mod public_reception_tests;

#[test]
fn catalog_ffi_rejects_bad_headers_lengths_and_relative_paths_without_io() {
    with_hosts(|fixture| {
        let mut call = Call::read(&fixture.directory);
        call.request.version = 2;
        assert_eq!(call.invoke(), NativeError::InvalidParameter.code());
        call.request.version = 1;
        call.request.output_capacity -= 1;
        assert_eq!(call.invoke(), NativeError::InvalidLength.code());
        let mut relative = Call::read(std::path::Path::new("relative"));
        assert_eq!(relative.invoke(), NativeError::InvalidParameter.code());
        assert!(!fixture.directory.exists());
    });
}

#[test]
fn catalog_ffi_revocation_clears_results_and_never_initializes_storage() {
    with_hosts(|fixture| {
        runtime::cvt_secure_communication_runtime_revoke();
        let mut call = Call::read(&fixture.directory);
        assert_eq!(call.invoke(), NativeError::Unavailable.code());
        assert_eq!(call.result.generation, 0);
        assert_eq!(call.result.output_len, 0);
        assert!(call.output.iter().all(|byte| *byte == 0xa5));
        assert_eq!(call.write(0, b"pending"), NativeError::Unavailable.code());
        assert!(!fixture.directory.exists());
    });
}

#[test]
#[cfg(any(target_os = "windows", target_os = "android"))]
fn catalog_ffi_admitted_round_trip_stale_cas_and_revoked_write() {
    with_hosts(|fixture| {
        admit();
        let mut call = Call::read(&fixture.directory);
        assert_eq!(call.invoke(), 0);
        assert_eq!(call.result.generation, 0);
        assert_eq!(call.result.output_len, 0);
        let payload =
            super::policy_tests::catalog(vec![super::policy_tests::record("invitation", 12)]);
        assert_eq!(call.write(0, &payload), 0);
        let generation = call.result.generation;
        assert!(generation > 0);
        assert_ne!(call.write(0, b"stale"), 0);
        let mut reopened = Call::read(&fixture.directory);
        assert_eq!(reopened.invoke(), 0);
        assert_eq!(reopened.result.generation, generation);
        assert_eq!(&reopened.output[..reopened.result.output_len], payload);
        runtime::cvt_secure_communication_runtime_revoke();
        assert_eq!(
            call.write(generation, b"accepted"),
            NativeError::Unavailable.code()
        );
        assert_eq!(&**fixture.open().read().unwrap().1, payload);
    });
}
