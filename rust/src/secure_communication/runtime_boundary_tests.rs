use super::{durable_identity_ffi as identity, durable_job::abi::*, native_exports as exports};
use crate::error::NativeError;

#[test]
fn product_job_cannot_bypass_runtime_admission_even_when_features_are_linked() {
    let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
    // Integer/pointer-only ABI records admit an all-zero initialized value.
    let mut request: DurableJobStartRequestV1 = unsafe { std::mem::zeroed() };
    request.struct_size = size_of::<DurableJobStartRequestV1>() as u32;
    request.abi_version = DURABLE_JOB_ABI_VERSION;
    let mut result: DurableJobStartResultV1 = unsafe { std::mem::zeroed() };
    result.struct_size = size_of::<DurableJobStartResultV1>() as u32;
    result.abi_version = DURABLE_JOB_ABI_VERSION;
    result.job_handle = u64::MAX;
    assert_eq!(
        unsafe { exports::cvt_secure_communication_durable_job_start(&request, &mut result) },
        NativeError::Unavailable.code()
    );
    assert_eq!(result.job_handle, 0);
}

#[test]
fn product_identity_without_storage_evidence_clears_results_and_creates_nothing() {
    let _host = crate::secure_communication::checkpoint_host::tests::lock_test_host();
    super::runtime_capabilities::cvt_secure_communication_runtime_revoke();
    let mut request: identity::DurableIdentityCreateRequestV1 = unsafe { std::mem::zeroed() };
    request.struct_size = size_of::<identity::DurableIdentityCreateRequestV1>() as u32;
    request.abi_version = identity::ABI_VERSION;
    let mut result: identity::DurableIdentityResultV1 = unsafe { std::mem::zeroed() };
    result.struct_size = size_of::<identity::DurableIdentityResultV1>() as u32;
    result.abi_version = identity::ABI_VERSION;
    result.identity_handle = u64::MAX;
    assert_eq!(
        unsafe {
            identity::cvt_secure_communication_durable_identity_create(&request, &mut result)
        },
        NativeError::Unavailable.code()
    );
    assert_eq!(result.identity_handle, 0);
}

#[test]
fn product_transient_sessions_cannot_advance_without_a_durable_transaction() {
    assert_eq!(
        unsafe {
            exports::cvt_secure_communication_mls_session_create(
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        },
        NativeError::Unavailable.code()
    );
    assert_eq!(
        exports::cvt_secure_communication_mls_provider_available(),
        0
    );
}
