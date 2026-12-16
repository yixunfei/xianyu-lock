//! Product adapter for the dependency-minimal secure communication core.
//!
//! The protocol, store and transport contracts live in the sibling rlib.
//! This module preserves the product API while retaining the native FFI
//! adapter in the only staticlib/cdylib crate.

pub use cipher_vault_secure_comm_core::secure_communication::*;

mod background_call;
pub(crate) use background_call::dispatch as dispatch_background;
pub(crate) mod attachment_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod attachment_native;

pub(crate) mod checkpoint_host;
mod clock_guard;
#[cfg(feature = "secure-communication-durable-provider")]
pub(crate) mod checkpoint_runtime_probe;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod ciphertext_catalog_store;
pub(crate) mod device_key_host;
mod direct_ffi;
#[cfg(feature = "secure-communication-durable-provider")]
pub mod durable_checkpoint_store;
pub(crate) mod durable_identity_ffi;
#[cfg(test)]
mod durable_identity_ffi_tests;
#[cfg(feature = "secure-communication-durable-provider")]
pub(crate) mod durable_identity_store;
pub(crate) mod durable_job;
pub(crate) mod durable_pairing_ffi;
#[cfg(test)]
mod durable_pairing_ffi_tests;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider"
))]
pub mod durable_session_job;
pub(crate) mod durable_workflow_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) mod encrypted_store_runtime_probe;
mod ephemeral_ffi;
pub(crate) mod ffi;
pub(crate) mod identity_handle_registry;
mod inbox_catalog_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod inbox_catalog_policy;
pub(crate) mod invitation_exchange;
pub(crate) mod lan_ffi;
pub(crate) mod native_exports;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
pub(crate) mod pairing_ceremony;
mod pairing_setup_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
mod provider_runtime_probe;
pub(crate) mod provider_snapshot_ffi;
mod public_card_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
mod public_card_native;
mod public_reception_catalog_ffi;
#[cfg(test)]
mod runtime_boundary_tests;
pub(crate) mod runtime_capabilities;
pub(crate) mod runtime_contract;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod runtime_probe_diagnostics;
#[cfg(any(target_os = "android", test))]
mod runtime_surface_lease;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod send_catalog_anchor;
mod send_catalog_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod send_catalog_policy;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod send_catalog_store;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
mod send_origin;
pub(crate) mod session_ffi;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    target_os = "windows"
))]
mod windows_pairing_host;
#[cfg(all(
    feature = "secure-communication-durable-provider",
    target_os = "windows"
))]
mod windows_surface_probe;
