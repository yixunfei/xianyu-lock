//! Capability success contracts. A proof is an observed native operation, not
//! a feature flag, platform name, UI assertion, or a candidate test result.
use super::ffi;

pub(super) const DEVICE_KEY: u64 = 1 << 0;
pub(super) const ENCRYPTED_REOPEN: u64 = 1 << 1;
pub(super) const DURABLE_COMMIT: u64 = 1 << 2;
pub(super) const RETAINED_ANCHOR: u64 = 1 << 3;
pub(super) const IDENTITY_REOPEN: u64 = 1 << 4;
pub(super) const MLS_PROVIDER_READY: u64 = 1 << 5;
pub(super) const PROTECTED_IO: u64 = 1 << 6;
pub(super) const MONITORED_DISPLAY: u64 = 1 << 7;
pub(super) const INDEPENDENT_FRESHNESS: u64 = 1 << 8;
pub(super) const PROOF_COUNT: usize = 9;

pub(super) const STORAGE_PROOFS: u64 =
    DEVICE_KEY | ENCRYPTED_REOPEN | DURABLE_COMMIT | RETAINED_ANCHOR;
pub(crate) const LOCAL_STORAGE: u64 = ffi::CAPABILITY_DEVICE_KEY_BINDING
    | ffi::CAPABILITY_ENCRYPTED_STORAGE
    | ffi::CAPABILITY_DURABLE_PERSISTENCE;
pub(crate) const STRICT_CORE: u64 = LOCAL_STORAGE
    | ffi::CAPABILITY_IDENTITY_RECOVERY
    | ffi::CAPABILITY_ROLLBACK_PROTECTION
    | ffi::CAPABILITY_MLS_SESSION
    | ffi::CAPABILITY_PROTECTED_MESSAGE_IO
    | ffi::CAPABILITY_PROTECTED_SURFACE;

pub(crate) fn reject_transient_session() -> crate::error::NativeResult {
    Err(crate::error::NativeError::Unavailable)
}

/// File-backed authenticated anchors only prove consistency when the latest
/// anchor is retained. They cannot prove freshness after a coordinated restore.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RollbackScope {
    Unavailable = 0,
    RetainedAnchorOnly = 1,
    IndependentFreshness = 2,
}

// Each row is conjunctive. Missing native producers deliberately leave their
// proof absent; there is no public API accepting a proof mask from Dart.
pub(super) const CONTRACTS: &[(u64, u64)] = &[
    (ffi::CAPABILITY_DEVICE_KEY_BINDING, DEVICE_KEY),
    (
        ffi::CAPABILITY_ENCRYPTED_STORAGE,
        DEVICE_KEY | ENCRYPTED_REOPEN,
    ),
    (ffi::CAPABILITY_DURABLE_PERSISTENCE, STORAGE_PROOFS),
    (
        ffi::CAPABILITY_IDENTITY_RECOVERY,
        STORAGE_PROOFS | IDENTITY_REOPEN,
    ),
    (
        ffi::CAPABILITY_MLS_SESSION,
        STORAGE_PROOFS | IDENTITY_REOPEN | MLS_PROVIDER_READY,
    ),
    (
        ffi::CAPABILITY_PROTECTED_MESSAGE_IO,
        STORAGE_PROOFS | IDENTITY_REOPEN | MLS_PROVIDER_READY | PROTECTED_IO,
    ),
    (
        ffi::CAPABILITY_PROTECTED_SURFACE,
        STORAGE_PROOFS | IDENTITY_REOPEN | MLS_PROVIDER_READY | PROTECTED_IO | MONITORED_DISPLAY,
    ),
    (ffi::CAPABILITY_ROLLBACK_PROTECTION, STORAGE_PROOFS),
];

pub(super) fn capabilities(proofs: u64) -> u64 {
    CONTRACTS
        .iter()
        .filter(|(_, required)| proofs & required == *required)
        .fold(0, |bits, (bit, _)| bits | bit)
}

pub(super) fn rollback_scope(proofs: u64) -> RollbackScope {
    if proofs & STORAGE_PROOFS != STORAGE_PROOFS {
        RollbackScope::Unavailable
    } else if proofs & INDEPENDENT_FRESHNESS != 0 {
        RollbackScope::IndependentFreshness
    } else {
        RollbackScope::RetainedAnchorOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_core_capability_requires_every_native_success_condition() {
        assert_eq!(
            CONTRACTS.iter().fold(0, |bits, (bit, _)| bits | bit),
            STRICT_CORE
        );
        for (capability, required) in CONTRACTS {
            assert_eq!(capabilities(*required) & capability, *capability);
            for index in 0..PROOF_COUNT {
                if required & (1 << index) != 0 {
                    assert_eq!(capabilities(required & !(1 << index)) & capability, 0);
                }
            }
        }
    }

    #[test]
    fn local_rollback_capability_preserves_the_retained_anchor_scope() {
        assert_eq!(
            rollback_scope(STORAGE_PROOFS),
            RollbackScope::RetainedAnchorOnly
        );
        assert_eq!(
            capabilities(STORAGE_PROOFS) & ffi::CAPABILITY_ROLLBACK_PROTECTION,
            ffi::CAPABILITY_ROLLBACK_PROTECTION
        );
        assert_eq!(
            rollback_scope(STORAGE_PROOFS | INDEPENDENT_FRESHNESS),
            RollbackScope::IndependentFreshness
        );
    }
}
