//! Short-lived native evidence. A compiled feature alone grants no capability.
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::{ffi, runtime_contract as contract};
use crate::error::{NativeError, NativeResult};

const TTL: Duration = Duration::from_secs(5);
static REVOCATION: AtomicU64 = AtomicU64::new(0);
#[derive(Default)]
struct Evidence {
    revision: u64,
    probe: u64,
    observed: [Option<Instant>; contract::PROOF_COUNT],
    #[cfg(any(target_os = "android", test))]
    surfaces: super::runtime_surface_lease::SurfaceLeases,
}

impl Evidence {
    fn revoke(&mut self) {
        self.revision = self.revision.saturating_add(1);
        self.observed.fill(None);
        #[cfg(any(target_os = "android", test))]
        self.surfaces.revoke();
    }

    #[cfg(any(feature = "secure-communication-durable-provider", test))]
    fn publish(&mut self, token: ProbeToken, proofs: u64) -> bool {
        if token.revision != self.revision
            || token.probe != self.probe
            || self.revision == u64::MAX
            || self.probe == u64::MAX
        {
            return false;
        }
        for (index, observed) in self.observed.iter_mut().enumerate() {
            if proofs & (1 << index) != 0 {
                *observed = Some(Instant::now());
            }
        }
        true
    }

    fn proofs(&self, now: Instant) -> u64 {
        let proofs = self
            .observed
            .iter()
            .enumerate()
            .fold(0, |bits, (index, observed)| {
                if observed
                    .and_then(|value| now.checked_duration_since(value))
                    .is_some_and(|age| age < TTL)
                {
                    bits | (1 << index)
                } else {
                    bits
                }
            });
        #[cfg(any(target_os = "android", test))]
        if self.surfaces.live(self.revision, self.probe, now, TTL) {
            return proofs | contract::MONITORED_DISPLAY;
        }
        proofs
    }
}

static VERIFIED_STORAGE: Mutex<Evidence> = Mutex::new(Evidence {
    revision: 0,
    probe: 0,
    observed: [None; contract::PROOF_COUNT],
    #[cfg(any(target_os = "android", test))]
    surfaces: super::runtime_surface_lease::SurfaceLeases::new(),
});

pub(crate) fn snapshot() -> u64 {
    let proofs = VERIFIED_STORAGE
        .lock()
        .ok()
        .map(|v| v.proofs(Instant::now()))
        .unwrap_or(0);
    ffi::CAPABILITIES | admitted(proofs)
}

fn admitted(proofs: u64) -> u64 {
    if !cfg!(all(
        feature = "secure-communication-durable-provider",
        any(target_os = "android", target_os = "windows")
    )) {
        return 0;
    }
    contract::capabilities(proofs)
}

#[derive(Clone, Copy)]
pub(crate) struct ProbeToken {
    revision: u64,
    probe: u64,
}

/// A refresh may renew evidence, but it cannot revive work from an earlier
/// security generation. Cleanup and committed-status polling need no lease.
#[derive(Clone, Copy)]
pub(crate) struct RuntimeLease {
    revision: u64,
    required: u64,
}

pub(crate) fn authorize(required: u64) -> NativeResult<RuntimeLease> {
    let evidence = VERIFIED_STORAGE
        .lock()
        .map_err(|_| NativeError::Unavailable)?;
    let lease = RuntimeLease {
        revision: evidence.revision,
        required,
    };
    lease.check(&evidence)?;
    Ok(lease)
}

impl RuntimeLease {
    fn check(&self, evidence: &Evidence) -> NativeResult {
        if self.revision == u64::MAX
            || evidence.revision != self.revision
            || self.required == 0
            || (ffi::CAPABILITIES | admitted(evidence.proofs(Instant::now()))) & self.required
                != self.required
        {
            return Err(NativeError::Unavailable);
        }
        Ok(())
    }

    pub(crate) fn revalidate(&self) -> NativeResult {
        let evidence = VERIFIED_STORAGE
            .lock()
            .map_err(|_| NativeError::Unavailable)?;
        self.check(&evidence)
    }

    pub(crate) fn is_revoked(&self) -> bool {
        let current = security_revision();
        current != self.revision || current == u64::MAX
    }

    /// Linearizes the short commit-admission transition with revocation. The
    /// caller must not perform I/O or call another runtime API inside `enter`.
    pub(crate) fn enter_commit<T>(
        &self,
        enter: impl FnOnce() -> NativeResult<T>,
    ) -> NativeResult<T> {
        let evidence = VERIFIED_STORAGE
            .lock()
            .map_err(|_| NativeError::Unavailable)?;
        self.check(&evidence)?;
        enter()
    }
}

pub(crate) fn security_revision() -> u64 {
    REVOCATION.load(Ordering::Acquire)
}

/// 0=unavailable, 1=latest local anchor must be retained, 2=independent freshness.
/// The default local policy requires scope 1; scope 2 is never inferred from it.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_rollback_scope() -> u32 {
    catch_unwind(AssertUnwindSafe(|| {
        let proofs = VERIFIED_STORAGE
            .lock()
            .map(|v| v.proofs(Instant::now()))
            .unwrap_or(0);
        if admitted(proofs) == 0 {
            return contract::RollbackScope::Unavailable as u32;
        }
        contract::rollback_scope(proofs) as u32
    }))
    .unwrap_or(contract::RollbackScope::Unavailable as u32)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn begin_storage_probe() -> Option<ProbeToken> {
    let mut evidence = VERIFIED_STORAGE.lock().ok()?;
    evidence.probe = evidence.probe.saturating_add(1);
    for index in 0..contract::PROOF_COUNT {
        if contract::STORAGE_PROOFS & (1 << index) != 0 || 1 << index == contract::MONITORED_DISPLAY
        {
            evidence.observed[index] = None;
        }
    }
    #[cfg(any(target_os = "android", test))]
    evidence.surfaces.revoke();
    Some(ProbeToken {
        revision: evidence.revision,
        probe: evidence.probe,
    })
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn storage_verified(token: ProbeToken, local_core_ready: bool) -> bool {
    let proofs = contract::STORAGE_PROOFS
        | if local_core_ready {
            contract::IDENTITY_REOPEN | contract::MLS_PROVIDER_READY | contract::PROTECTED_IO
        } else {
            0
        };
    VERIFIED_STORAGE
        .lock()
        .ok()
        .is_some_and(|mut value| value.publish(token, proofs))
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    not(target_os = "linux")
))]
pub(crate) fn identity_reopened(lease: RuntimeLease) -> NativeResult {
    let mut evidence = VERIFIED_STORAGE
        .lock()
        .map_err(|_| NativeError::Unavailable)?;
    lease.check(&evidence)?;
    let token = ProbeToken {
        revision: evidence.revision,
        probe: evidence.probe,
    };
    if !evidence.publish(token, contract::IDENTITY_REOPEN) {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    target_os = "windows"
))]
pub(crate) fn surface_verified(lease: RuntimeLease) -> NativeResult {
    let mut evidence = VERIFIED_STORAGE
        .lock()
        .map_err(|_| NativeError::Unavailable)?;
    lease.check(&evidence)?;
    let token = ProbeToken {
        revision: evidence.revision,
        probe: evidence.probe,
    };
    if !evidence.publish(token, contract::MONITORED_DISPLAY) {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    target_os = "android"
))]
pub(crate) fn surface_acquire() -> NativeResult<u64> {
    let mut evidence = VERIFIED_STORAGE
        .lock()
        .map_err(|_| NativeError::Unavailable)?;
    let (revision, probe) = (evidence.revision, evidence.probe);
    // This is only a display observation. CONTRACTS still requires every
    // independently observed storage/provider proof to admit a strict surface.
    evidence
        .surfaces
        .acquire(revision, probe, Instant::now())
        .ok_or(NativeError::Unavailable)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    target_os = "android"
))]
pub(crate) fn surface_heartbeat(id: u64) -> NativeResult {
    let mut evidence = VERIFIED_STORAGE
        .lock()
        .map_err(|_| NativeError::Unavailable)?;
    let (revision, probe) = (evidence.revision, evidence.probe);
    if !evidence
        .surfaces
        .refresh(id, revision, probe, Instant::now())
    {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    target_os = "android"
))]
pub(crate) fn surface_suspend(id: u64) {
    if let Ok(mut evidence) = VERIFIED_STORAGE.lock() {
        evidence.surfaces.suspend(id);
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    target_os = "android"
))]
pub(crate) fn surface_release(id: u64) {
    if let Ok(mut evidence) = VERIFIED_STORAGE.lock() {
        evidence.surfaces.release(id);
    }
}

/// Revocation is public; minting runtime evidence is confined to native probes.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_runtime_revoke() {
    revoke_isolated(|| {
        if let Ok(mut evidence) = VERIFIED_STORAGE.lock() {
            evidence.revoke();
            REVOCATION.store(evidence.revision, Ordering::Release);
        } else {
            REVOCATION.store(u64::MAX, Ordering::Release);
        }
    });
    revoke_isolated(super::durable_job::revoke_runtime);
    revoke_isolated(super::attachment_ffi::revoke);
    revoke_isolated(super::lan_ffi::revoke);
}

fn revoke_isolated(operation: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(operation));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_flight_probe_cannot_publish_after_revocation() {
        let mut state = Evidence::default();
        state.revoke();
        let started = ProbeToken {
            revision: state.revision,
            probe: state.probe,
        };
        state.revoke();
        assert!(!state.publish(started, contract::STORAGE_PROOFS));
        assert!(state.observed.iter().all(Option::is_none));
        assert!(state.publish(
            ProbeToken {
                revision: state.revision,
                probe: state.probe
            },
            contract::STORAGE_PROOFS
        ));
        state.revision = u64::MAX;
        state.revoke();
        assert!(!state.publish(
            ProbeToken {
                revision: u64::MAX,
                probe: state.probe
            },
            contract::STORAGE_PROOFS
        ));
    }
    #[test]
    fn evidence_expires_and_cannot_open_unverified_core_gates() {
        let now = Instant::now();
        let mut state = Evidence::default();
        assert_eq!(state.proofs(now), 0);
        state.observed.fill(Some(now));
        assert_eq!(state.proofs(now + TTL), 0);
        assert_eq!(state.proofs(now - TTL), 0);
        state.observed.fill(None);
        state.publish(
            ProbeToken {
                revision: 0,
                probe: 0,
            },
            contract::STORAGE_PROOFS,
        );
        let bits = admitted(state.proofs(Instant::now()));
        assert_eq!(
            bits & (ffi::CAPABILITY_MLS_SESSION
                | ffi::CAPABILITY_IDENTITY_RECOVERY
                | ffi::CAPABILITY_PROTECTED_SURFACE
                | ffi::CAPABILITY_PROTECTED_MESSAGE_IO),
            0
        );
        #[cfg(all(
            feature = "secure-communication-durable-provider",
            any(target_os = "windows", target_os = "android")
        ))]
        assert_eq!(
            bits,
            contract::LOCAL_STORAGE | ffi::CAPABILITY_ROLLBACK_PROTECTION
        );
    }

    #[test]
    fn refresh_cannot_resurrect_a_revoked_operation_or_an_older_probe() {
        let mut state = Evidence::default();
        let lease = RuntimeLease {
            revision: 0,
            required: ffi::CAPABILITY_IDENTITY,
        };
        assert!(lease.check(&state).is_ok());
        state.probe = 1;
        assert!(!state.publish(
            ProbeToken {
                revision: 0,
                probe: 0
            },
            contract::STORAGE_PROOFS
        ));
        assert!(lease.check(&state).is_ok());
        state.revoke();
        assert!(lease.check(&state).is_err());
        state.publish(
            ProbeToken {
                revision: 1,
                probe: 1,
            },
            contract::STORAGE_PROOFS,
        );
        assert!(lease.check(&state).is_err());
    }
}
