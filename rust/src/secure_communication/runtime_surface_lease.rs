//! Android display observations are owned by a monitor, never by a caller's
//! current global generation. An obsolete monitor cannot adopt a newer probe.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct SurfaceLeases {
    next: u64,
    entries: BTreeMap<u64, (u64, u64, Option<Instant>)>,
}

impl SurfaceLeases {
    pub(super) const fn new() -> Self {
        Self {
            next: 0,
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn acquire(&mut self, revision: u64, probe: u64, now: Instant) -> Option<u64> {
        if self.entries.len() >= 8 || revision == u64::MAX || probe == u64::MAX {
            return None;
        }
        let next = self
            .next
            .checked_add(1)
            .filter(|id| *id <= i64::MAX as u64)?;
        self.next = next;
        self.entries.insert(next, (revision, probe, Some(now)));
        Some(next)
    }

    pub(super) fn refresh(&mut self, id: u64, revision: u64, probe: u64, now: Instant) -> bool {
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        if (entry.0, entry.1) != (revision, probe) {
            return false;
        }
        entry.2 = Some(now);
        true
    }

    pub(super) fn suspend(&mut self, id: u64) {
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.2 = None;
        }
    }

    pub(super) fn release(&mut self, id: u64) {
        self.entries.remove(&id);
    }

    pub(super) fn revoke(&mut self) {
        self.entries.clear();
    }

    pub(super) fn live(&self, revision: u64, probe: u64, now: Instant, ttl: Duration) -> bool {
        self.entries.values().any(|entry| {
            (entry.0, entry.1) == (revision, probe)
                && entry
                    .2
                    .and_then(|seen| now.checked_duration_since(seen))
                    .is_some_and(|age| age < ttl)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_lease_expires_suspends_and_requires_a_fresh_observation() {
        let now = Instant::now();
        let ttl = Duration::from_secs(5);
        let mut state = SurfaceLeases::new();
        let id = state.acquire(1, 2, now).unwrap();
        assert!(state.live(1, 2, now, ttl));
        assert!(!state.live(1, 2, now + ttl, ttl));
        assert!(state.refresh(id, 1, 2, now + ttl));
        assert!(state.live(1, 2, now + ttl, ttl));
        state.suspend(id);
        assert!(!state.live(1, 2, now + ttl, ttl));
        assert!(state.refresh(id, 1, 2, now + ttl));
        state.release(id);
        assert!(!state.refresh(id, 1, 2, now + ttl));
    }

    #[test]
    fn old_monitor_cannot_adopt_new_probe_or_revocation_generation() {
        let now = Instant::now();
        let mut state = SurfaceLeases::new();
        let old = state.acquire(1, 2, now).unwrap();
        assert!(!state.refresh(old, 1, 3, now));
        assert!(!state.refresh(old, 2, 2, now));
        state.revoke();
        let new = state.acquire(2, 3, now).unwrap();
        assert_ne!(old, new);
        assert!(!state.refresh(old, 2, 3, now));
        state.release(old);
        assert!(state.refresh(new, 2, 3, now));
    }
}
