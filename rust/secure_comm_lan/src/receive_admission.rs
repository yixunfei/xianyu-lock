//! Per-source connection and queue fairness. No capability or content logs.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_SOURCES: usize = 64;
const ATTEMPTS_PER_WINDOW: u8 = 32;
const WINDOW: Duration = Duration::from_secs(1);
pub(crate) const QUEUED_PER_SOURCE: usize = 2;

#[derive(Default)]
pub(crate) struct Admission(Mutex<HashMap<IpAddr, Source>>);

struct Source {
    active: bool,
    attempts: u8,
    since: Instant,
}

pub(crate) struct SourcePermit {
    admission: Arc<Admission>,
    source: IpAddr,
}

impl Admission {
    pub(crate) fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<SourcePermit> {
        let now = Instant::now();
        let mut sources = self.0.lock().ok()?;
        sources.retain(|_, source| source.active || now.duration_since(source.since) < WINDOW);
        if !sources.contains_key(&ip) && sources.len() == MAX_SOURCES {
            return None;
        }
        let source = sources.entry(ip).or_insert(Source {
            active: false,
            attempts: 0,
            since: now,
        });
        if now.duration_since(source.since) >= WINDOW {
            source.attempts = 0;
            source.since = now;
        }
        if source.active || source.attempts >= ATTEMPTS_PER_WINDOW {
            return None;
        }
        source.attempts += 1;
        source.active = true;
        Some(SourcePermit {
            admission: self.clone(),
            source: ip,
        })
    }
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        if let Ok(mut sources) = self.admission.0.lock()
            && let Some(source) = sources.get_mut(&self.source)
        {
            source.active = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_cannot_take_two_slots_or_erase_other_sources_budget() {
        let admission = Arc::new(Admission::default());
        let ip = "192.168.1.2".parse().unwrap();
        let first = admission.acquire(ip).unwrap();
        assert!(admission.acquire(ip).is_none());
        assert!(admission.acquire("192.168.1.3".parse().unwrap()).is_some());
        drop(first);
        for _ in 1..ATTEMPTS_PER_WINDOW {
            drop(admission.acquire(ip).unwrap());
        }
        assert!(admission.acquire(ip).is_none());
        assert!(admission.acquire("192.168.1.4".parse().unwrap()).is_some());
    }
}
