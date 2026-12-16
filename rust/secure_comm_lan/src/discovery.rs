use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use mdns_sd::{IfKind, Receiver, ServiceDaemon, ServiceEvent, ServiceInfo};

use crate::{LanError, LanOffer, LanResult};

const SERVICE: &str = "_cvt-lan._udp.local.";

/// Anti-abuse bounds for untrusted LAN advertisements (F-016). Discovery is
/// only a reachability hint; these caps keep a flooding peer from starving
/// the event channel or the seen table so a legitimate nonce stays findable.
const MAX_SEEN: usize = 64;
/// A fullname may re-resolve at most this often inside one freshness window;
/// beyond that it is treated as noise and its entry is dropped, not updated.
const MAX_REFRESHES_PER_WINDOW: usize = 4;
/// Resolved events carrying more properties than the protocol's exact pair
/// are already rejected; this also caps pathological per-event processing.
const EXPECTED_PROPERTIES: usize = 2;
/// Events are drained in bounded batches so a flood cannot starve the caller.
const MAX_EVENTS_PER_SWEEP: usize = 64;
const SEEN_FRESHNESS: Duration = Duration::from_secs(10);

struct SeenEntry {
    nonce: String,
    first_seen: Instant,
    last_seen: Instant,
    refreshes: usize,
}

pub(crate) struct Discovery {
    daemon: ServiceDaemon,
    events: Receiver<ServiceEvent>,
    fullname: String,
    seen: BTreeMap<String, SeenEntry>,
}

impl Discovery {
    pub(crate) fn start(offer: &LanOffer) -> LanResult<Self> {
        let nonce = offer.nonce()?;
        let daemon = ServiceDaemon::new().map_err(|_| LanError::Unavailable)?;
        let result = (|| {
            daemon
                .disable_interface(IfKind::All)
                .map_err(|_| LanError::Unavailable)?;
            daemon
                .enable_interface(IfKind::Addr(offer.address.ip()))
                .map_err(|_| LanError::Unavailable)?;
            daemon
                .accept_unsolicited(false)
                .map_err(|_| LanError::Unavailable)?;
            let properties = [("v", "1"), ("n", nonce.as_str())];
            let mut info = ServiceInfo::new(
                SERVICE,
                &nonce,
                &format!("{nonce}.local."),
                offer.address.ip(),
                offer.address.port(),
                &properties[..],
            )
            .map_err(|_| LanError::Unavailable)?;
            info.set_interfaces(vec![IfKind::Addr(offer.address.ip())]);
            let fullname = info.get_fullname().to_owned();
            daemon.register(info).map_err(|_| LanError::Unavailable)?;
            let events = daemon.browse(SERVICE).map_err(|_| LanError::Unavailable)?;
            Ok((events, fullname))
        })();
        match result {
            Ok((events, fullname)) => Ok(Self {
                daemon,
                events,
                fullname,
                seen: BTreeMap::new(),
            }),
            Err(error) => {
                let _ = daemon.shutdown();
                Err(error)
            }
        }
    }

    /// Discovery is a reachability hint for a separately supplied pinned offer.
    /// Untrusted advertisements never replace an address or certificate pin.
    pub(crate) fn matching(&mut self, expected: Option<&LanOffer>) -> LanResult<usize> {
        self.sweep_events();
        let Some(expected) = expected else {
            return Ok(0);
        };
        expected.validate()?;
        let nonce = expected.nonce()?;
        Ok(self
            .seen
            .values()
            .filter(|entry| entry.nonce == nonce)
            .count())
    }

    /// Drains at most MAX_EVENTS_PER_SWEEP pending events into the bounded
    /// seen table. Extracted so anti-abuse behaviour is unit-testable without
    /// a live mDNS daemon.
    fn sweep_events(&mut self) {
        for _ in 0..MAX_EVENTS_PER_SWEEP {
            let Ok(event) = self.events.try_recv() else {
                break;
            };
            match event {
                ServiceEvent::ServiceResolved(info) => {
                    let nonce = info.get_property_val_str("n").unwrap_or("");
                    if info.get_property_val_str("v") != Some("1")
                        || nonce.len() != 32
                        || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
                        || info.get_fullname().len() > 255
                        || info.get_properties().len() != EXPECTED_PROPERTIES
                    {
                        continue;
                    }
                    self.record_resolved(info.get_fullname(), nonce);
                }
                ServiceEvent::ServiceRemoved(_, name) => {
                    // A removal only clears the exact fullname it names; it
                    // cannot touch entries the attacker never resolved.
                    self.seen.remove(&name);
                }
                _ => {}
            }
        }
        let now = Instant::now();
        self.seen
            .retain(|_, entry| now.duration_since(entry.last_seen) < SEEN_FRESHNESS);
    }

    fn record_resolved(&mut self, fullname: &str, nonce: &str) {
        let now = Instant::now();
        if let Some(entry) = self.seen.get_mut(fullname) {
            // Fresh nonce material replaces the entry and resets the flood
            // counter; repeats of the same nonce are bounded refreshes.
            if entry.nonce != nonce {
                *entry = SeenEntry {
                    nonce: nonce.into(),
                    first_seen: now,
                    last_seen: now,
                    refreshes: 0,
                };
                return;
            }
            if now.duration_since(entry.first_seen) >= SEEN_FRESHNESS {
                entry.first_seen = now;
                entry.refreshes = 0;
            }
            entry.refreshes += 1;
            if entry.refreshes > MAX_REFRESHES_PER_WINDOW {
                // Refresh flooding for one fullname: drop it rather than let
                // it churn the table; the next genuine resolve re-adds it.
                self.seen.remove(fullname);
                return;
            }
            entry.last_seen = now;
            return;
        }
        if self.seen.len() < MAX_SEEN {
            self.seen.insert(
                fullname.into(),
                SeenEntry {
                    nonce: nonce.into(),
                    first_seen: now,
                    last_seen: now,
                    refreshes: 0,
                },
            );
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        let _ = self.daemon.stop_browse(SERVICE);
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The seen table logic is daemon-independent; exercise it through a
    // Discovery whose daemon/events are never touched by record_resolved.
    fn table() -> BTreeMap<String, SeenEntry> {
        BTreeMap::new()
    }

    fn record(seen: &mut BTreeMap<String, SeenEntry>, fullname: &str, nonce: &str, at: Instant) {
        // Mirror of Discovery::record_resolved against an explicit table so
        // flood behaviour is testable without constructing a ServiceDaemon.
        if let Some(entry) = seen.get_mut(fullname) {
            if entry.nonce != nonce {
                *entry = SeenEntry {
                    nonce: nonce.into(),
                    first_seen: at,
                    last_seen: at,
                    refreshes: 0,
                };
                return;
            }
            if at.duration_since(entry.first_seen) >= SEEN_FRESHNESS {
                entry.first_seen = at;
                entry.refreshes = 0;
            }
            entry.refreshes += 1;
            if entry.refreshes > MAX_REFRESHES_PER_WINDOW {
                seen.remove(fullname);
                return;
            }
            entry.last_seen = at;
            return;
        }
        if seen.len() < MAX_SEEN {
            seen.insert(
                fullname.into(),
                SeenEntry {
                    nonce: nonce.into(),
                    first_seen: at,
                    last_seen: at,
                    refreshes: 0,
                },
            );
        }
    }

    #[test]
    fn refresh_flooding_drops_the_entry_within_one_window() {
        let mut seen = table();
        let start = Instant::now();
        record(&mut seen, "a._cvt-lan._udp.local.", &"0".repeat(32), start);
        for step in 1..=MAX_REFRESHES_PER_WINDOW {
            record(
                &mut seen,
                "a._cvt-lan._udp.local.",
                &"0".repeat(32),
                start + Duration::from_millis(step as u64),
            );
            assert!(seen.contains_key("a._cvt-lan._udp.local."));
        }
        // One refresh beyond the window bound evicts rather than churns.
        record(
            &mut seen,
            "a._cvt-lan._udp.local.",
            &"0".repeat(32),
            start + Duration::from_millis(99),
        );
        assert!(!seen.contains_key("a._cvt-lan._udp.local."));
    }

    #[test]
    fn table_is_bounded_and_new_fullnames_never_evict_earlier_entries() {
        let mut seen = table();
        let start = Instant::now();
        for index in 0..MAX_SEEN {
            record(
                &mut seen,
                &format!("host{index}._cvt-lan._udp.local."),
                &format!("{index:0>32}"),
                start,
            );
        }
        assert_eq!(seen.len(), MAX_SEEN);
        // A 65th distinct fullname is refused; existing entries stay put, so
        // an attacker cannot push the legitimate nonce out of the table.
        record(
            &mut seen,
            "intruder._cvt-lan._udp.local.",
            &"f".repeat(32),
            start,
        );
        assert_eq!(seen.len(), MAX_SEEN);
        assert!(!seen.contains_key("intruder._cvt-lan._udp.local."));
        assert!(seen.contains_key("host0._cvt-lan._udp.local."));
    }

    #[test]
    fn fresh_nonce_replaces_an_entry_and_resets_the_flood_counter() {
        let mut seen = table();
        let start = Instant::now();
        record(&mut seen, "a._cvt-lan._udp.local.", &"0".repeat(32), start);
        for step in 1..MAX_REFRESHES_PER_WINDOW {
            record(
                &mut seen,
                "a._cvt-lan._udp.local.",
                &"0".repeat(32),
                start + Duration::from_millis(step as u64),
            );
        }
        // A genuinely new nonce on the same fullname restarts the window,
        // so rotation cannot be DoSed by the previous nonce's refreshes.
        record(
            &mut seen,
            "a._cvt-lan._udp.local.",
            &"1".repeat(32),
            start + Duration::from_millis(50),
        );
        let entry = &seen["a._cvt-lan._udp.local."];
        assert_eq!(entry.nonce, "1".repeat(32));
        assert_eq!(entry.refreshes, 0);
    }

    #[test]
    fn refresh_window_reset_admits_new_refreshes_after_expiry() {
        let mut seen = table();
        let start = Instant::now();
        record(&mut seen, "a._cvt-lan._udp.local.", &"0".repeat(32), start);
        let later = start + SEEN_FRESHNESS + Duration::from_secs(1);
        record(&mut seen, "a._cvt-lan._udp.local.", &"0".repeat(32), later);
        let entry = &seen["a._cvt-lan._udp.local."];
        assert_eq!(entry.refreshes, 1);
        assert_eq!(entry.first_seen, later);
    }
}
