//! System Bonjour browsing/registration honors local-network privacy. Discovery
//! only matches a caller-supplied certificate nonce; it cannot authorize peers.
use crate::{LanError, LanOffer, LanResult};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type ServiceRef = *mut c_void;
type RegisterReply = unsafe extern "C" fn(
    ServiceRef,
    u32,
    i32,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);
type BrowseReply = unsafe extern "C" fn(
    ServiceRef,
    u32,
    u32,
    i32,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);
const SERVICE: &[u8] = b"_cvt-lan._udp\0";
const DOMAIN: &[u8] = b"local.\0";
const ADD: u32 = 2;

// Apple provides these Bonjour symbols through libSystem, linked by default.
unsafe extern "C" {
    fn DNSServiceRegister(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        txt_len: u16,
        txt: *const c_void,
        callback: Option<RegisterReply>,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceBrowse(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        kind: *const c_char,
        domain: *const c_char,
        callback: Option<BrowseReply>,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service: ServiceRef) -> c_int;
    fn DNSServiceProcessResult(service: ServiceRef) -> i32;
    fn DNSServiceRefDeallocate(service: ServiceRef);
}

#[derive(Default)]
struct Observed {
    registered: bool,
    failed: bool,
    seen: BTreeMap<String, Instant>,
}

pub(crate) struct Discovery {
    observed: Arc<Mutex<Observed>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Discovery {
    pub(crate) fn start(offer: &LanOffer) -> LanResult<Self> {
        let nonce = CString::new(offer.nonce()?).map_err(|_| LanError::InvalidInput)?;
        let interface = interface_index(offer.address)?;
        let port = offer.address.port();
        let observed = Arc::new(Mutex::new(Observed::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::clone(&observed);
        let failure_state = Arc::clone(&observed);
        let stopping = Arc::clone(&stop);
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("cvt-bonjour".into())
            .spawn(move || {
                let result = run(nonce, interface, port, state, stopping, &send);
                if result.is_err() {
                    let _ = fail(&failure_state);
                    let _ = send.try_send(Err(LanError::Unavailable));
                }
            })
            .map_err(|_| LanError::Unavailable)?;
        let mut value = Self {
            observed,
            stop,
            worker: Some(worker),
        };
        match receive.recv_timeout(Duration::from_secs(8)) {
            Ok(Ok(())) => Ok(value),
            _ => {
                value.shutdown();
                Err(LanError::Unavailable)
            }
        }
    }

    pub(crate) fn matching(&mut self, expected: Option<&LanOffer>) -> LanResult<usize> {
        let state = self.observed.lock().map_err(|_| LanError::Unavailable)?;
        if state.failed || !state.registered {
            return Err(LanError::Unavailable);
        }
        let Some(expected) = expected else {
            return Ok(0);
        };
        expected.validate()?;
        Ok(usize::from(state.seen.contains_key(&expected.nonce()?)))
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            // Never block Flutter/native teardown on the system DNS daemon.
            // The worker owns both service refs and callback state until its
            // next bounded poll observes cancellation and deallocates them.
            if worker.is_finished() {
                let _ = worker.join();
            }
        }
    }
}

impl Drop for Discovery {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct Services {
    registration: ServiceRef,
    browser: ServiceRef,
}
impl Drop for Services {
    fn drop(&mut self) {
        unsafe {
            if !self.browser.is_null() {
                DNSServiceRefDeallocate(self.browser);
            }
            if !self.registration.is_null() {
                DNSServiceRefDeallocate(self.registration);
            }
        }
    }
}

fn run(
    name: CString,
    interface: u32,
    port: u16,
    state: Arc<Mutex<Observed>>,
    stop: Arc<AtomicBool>,
    ready: &std::sync::mpsc::SyncSender<LanResult<()>>,
) -> LanResult<()> {
    let mut services = Services {
        registration: std::ptr::null_mut(),
        browser: std::ptr::null_mut(),
    };
    let context = Arc::as_ptr(&state).cast_mut().cast::<c_void>();
    // Preserve the same v/n TXT contract as the non-Apple mDNS implementation.
    let mut txt = vec![3_u8, b'v', b'=', b'1', 34, b'n', b'='];
    txt.extend_from_slice(name.as_bytes());
    unsafe {
        if DNSServiceRegister(
            &mut services.registration,
            8, // kDNSServiceFlagsNoAutoRename: the public certificate nonce is exact.
            interface,
            name.as_ptr(),
            SERVICE.as_ptr().cast(),
            DOMAIN.as_ptr().cast(),
            std::ptr::null(),
            port.to_be(),
            txt.len() as u16,
            txt.as_ptr().cast(),
            Some(registered),
            context,
        ) != 0
        {
            return Err(LanError::Unavailable);
        }
        if DNSServiceBrowse(
            &mut services.browser,
            0,
            interface,
            SERVICE.as_ptr().cast(),
            DOMAIN.as_ptr().cast(),
            Some(browsed),
            context,
        ) != 0
        {
            return Err(LanError::Unavailable);
        }
    }
    let mut announced = false;
    while !stop.load(Ordering::Acquire) {
        let mut descriptors = unsafe {
            [services.registration, services.browser].map(|service| libc::pollfd {
                fd: DNSServiceRefSockFD(service),
                events: libc::POLLIN,
                revents: 0,
            })
        };
        let count = unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, 100) };
        if count < 0 {
            return fail(&state);
        }
        for (service, descriptor) in [services.registration, services.browser]
            .into_iter()
            .zip(descriptors)
        {
            if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return fail(&state);
            }
            if descriptor.revents & libc::POLLIN != 0
                && unsafe { DNSServiceProcessResult(service) } != 0
            {
                return fail(&state);
            }
        }
        let current = state.lock().map_err(|_| LanError::Unavailable)?;
        if current.failed {
            return Err(LanError::Unavailable);
        }
        if current.registered && !announced {
            let _ = ready.try_send(Ok(()));
            announced = true;
        }
    }
    Ok(())
}

fn fail(state: &Mutex<Observed>) -> LanResult<()> {
    if let Ok(mut state) = state.lock() {
        state.failed = true;
    }
    Err(LanError::Unavailable)
}

unsafe extern "C" fn registered(
    _: ServiceRef,
    _: u32,
    error: i32,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
    context: *mut c_void,
) {
    let state = unsafe { &*context.cast::<Mutex<Observed>>() };
    if let Ok(mut state) = state.lock() {
        state.failed |= error != 0;
        state.registered = error == 0;
    }
}

unsafe extern "C" fn browsed(
    _: ServiceRef,
    flags: u32,
    _: u32,
    error: i32,
    name: *const c_char,
    _: *const c_char,
    _: *const c_char,
    context: *mut c_void,
) {
    let state = unsafe { &*context.cast::<Mutex<Observed>>() };
    let Ok(mut state) = state.lock() else {
        return;
    };
    if error != 0 {
        state.failed = true;
        return;
    }
    if name.is_null() {
        return;
    }
    let name = unsafe { CStr::from_ptr(name) }.to_bytes();
    if name.len() != 32 || !name.iter().all(u8::is_ascii_hexdigit) {
        return;
    }
    let Ok(name) = std::str::from_utf8(name) else {
        return;
    };
    if flags & ADD == 0 {
        state.seen.remove(name);
    } else if state.seen.len() < 64 || state.seen.contains_key(name) {
        state.seen.insert(name.into(), Instant::now());
    }
}

fn interface_index(address: std::net::SocketAddr) -> LanResult<u32> {
    let expected_scope = match address {
        std::net::SocketAddr::V6(value) => value.scope_id(),
        _ => 0,
    };
    let mut interfaces = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut interfaces) } != 0 {
        return Err(LanError::Unavailable);
    }
    let mut cursor = interfaces;
    let mut matched = 0;
    while !cursor.is_null() {
        let item = unsafe { &*cursor };
        if !item.ifa_addr.is_null() {
            let family = unsafe { (*item.ifa_addr).sa_family as i32 };
            let found = match (address.ip(), family) {
                (std::net::IpAddr::V4(expected), libc::AF_INET) => unsafe {
                    let value = &*item.ifa_addr.cast::<libc::sockaddr_in>();
                    expected.octets() == value.sin_addr.s_addr.to_ne_bytes()
                },
                (std::net::IpAddr::V6(expected), libc::AF_INET6) => unsafe {
                    expected.octets()
                        == (*item.ifa_addr.cast::<libc::sockaddr_in6>())
                            .sin6_addr
                            .s6_addr
                },
                _ => false,
            };
            if found && !item.ifa_name.is_null() {
                let index = unsafe { libc::if_nametoindex(item.ifa_name) };
                if expected_scope == 0 || expected_scope == index {
                    matched = index;
                    break;
                }
            }
        }
        cursor = item.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(interfaces);
    }
    if matched == 0 {
        Err(LanError::Unavailable)
    } else {
        Ok(matched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bonjour_callbacks_bound_hints_and_preserve_permission_failure() {
        let state = Mutex::new(Observed::default());
        let context = (&state as *const Mutex<Observed>)
            .cast_mut()
            .cast::<c_void>();
        for index in 0..80 {
            let name = CString::new(format!("{index:032x}")).unwrap();
            unsafe {
                browsed(
                    std::ptr::null_mut(),
                    ADD,
                    1,
                    0,
                    name.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    context,
                );
            }
        }
        assert_eq!(state.lock().unwrap().seen.len(), 64);
        let first = CString::new(format!("{:032x}", 0)).unwrap();
        unsafe {
            browsed(
                std::ptr::null_mut(),
                0,
                1,
                0,
                first.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                context,
            );
            registered(
                std::ptr::null_mut(),
                0,
                -65570,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                context,
            );
        }
        let state = state.lock().unwrap();
        assert_eq!(state.seen.len(), 63);
        assert!(state.failed);
        assert!(!state.registered);
    }
}
