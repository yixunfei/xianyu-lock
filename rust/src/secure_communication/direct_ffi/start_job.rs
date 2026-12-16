//! Startup may perform database and network I/O. Its admission stays in Rust.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};

type Ready = NativeResult<(BoundEndpoint, Vec<u8>)>;
struct Pending {
    receiver: Mutex<Receiver<Ready>>,
    cancelled: Arc<AtomicBool>,
    adopted: AtomicBool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.adopted.load(Ordering::Acquire) {
            self.cancelled.store(true, Ordering::Release);
        }
    }
}

static JOBS: Mutex<HandleTable<Pending>> = Mutex::new(HandleTable::new(2));
static WORKERS: AtomicUsize = AtomicUsize::new(0);
struct Worker;
impl Drop for Worker {
    fn drop(&mut self) {
        WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn begin(
    admission: u64,
    spec: Start,
    runtime: runtime_capabilities::RuntimeLease,
) -> NativeResult<u64> {
    WORKERS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < 2).then_some(count + 1)
        })
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    let permit = Worker;
    let (sender, receiver) = sync_channel(1);
    let cancelled = Arc::new(AtomicBool::new(false));
    let pending = Arc::new(Pending {
        receiver: Mutex::new(receiver),
        cancelled: cancelled.clone(),
        adopted: AtomicBool::new(false),
    });
    let handle = JOBS
        .lock()
        .map_err(|_| NativeError::Unavailable)?
        .insert(pending)?;
    let spawned = std::thread::Builder::new()
        .name("direct-start".into())
        .spawn(move || {
            let _permit = permit;
            let result = open_endpoint(admission, spec, runtime, move || {
                cancelled.load(Ordering::Acquire)
            });
            let _ = sender.send(result);
        });
    if spawned.is_err() {
        release(handle)?;
        return Err(NativeError::ThreadPoolFailure);
    }
    Ok(handle)
}

pub(super) fn release(handle: u64) -> NativeResult {
    JOBS.lock()
        .map_err(|_| NativeError::Unavailable)?
        .destroy(handle)
}

pub(super) unsafe fn poll(request: &LanRequest, output: &mut LanOutput) -> NativeResult {
    if request.output.is_null() || request.output_capacity < MAX_OFFER_BYTES {
        return Err(NativeError::BufferTooSmall);
    }
    let table = JOBS.lock().map_err(|_| NativeError::Unavailable)?;
    let job = table.get(request.handle)?;
    let result = job
        .receiver
        .lock()
        .map_err(|_| NativeError::Unavailable)?
        .try_recv();
    let (endpoint, offer) = match result {
        Err(TryRecvError::Empty) => return Ok(()),
        Err(TryRecvError::Disconnected) => return Err(NativeError::Unavailable),
        Ok(result) => result?,
    };
    endpoint.runtime.revalidate()?;
    let mut endpoints = ENDPOINTS.lock().map_err(|_| NativeError::Unavailable)?;
    let handle = endpoints.insert(Arc::new(endpoint))?;
    // open_endpoint bounded the offer and capacity was checked before consuming it.
    unsafe {
        write(request, output, &offer)?;
    }
    job.adopted.store(true, Ordering::Release);
    output.handle = handle;
    Ok(())
}
