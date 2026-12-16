use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::{LanError, LanResult};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum LanSendPhase {
    Connecting = 1,
    Transferring = 2,
    AwaitingReceipt = 3,
    Complete = 4,
}

#[derive(Clone, Copy, Debug)]
pub struct LanSendSnapshot {
    pub id: u64,
    pub phase: LanSendPhase,
    pub bytes_transferred: usize,
    pub result: Option<LanResult<()>>,
}

pub(crate) struct LanSendOperation {
    state: Mutex<(LanSendSnapshot, bool)>,
    finished: Condvar,
    cancellation: Notify,
}

impl LanSendOperation {
    pub(crate) fn new(id: u64) -> Self {
        Self {
            state: Mutex::new((
                LanSendSnapshot {
                    id,
                    phase: LanSendPhase::Connecting,
                    bytes_transferred: 0,
                    result: None,
                },
                false,
            )),
            finished: Condvar::new(),
            cancellation: Notify::new(),
        }
    }

    pub(crate) fn snapshot(&self) -> LanResult<LanSendSnapshot> {
        self.state
            .lock()
            .map(|state| state.0)
            .map_err(|_| LanError::Unavailable)
    }

    pub(crate) fn progress(&self, phase: LanSendPhase, bytes: usize) {
        if let Ok(mut state) = self.state.lock()
            && state.0.result.is_none()
        {
            state.0.phase = phase;
            state.0.bytes_transferred = bytes;
        }
    }

    pub(crate) fn cancel(&self) -> LanResult<()> {
        let mut state = self.state.lock().map_err(|_| LanError::Unavailable)?;
        if state.0.result.is_none() && !state.1 {
            state.1 = true;
            // One worker consumes the stored permit, including cancel-before-start.
            self.cancellation.notify_one();
        }
        Ok(())
    }

    pub(crate) async fn cancelled(&self) {
        self.cancellation.notified().await;
    }

    pub(crate) fn finish(&self, result: LanResult<()>) {
        if let Ok(mut state) = self.state.lock() {
            state.0.phase = LanSendPhase::Complete;
            state.0.result = Some(if state.1 {
                Err(LanError::Cancelled)
            } else {
                result
            });
            self.finished.notify_all();
        }
    }

    pub(crate) fn wait(&self, budget: Duration) -> LanResult<()> {
        let deadline = Instant::now() + budget;
        let mut state = self.state.lock().map_err(|_| LanError::Unavailable)?;
        loop {
            if let Some(result) = state.0.result {
                return result;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(LanError::Timeout);
            }
            state = self
                .finished
                .wait_timeout(state, remaining)
                .map_err(|_| LanError::Unavailable)?
                .0;
        }
    }
}
