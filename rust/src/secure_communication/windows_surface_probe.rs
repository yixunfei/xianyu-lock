//! Verifies an actual current-process native window before publishing a short
//! surface lease. The runner owns boundary monitoring and destroys its copies.
use crate::error::{NativeError, NativeResult};
use std::ffi::c_void;

type Window = *mut c_void;
#[link(name = "user32")]
unsafe extern "system" {
    fn GetWindowDisplayAffinity(window: Window, affinity: *mut u32) -> i32;
    fn GetWindowThreadProcessId(window: Window, process: *mut u32) -> u32;
    fn GetForegroundWindow() -> Window;
    fn GetWindow(window: Window, command: u32) -> Window;
    fn IsWindowVisible(window: Window) -> i32;
    fn IsIconic(window: Window) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn SystemParametersInfoW(action: u32, parameter: u32, value: *mut c_void, flags: u32) -> i32;
}

fn verify(window: Window) -> NativeResult {
    let mut affinity = 0;
    let mut process = 0;
    let mut screen_reader: i32 = 1;
    unsafe {
        if window.is_null()
            || IsWindowVisible(window) == 0
            || IsIconic(window) != 0
            || GetWindowDisplayAffinity(window, &mut affinity) == 0
            || affinity != 0x11
            || GetWindowThreadProcessId(window, &mut process) == 0
            || process != std::process::id()
            || GetSystemMetrics(0x1000) != 0
            || SystemParametersInfoW(0x0046, 0, (&mut screen_reader as *mut i32).cast(), 0) == 0
            || screen_reader != 0
        {
            return Err(NativeError::Unavailable);
        }
        let mut foreground = GetForegroundWindow();
        for _ in 0..16 {
            if foreground == window {
                return Ok(());
            }
            if foreground.is_null() {
                break;
            }
            foreground = GetWindow(foreground, 4);
        }
    }
    Err(NativeError::Unavailable)
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_windows_surface_probe(window: usize) -> i32 {
    crate::ffi_support::catch_result(|| {
        let lease = super::runtime_capabilities::authorize(super::runtime_contract::LOCAL_STORAGE)?;
        verify(window as Window)?;
        super::runtime_capabilities::surface_verified(lease)
    })
}
