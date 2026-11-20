//! Keep the live client out of the way.
//!
//! Documented `MoveWindowToDesktop` cannot move another process's windows, and
//! starting `Tl.exe` on a freshly created virtual desktop left it stuck without
//! spawning `TERA.exe`. Until we call the desktop COM from inside the game
//! process, smoke starts on the current desktop and minimizes the game windows.

use std::mem::size_of;
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, ShowWindow, SW_MINIMIZE,
};
use windows::core::BOOL;

/// Minimize every visible top-level window owned by `pid`.
pub fn minimize_pid(pid: u32, timeout: Duration) -> Result<usize, String> {
    let started = Instant::now();
    let mut best = 0usize;
    while started.elapsed() < timeout {
        let mut state = EnumState { pid, count: 0 };
        let _ = unsafe { EnumWindows(Some(enum_proc), LPARAM(&mut state as *mut _ as isize)) };
        best = best.max(state.count);
        if state.count > 0 {
            return Ok(state.count);
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(best)
}

struct EnumState {
    pid: u32,
    count: usize,
}

unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam.0 as *mut EnumState);
    let mut window_pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut window_pid)) };
    if window_pid != state.pid {
        return BOOL(1);
    }
    if !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        return BOOL(1);
    }
    unsafe { let _ = ShowWindow(hwnd, SW_MINIMIZE); };
    state.count += 1;
    BOOL(1)
}

#[allow(dead_code)]
fn _keep_size_of() {
    let _ = size_of::<EnumState>();
}
