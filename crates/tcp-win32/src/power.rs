//! Resource use while the window is hidden to the tray or minimized.
//!
//! * [`window_shown`]: whether the main window is on screen at all.
//! * [`set_efficiency_mode`]: Windows "EcoQoS" (Efficiency mode in Task Manager):
//!   the scheduler runs the process on efficient cores at low clock speed. Only this
//!   program is affected, not tor.
//! * [`trim_working_set`]: hands memory pages that are not in use back to Windows
//!   (they are paged back in on demand when the window is shown again).

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Threading::{
    GetCurrentProcess, SetProcessInformation, SetProcessWorkingSetSize, ProcessPowerThrottling,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE,
};
use windows::Win32::UI::WindowsAndMessaging::{IsIconic, IsWindowVisible};

/// The window is visible and not minimized. `hwnd_raw == 0` (not found yet) counts as
/// shown, so nothing is throttled before the window exists.
pub fn window_shown(hwnd_raw: isize) -> bool {
    if hwnd_raw == 0 {
        return true;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool()
    }
}

/// Turns Windows' efficiency mode for this process on or off. Errors (older Windows)
/// are ignored: the program works the same, only without the power saving.
pub fn set_efficiency_mode(on: bool) {
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if on { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 },
    };
    unsafe {
        let _ = SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            &state as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
    }
}

/// Releases the pages of the working set that are not needed right now.
pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}
