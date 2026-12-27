//! Icons of the main window (title bar and Alt+Tab: small, taskbar: big) and the sizes
//! Windows wants for them. winit sets only the small one, and eframe scales one image to
//! both sizes, so they are set here from the images of an `.ico` file as they are.

use std::sync::Mutex;
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{MonitorFromPoint, MONITOR_DEFAULTTOPRIMARY};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, GetDpiForWindow, GetSystemMetricsForDpi, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, DestroyIcon, SendMessageW, HICON, ICON_BIG, ICON_SMALL, LR_DEFAULTCOLOR, SM_CXICON,
    SM_CXSMICON, SYSTEM_METRICS_INDEX, WM_SETICON,
};

const DEFAULT_DPI: u32 = 96;
/// Version of the icon format, the only one there is.
const ICON_VERSION: u32 = 0x0003_0000;

fn metric(index: SYSTEM_METRICS_INDEX, dpi: u32) -> u32 {
    // SAFETY: reads a system metric.
    unsafe { GetSystemMetricsForDpi(index, if dpi == 0 { DEFAULT_DPI } else { dpi }) }.max(1) as u32
}

/// Size of a tray icon (`SM_CXSMICON`) at the current scale of the primary monitor, where
/// the tray is.
pub fn tray_icon_size() -> u32 {
    let (mut dpi, mut dpi_y) = (0, 0);
    // SAFETY: writes two u32; the primary monitor always exists. On failure `dpi` stays 0.
    unsafe {
        let monitor = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi, &mut dpi_y);
    }
    metric(SM_CXSMICON, dpi)
}

/// Sizes of the small and the big icon (`SM_CXSMICON`, `SM_CXICON`) at the window's
/// current scale.
pub fn window_icon_sizes(hwnd_raw: isize) -> (u32, u32) {
    // SAFETY: only reads; an invalid window gives 0.
    let dpi = unsafe { GetDpiForWindow(HWND(hwnd_raw as *mut core::ffi::c_void)) };
    (metric(SM_CXSMICON, dpi), metric(SM_CXICON, dpi))
}

/// An icon handle of this module, destroyed with it.
struct OwnedIcon(isize);

impl OwnedIcon {
    /// `image` is one image of an `.ico` file, `px` pixels wide and high.
    fn new(image: &[u8], px: u32) -> Option<Self> {
        let px = i32::try_from(px).ok()?;
        // SAFETY: Windows copies the image and checks it against its length.
        let icon = unsafe { CreateIconFromResourceEx(image, true, ICON_VERSION, px, px, LR_DEFAULTCOLOR) }.ok()?;
        Some(Self(icon.0 as isize))
    }
}

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        // SAFETY: created in `new`, and no window uses it any more (`set_window_icons`).
        let _ = unsafe { DestroyIcon(HICON(self.0 as *mut core::ffi::c_void)) };
    }
}

/// Sets the small and the big icon of the main window; each is one image of an `.ico` file
/// and its size. The icons set before are destroyed. `false`: nothing was changed.
pub fn set_window_icons(hwnd_raw: isize, small: (u32, &[u8]), big: (u32, &[u8])) -> bool {
    static SHOWN: Mutex<Option<[OwnedIcon; 2]>> = Mutex::new(None);
    if hwnd_raw == 0 {
        return false;
    }
    let (Some(small), Some(big)) = (OwnedIcon::new(small.1, small.0), OwnedIcon::new(big.1, big.0)) else {
        return false;
    };
    for (kind, icon) in [(ICON_SMALL, &small), (ICON_BIG, &big)] {
        // SAFETY: the window belongs to this process; the icon lives until it is replaced.
        unsafe {
            SendMessageW(
                HWND(hwnd_raw as *mut core::ffi::c_void),
                WM_SETICON,
                WPARAM(kind as usize),
                LPARAM(icon.0),
            );
        }
    }
    // The window has the new icons: the old ones can go.
    let old = SHOWN.lock().unwrap_or_else(|e| e.into_inner()).replace([small, big]);
    drop(old);
    true
}
