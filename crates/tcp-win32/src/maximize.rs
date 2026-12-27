//! A window without a caption (the panel draws its own title bar) is maximized by
//! Windows over the whole monitor, taskbar included. Its `WM_GETMINMAXINFO` is answered
//! here with the monitor's work area instead, the way a captioned window is maximized.
//! The same handler stops the drawing while the computer goes to sleep (`sleep`).

/// Rectangle as `(left, top, right, bottom)` in screen pixels.
pub type Rect = (i32, i32, i32, i32);

/// Position (relative to the monitor) and size of a maximized window: the work area
/// of the monitor (the screen without the taskbar and docked bars).
pub fn maximized_bounds(monitor: Rect, work: Rect) -> ((i32, i32), (i32, i32)) {
    let clamp = |v: i64| v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    let d = |a: i32, b: i32| i64::from(a) - i64::from(b);
    let pos = (clamp(d(work.0, monitor.0)), clamp(d(work.1, monitor.1)));
    let size = (clamp(d(work.2, work.0).max(0)), clamp(d(work.3, work.1).max(0)));
    (pos, size)
}

/// Makes `hwnd` (the main window) maximize to the work area of its monitor. Safe to
/// call every frame: the handler is installed once per window.
pub fn keep_in_work_area(hwnd_raw: isize) {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::SetWindowSubclass;
    static INSTALLED: AtomicIsize = AtomicIsize::new(0);
    if hwnd_raw == 0 || INSTALLED.load(Ordering::Acquire) == hwnd_raw {
        return;
    }
    // SAFETY: `hwnd_raw` is this process's main window; the handler gets no pointer and
    // passes every message on, except the drawing ones on the way to sleep.
    let ok = unsafe { SetWindowSubclass(HWND(hwnd_raw as *mut core::ffi::c_void), Some(handler), SUBCLASS_ID, 0) };
    if ok.as_bool() {
        INSTALLED.store(hwnd_raw, Ordering::Release);
        // Already maximized (restored from the last session): fit it now.
        // SAFETY: as above; only the window's own position and size are set.
        unsafe { fit_if_maximized(HWND(hwnd_raw as *mut core::ffi::c_void)) };
    }
}

unsafe fn fit_if_maximized(hwnd: windows::Win32::Foundation::HWND) {
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST};
    use windows::Win32::UI::WindowsAndMessaging::{IsZoomed, SetWindowPos, SWP_NOACTIVATE, SWP_NOZORDER};
    if !IsZoomed(hwnd).as_bool() {
        return;
    }
    let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
    if GetMonitorInfoW(mon, &mut info).as_bool() {
        let w = info.rcWork;
        let _ = SetWindowPos(hwnd, None, w.left, w.top, w.right - w.left, w.bottom - w.top, SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

const SUBCLASS_ID: usize = 0x5443_504d; // "TCPM"

unsafe extern "system" fn handler(
    hwnd: windows::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
    _id: usize,
    _data: usize,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST};
    use crate::sleep::{running_ms, Sleep, Step};
    use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows::Win32::Graphics::Gdi::{InvalidateRect, ValidateRect};
    use windows::Win32::UI::Shell::DefSubclassProc;
    use windows::Win32::UI::WindowsAndMessaging::{MINMAXINFO, WM_GETMINMAXINFO, WM_PAINT, WM_SIZE};
    static SLEEP: std::sync::Mutex<Sleep> = std::sync::Mutex::new(Sleep::new());
    // The lock is released before anything is handled: handling can send messages here.
    let step = SLEEP.lock().unwrap_or_else(|e| e.into_inner()).step(msg, wparam.0, lparam.0, running_ms());
    match step {
        Step::Pass => {}
        Step::Drop => {
            if msg == WM_PAINT {
                // Otherwise Windows sends it again at once.
                let _ = ValidateRect(hwnd, None);
            }
            return LRESULT(0);
        }
        Step::Wake(size) => {
            if let Some((w, l)) = size {
                DefSubclassProc(hwnd, WM_SIZE, WPARAM(w), LPARAM(l));
            }
            let _ = InvalidateRect(hwnd, None, false);
        }
    }
    // The default handling first (it sets the minimum size), then the maximized bounds.
    let res = DefSubclassProc(hwnd, msg, wparam, lparam);
    if msg == WM_GETMINMAXINFO && lparam.0 != 0 {
        let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut info = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
        if GetMonitorInfoW(mon, &mut info).as_bool() {
            let r = |x: windows::Win32::Foundation::RECT| (x.left, x.top, x.right, x.bottom);
            let ((x, y), (w, h)) = maximized_bounds(r(info.rcMonitor), r(info.rcWork));
            let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
            mmi.ptMaxPosition.x = x;
            mmi.ptMaxPosition.y = y;
            mmi.ptMaxSize.x = w;
            mmi.ptMaxSize.y = h;
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::maximized_bounds;

    #[test]
    fn a_maximized_window_fills_the_work_area_only() {
        // 1920x1080 with a 48 px taskbar at the bottom.
        assert_eq!(maximized_bounds((0, 0, 1920, 1080), (0, 0, 1920, 1032)), ((0, 0), (1920, 1032)));
        // Taskbar on the left.
        assert_eq!(maximized_bounds((0, 0, 1920, 1080), (60, 0, 1920, 1080)), ((60, 0), (1860, 1080)));
        // A second monitor left of the first: positions are relative to its own origin.
        assert_eq!(maximized_bounds((-2560, 0, 0, 1440), (-2560, 0, 0, 1392)), ((0, 0), (2560, 1392)));
        // Taskbar at the top of a monitor below the first one.
        assert_eq!(maximized_bounds((0, 1080, 1920, 2160), (0, 1128, 1920, 2160)), ((0, 48), (1920, 1032)));
    }

    /// The graphics card goes away while the computer goes to sleep; drawing then fails
    /// and ended the program.
    #[test]
    fn nothing_is_drawn_between_the_sleep_and_the_wake_message() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use windows::core::w;
        use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, SendMessageW, WINDOW_EX_STYLE, WM_PAINT,
            WM_POWERBROADCAST, WM_SIZE, WNDCLASSW, WS_OVERLAPPEDWINDOW,
        };
        static PAINTS: AtomicUsize = AtomicUsize::new(0);
        static SIZE: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
            match msg {
                WM_PAINT => {
                    PAINTS.fetch_add(1, Ordering::SeqCst);
                    LRESULT(0)
                }
                WM_SIZE => {
                    SIZE.store(l.0 as usize, Ordering::SeqCst);
                    LRESULT(0)
                }
                _ => DefWindowProcW(hwnd, msg, w, l),
            }
        }
        const SUSPEND: usize = 4;
        const RESUME_AUTOMATIC: usize = 0x12;
        // SAFETY: a hidden window of this test only, destroyed at the end.
        unsafe {
            let hinst = HINSTANCE(GetModuleHandleW(None).expect("module").0);
            let class = w!("TCP_Win32_Sleep_Test_Class");
            let wc = WNDCLASSW { lpfnWndProc: Some(wnd_proc), hInstance: hinst, lpszClassName: class, ..Default::default() };
            assert_ne!(RegisterClassW(&wc), 0);
            let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), class, w!("t"), WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, None, None, hinst, None)
                .expect("window");
            super::keep_in_work_area(hwnd.0 as isize);
            let send = |msg, w: usize, l: isize| SendMessageW(hwnd, msg, WPARAM(w), LPARAM(l));
            let paints = || PAINTS.load(Ordering::SeqCst);

            let before = paints();
            send(WM_PAINT, 0, 0);
            assert_eq!(paints(), before + 1);

            SIZE.store(0, Ordering::SeqCst);
            send(WM_POWERBROADCAST, SUSPEND, 0);
            send(WM_PAINT, 0, 0);
            send(WM_SIZE, 0, 77);
            assert_eq!((paints(), SIZE.load(Ordering::SeqCst)), (before + 1, 0));

            // Awake again: the size it missed arrives, and it draws.
            send(WM_POWERBROADCAST, RESUME_AUTOMATIC, 0);
            assert_eq!(SIZE.load(Ordering::SeqCst), 77);
            send(WM_PAINT, 0, 0);
            assert_eq!(paints(), before + 2);
            let _ = DestroyWindow(hwnd);
        }
    }

    #[test]
    fn odd_rectangles_never_give_a_negative_size() {
        let (_, (w, h)) = maximized_bounds((0, 0, 100, 100), (50, 50, 10, 10));
        assert!(w >= 0 && h >= 0);
        let (_, (w, h)) = maximized_bounds((i32::MIN, i32::MIN, i32::MAX, i32::MAX), (i32::MIN, 0, i32::MAX, 0));
        assert!(w >= 0 && h >= 0);
    }
}
