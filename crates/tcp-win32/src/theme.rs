use windows::core::{s, w};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute, DWMWINDOWATTRIBUTE,
    DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, GWL_STYLE, SWP_FRAMECHANGED, SWP_NOMOVE,
    SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, WM_PAINT, WS_CAPTION, WS_SYSMENU,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win11Theme {
    pub dark_mode: bool,
    pub accent_rgb: [u8; 3],
}

impl Default for Win11Theme {
    fn default() -> Self {
        Self {
            dark_mode: true,
            accent_rgb: [0, 120, 212], // Win11 default Fluent Blue
        }
    }
}

fn read_hkcu_dword(subkey: windows::core::PCWSTR, value_name: windows::core::PCWSTR) -> Option<u32> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let mut data: u32 = 0;
        let mut data_size: u32 = std::mem::size_of::<u32>() as u32;
        let mut reg_type = REG_DWORD;
        let status = RegQueryValueExW(
            hkey,
            value_name,
            None,
            Some(&mut reg_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_size),
        );
        let _ = RegCloseKey(hkey);
        if status.is_ok() {
            Some(data)
        } else {
            None
        }
    }
}

/// Queries Windows 11 system Light/Dark preference and DWM AccentColor.
pub fn query_system_theme() -> Win11Theme {
    let light_val = read_hkcu_dword(
        w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
        w!("AppsUseLightTheme"),
    );
    let dark_mode = light_val.map(|v| v == 0).unwrap_or(true);

    // DWM AccentColor is stored as ABGR
    let accent_abgr = read_hkcu_dword(
        w!(r"Software\Microsoft\Windows\DWM"),
        w!("AccentColor"),
    );
    let accent_rgb = match accent_abgr {
        Some(c) => [(c & 0xFF) as u8, ((c >> 8) & 0xFF) as u8, ((c >> 16) & 0xFF) as u8],
        None => [0, 120, 212],
    };

    Win11Theme {
        dark_mode,
        accent_rgb,
    }
}

/// Applies Win11 immersive dark mode and Mica Alt / Mica backdrop to the native HWND.
pub fn apply_win11_dwm(hwnd_raw: isize, dark_mode: bool) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let dark: BOOL = if dark_mode { BOOL(1) } else { BOOL(0) };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const _ as *const _,
            std::mem::size_of::<BOOL>() as u32,
        );
        // Preserve crisp Windows 11 rounded corners on borderless window (DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2).
        let corner_round: i32 = 2;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(33),
            &corner_round as *const _ as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        let margins = MARGINS {
            cxLeftWidth: -1,
            cxRightWidth: -1,
            cyTopHeight: -1,
            cyBottomHeight: -1,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
        suppress_nonclient_chrome(hwnd);

        // On OpenGL/wgl transparent windows, SetWindowCompositionAttribute (ACCENT_ENABLE_ACRYLICBLURBEHIND = 4)
        // provides true live-updating Acrylic frosted blur behind the sidebar and titlebar.
        #[repr(C)]
        struct AccentPolicy {
            accent_state: u32,
            accent_flags: u32,
            gradient_color: u32,
            animation_id: u32,
        }
        #[repr(C)]
        struct WindowCompositionAttribData {
            attrib: u32,
            pv_data: *mut core::ffi::c_void,
            cb_data: usize,
        }
        let mut applied_acrylic = false;
        if let Ok(user32) = GetModuleHandleW(w!("user32.dll")) {
            if let Some(proc) = GetProcAddress(user32, s!("SetWindowCompositionAttribute")) {
                type SetWcaFn = unsafe extern "system" fn(HWND, *mut WindowCompositionAttribData) -> BOOL;
                let set_wca: SetWcaFn = std::mem::transmute(proc);
                let mut policy = AccentPolicy {
                    accent_state: 4, // ACCENT_ENABLE_ACRYLICBLURBEHIND
                    accent_flags: 2,
                    gradient_color: if dark_mode { 0x661C_1C1C } else { 0x88F2_F2F2 },
                    animation_id: 0,
                };
                let mut data = WindowCompositionAttribData {
                    attrib: 19, // WCA_ACCENT_POLICY
                    pv_data: (&mut policy as *mut AccentPolicy).cast(),
                    cb_data: std::mem::size_of::<AccentPolicy>(),
                };
                if set_wca(hwnd, &mut data).as_bool() {
                    applied_acrylic = true;
                }
            }
        }

        if !applied_acrylic {
            let acrylic: i32 = 3;
            if DwmSetWindowAttribute(
                hwnd,
                DWMWA_SYSTEMBACKDROP_TYPE,
                &acrylic as *const _ as *const _,
                std::mem::size_of::<i32>() as u32,
            )
            .is_err()
            {
                let mica: i32 = 2;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_SYSTEMBACKDROP_TYPE,
                    &mica as *const _ as *const _,
                    std::mem::size_of::<i32>() as u32,
                );
            }
        }
    }
}

/// Finds the first visible top-level HWND (with a non-empty title) belonging to the current process.
pub fn find_current_process_hwnd() -> isize {
    struct SearchState {
        pid: u32,
        found: isize,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam.0 as *mut SearchState);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
        if win_pid == state.pid && IsWindowVisible(hwnd).as_bool() && GetWindowTextLengthW(hwnd) > 0 {
            state.found = hwnd.0 as isize;
            return BOOL(0);
        }
        BOOL(1)
    }

    let mut state = SearchState {
        pid: unsafe { GetCurrentProcessId() },
        found: 0,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut state as *mut _ as isize));
    }
    state.found
}

unsafe fn suppress_nonclient_chrome(hwnd: HWND) {
    let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    let strip = (WS_CAPTION.0 | WS_SYSMENU.0) as isize;
    if (style & strip) != 0 {
        SetWindowLongPtrW(hwnd, GWL_STYLE, style & !strip);
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
        );
    }

    #[repr(C)]
    struct WtaOptions {
        flags: u32,
        mask: u32,
    }
    let uxt = GetModuleHandleW(w!("uxtheme.dll"))
        .ok()
        .or_else(|| LoadLibraryW(w!("uxtheme.dll")).ok());
    if let Some(hmod) = uxt {
        if let Some(proc) = GetProcAddress(hmod, s!("SetWindowThemeAttribute")) {
            type SetWtaFn =
                unsafe extern "system" fn(HWND, u32, *const core::ffi::c_void, u32) -> windows_core::HRESULT;
            let set_wta: SetWtaFn = std::mem::transmute(proc);
            let opts = WtaOptions {
                flags: 0x0000_000F,
                mask: 0x0000_000F,
            };
            let _ = set_wta(
                hwnd,
                1,
                (&opts as *const WtaOptions).cast(),
                std::mem::size_of::<WtaOptions>() as u32,
            );
        }
    }
}

/// Re-strips `WS_CAPTION | WS_SYSMENU` if winit re-applied them during maximize/restore/resize.
pub fn ensure_borderless_window_style(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let strip = (WS_CAPTION.0 | WS_SYSMENU.0) as isize;
        if (style & strip) != 0 {
            suppress_nonclient_chrome(hwnd);
        }
    }
}

/// Finds a top-level HWND belonging to the current process whose title matches `title`,
/// including windows currently hidden via `SW_HIDE`.
pub fn find_window_by_title_in_current_process(title: &str) -> isize {
    struct SearchState {
        pid: u32,
        target: Vec<u16>,
        found: isize,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam.0 as *mut SearchState);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
        if win_pid == state.pid {
            let len = GetWindowTextLengthW(hwnd);
            if len > 0 {
                let mut buf = vec![0u16; (len as usize) + 1];
                let copied = GetWindowTextW(hwnd, &mut buf);
                if copied > 0 && &buf[..copied as usize] == state.target.as_slice() {
                    state.found = hwnd.0 as isize;
                    return BOOL(0);
                }
            }
        }
        BOOL(1)
    }

    let mut state = SearchState {
        pid: unsafe { GetCurrentProcessId() },
        target: title.encode_utf16().collect(),
        found: 0,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut state as *mut _ as isize));
    }
    state.found
}

/// Hides the window directly using `SW_HIDE` without altering `GWL_STYLE`.
pub fn hide_window_to_tray(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
}

/// Restores a window hidden to the tray, bringing it to the foreground.
pub fn restore_window_from_tray(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Posts `WM_PAINT` so a hidden (`SW_HIDE`) winit/eframe window wakes up and processes queued events.
pub fn wake_hidden_window(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let _ = PostMessageW(hwnd, WM_PAINT, WPARAM(0), LPARAM(0));
    }
}

/// Makes native popup menus of this process (the tray menu) follow the light / dark
/// theme. Uses uxtheme's `SetPreferredAppMode` (ordinal 135) and `FlushMenuThemes`
/// (ordinal 136), available since Windows 10 1903; silently does nothing elsewhere.
pub fn set_native_menu_theme(dark_mode: bool) {
    // PreferredAppMode: 2 = ForceDark, 3 = ForceLight.
    type SetPreferredAppMode = unsafe extern "system" fn(i32) -> i32;
    type FlushMenuThemes = unsafe extern "system" fn();
    unsafe {
        let Ok(hmod) = LoadLibraryW(w!("uxtheme.dll")) else {
            return;
        };
        let ord = |n: usize| windows::core::PCSTR(n as *const u8);
        if let Some(p) = GetProcAddress(hmod, ord(135)) {
            let f: SetPreferredAppMode = std::mem::transmute(p);
            f(if dark_mode { 2 } else { 3 });
        }
        if let Some(p) = GetProcAddress(hmod, ord(136)) {
            let f: FlushMenuThemes = std::mem::transmute(p);
            f();
        }
    }
}

/// A popup menu (the tray menu) of the calling thread is open. Its messages are handled
/// while it is shown, so the interface keeps running; the menu must not be replaced then.
pub fn popup_menu_open() -> bool {
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{GetGUIThreadInfo, GUITHREADINFO, GUI_POPUPMENUMODE};
    let mut info = GUITHREADINFO { cbSize: std::mem::size_of::<GUITHREADINFO>() as u32, ..Default::default() };
    // SAFETY: only reads the state of the calling thread into `info`.
    unsafe { GetGUIThreadInfo(GetCurrentThreadId(), &mut info) }.is_ok() && info.flags.contains(GUI_POPUPMENUMODE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, LRESULT};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, PeekMessageW,
        RegisterClassW, TranslateMessage, UnregisterClassW, CW_USEDEFAULT, MSG, PM_REMOVE,
        WINDOW_EX_STYLE, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    static PAINT_SEEN: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn test_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_PAINT {
            PAINT_SEEN.store(true, Ordering::SeqCst);
            return LRESULT(0);
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    static OPEN_SEEN: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn close_menu_timer(_hwnd: HWND, _msg: u32, _id: usize, _time: u32) {
        OPEN_SEEN.store(popup_menu_open(), Ordering::SeqCst);
        let _ = windows::Win32::UI::WindowsAndMessaging::EndMenu();
    }

    #[test]
    fn an_open_popup_menu_is_noticed() {
        use windows::Win32::UI::WindowsAndMessaging::{
            AppendMenuW, CreatePopupMenu, DestroyMenu, KillTimer, SetTimer, TrackPopupMenu, MF_STRING, TPM_LEFTALIGN,
        };
        assert!(!popup_menu_open());
        unsafe {
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0), w!("STATIC"), w!("TCP_Win32_Menu_Test"), WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, None, None, None, None,
            )
            .expect("CreateWindowExW");
            let menu = CreatePopupMenu().expect("CreatePopupMenu");
            AppendMenuW(menu, MF_STRING, 1, w!("x")).expect("AppendMenuW");
            let timer = SetTimer(hwnd, 1, 30, Some(close_menu_timer));
            assert_ne!(timer, 0);
            let _ = TrackPopupMenu(menu, TPM_LEFTALIGN, 0, 0, 0, hwnd, None);
            let _ = KillTimer(hwnd, 1);
            let _ = DestroyMenu(menu);
            let _ = DestroyWindow(hwnd);
        }
        assert!(OPEN_SEEN.load(Ordering::SeqCst));
        assert!(!popup_menu_open());
    }

    #[test]
    fn hidden_window_receives_posted_wm_paint_and_restores() {
        PAINT_SEEN.store(false, Ordering::SeqCst);
        let class_name = w!("TCP_Win32_Tray_Test_Class");
        let title = "TCP_Win32_Tray_Test_Window";
        let title_wide = w!("TCP_Win32_Tray_Test_Window");

        unsafe {
            let hmod = GetModuleHandleW(None).expect("GetModuleHandleW");
            let hinst = HINSTANCE(hmod.0);
            let wc = WNDCLASSW {
                lpfnWndProc: Some(test_wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name,
                ..Default::default()
            };
            let atom = RegisterClassW(&wc);
            assert_ne!(atom, 0);

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                title_wide,
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                200,
                150,
                None,
                None,
                hinst,
                None,
            )
            .expect("CreateWindowExW");

            let raw = hwnd.0 as isize;
            assert!(!IsWindowVisible(hwnd).as_bool());
            assert_eq!(find_window_by_title_in_current_process(title), raw);

            wake_hidden_window(raw);
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            assert!(
                PAINT_SEEN.load(Ordering::SeqCst),
                "hidden HWND should still receive posted WM_PAINT"
            );

            restore_window_from_tray(raw);
            assert!(IsWindowVisible(hwnd).as_bool());

            hide_window_to_tray(raw);
            assert!(!IsWindowVisible(hwnd).as_bool());

            let _ = DestroyWindow(hwnd);
            let _ = UnregisterClassW(PCWSTR(class_name.as_ptr()), hinst);
        }
    }
}
