use std::thread;
use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIIF_INFO, NIF_ICON, NIF_INFO, NIF_TIP, NIM_ADD, NIM_DELETE,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, LoadIconW, RegisterClassW, HWND_MESSAGE,
    IDI_APPLICATION, WNDCLASSW,
};

fn copy_utf16_bounded(dst: &mut [u16], src: &str) {
    let mut i = 0;
    for unit in src.encode_utf16() {
        if i + 1 >= dst.len() {
            break;
        }
        dst[i] = unit;
        i += 1;
    }
    if i < dst.len() {
        dst[i] = 0;
    }
}

unsafe extern "system" fn notify_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Shows a portable Windows 10/11 system balloon/toast notification without requiring installation.
pub fn show_notification(title: &str, message: &str) {
    let title_owned = title.to_string();
    let msg_owned = message.to_string();
    thread::spawn(move || unsafe {
        let hinst = GetModuleHandleW(None).unwrap_or_default();
        let class_name = w!("TcpRsNotifyClass");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(notify_wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let Ok(hwnd) = CreateWindowExW(
            Default::default(),
            class_name,
            w!("TcpRsNotify"),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinst,
            None,
        ) else {
            return;
        };

        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 0x5443_5001,
            uFlags: NIF_ICON | NIF_TIP | NIF_INFO,
            hIcon: LoadIconW(None, IDI_APPLICATION).unwrap_or_default(),
            dwInfoFlags: NIIF_INFO,
            ..Default::default()
        };
        copy_utf16_bounded(&mut nid.szTip, "Tor Control Panel RS");
        copy_utf16_bounded(&mut nid.szInfoTitle, &title_owned);
        copy_utf16_bounded(&mut nid.szInfo, &msg_owned);

        let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        thread::sleep(std::time::Duration::from_secs(5));
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        let _ = DestroyWindow(hwnd);
    });
}
