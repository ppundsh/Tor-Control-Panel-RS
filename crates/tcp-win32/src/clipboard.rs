//! Clipboard text kept out of clipboard history, the cloud clipboard and clipboard
//! monitors (Windows 10 1809+ honour these formats; older systems ignore them).

use windows::core::w;
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

const CF_UNICODETEXT: u32 = 13;

/// Puts `bytes` on the open clipboard as `format`; the system owns the memory afterwards.
unsafe fn put(format: u32, bytes: &[u8]) -> Result<(), String> {
    let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)).map_err(|e| e.to_string())?;
    let p = GlobalLock(mem) as *mut u8;
    if p.is_null() {
        let _ = GlobalFree(mem);
        return Err("GlobalLock failed".into());
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
    let _ = GlobalUnlock(mem);
    if let Err(e) = SetClipboardData(format, HANDLE(mem.0)) {
        let _ = GlobalFree(HGLOBAL(mem.0));
        return Err(e.to_string());
    }
    Ok(())
}

/// Copies `text`, marked so that Windows does not keep it in clipboard history (Win+V),
/// does not sync it to other devices and clipboard monitors skip it.
/// `hwnd` is the program's window (the clipboard needs an owner).
pub fn copy_private(hwnd: isize, text: &str) -> Result<(), String> {
    if hwnd == 0 {
        return Err("no window".into());
    }
    let mut utf16: Vec<u8> = Vec::with_capacity(text.len() * 2 + 2);
    for u in text.encode_utf16().chain(std::iter::once(0)) {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    let zero = 0u32.to_le_bytes();
    // SAFETY: the clipboard is opened, filled and closed on this thread; every buffer
    // handed to the system is allocated here and released if the system refuses it.
    unsafe {
        let mut opened = false;
        for _ in 0..10 {
            if OpenClipboard(HWND(hwnd as *mut core::ffi::c_void)).is_ok() {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if !opened {
            return Err("clipboard busy".into());
        }
        let res = (|| {
            EmptyClipboard().map_err(|e| e.to_string())?;
            put(CF_UNICODETEXT, &utf16)?;
            for name in [w!("ExcludeClipboardContentFromMonitorProcessing"), w!("CanIncludeInClipboardHistory"), w!("CanUploadToCloudClipboard")] {
                let f = RegisterClipboardFormatW(name);
                if f != 0 {
                    put(f, &zero)?;
                }
            }
            Ok(())
        })();
        let _ = CloseClipboard();
        res
    }
}
