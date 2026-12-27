//! System font files, used in place instead of being copied into memory.

use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
use windows::Win32::System::Memory::{CreateFileMappingW, MapViewOfFile, FILE_MAP_READ, PAGE_READONLY};

/// Maps a file read-only for the rest of the program's life: Windows loads the parts that
/// are used, shares them with other programs and can drop them again at any time.
///
/// The file stays open without write sharing, so its contents cannot change. Call it only
/// for a fixed set of files: a mapping is never released.
pub fn map_file(path: &str) -> Option<&'static [u8]> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_DELETE.0)
        .open(path)
        .ok()?;
    let len = usize::try_from(file.metadata().ok()?.len()).ok()?;
    // SAFETY: `file` is an open handle; an empty file is refused by CreateFileMappingW.
    let view = unsafe {
        let map = CreateFileMappingW(HANDLE(file.as_raw_handle()), None, PAGE_READONLY, 0, 0, None).ok()?;
        // The view keeps the mapping alive after its handle is closed.
        let view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
        let _ = CloseHandle(map);
        view
    };
    if view.Value.is_null() {
        return None;
    }
    std::mem::forget(file);
    // SAFETY: the view covers the whole file (`len` bytes, which cannot shrink or be
    // written while `file` is open) and is never unmapped.
    Some(unsafe { std::slice::from_raw_parts(view.Value as *const u8, len) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_the_contents_and_refuses_the_rest() {
        let dir = std::env::temp_dir().join(format!("tcp_map_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a");
        let path = p.to_str().unwrap();
        assert!(map_file(path).is_none(), "missing");
        std::fs::write(&p, b"").unwrap();
        assert!(map_file(path).is_none(), "empty");
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        std::fs::write(&p, &data).unwrap();
        assert_eq!(map_file(path), Some(data.as_slice()));
        assert!(std::fs::write(&p, b"x").is_err(), "not writable while mapped");
    }
}
