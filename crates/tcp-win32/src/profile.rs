//! Windows side of the profile: the exclusive profile lock and the start-up error box.
//! (The profile folders themselves are portable: `tcp_core::profile`.)

use std::fs::{self, File, OpenOptions};
use std::path::Path;

pub struct ProfileLock {
    _file: File,
}

impl ProfileLock {
    pub fn acquire(profile_dir: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(profile_dir)?;
        let lock_path = profile_dir.join("lock.tcp");
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        // No sharing: a second instance on the same profile cannot open the file while
        // this handle lives, so two panels never write the same settings at once.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let file = opts.open(lock_path)?;
        Ok(Self { _file: file })
    }
}

/// Modal error box shown before the main window exists.
pub fn error_box(title: &str, text: &str) {
    use windows::core::HSTRING;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    unsafe {
        let _ = MessageBoxW(None, &HSTRING::from(text), &HSTRING::from(title), MB_OK | MB_ICONERROR);
    }
}
