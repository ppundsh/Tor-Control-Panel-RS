//! Restricts a folder to the current Windows account (plus SYSTEM and Administrators),
//! so other local accounts cannot read or change Tor's keys and the panel's settings.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenUser,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// String SID (`S-1-5-21-…`) of the account this process runs as, read from the process
/// token (environment variables such as `USERNAME` can name a different account).
pub fn current_user_sid() -> Result<String, String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| e.to_string())?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(8)];
        let res = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            (buf.len() * 8) as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        res.map_err(|e| e.to_string())?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = user.User.Sid;
        let auth = &*GetSidIdentifierAuthority(sid);
        let a = auth.Value.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        let mut out = format!("S-1-{a}");
        let n = *GetSidSubAuthorityCount(sid);
        for i in 0..u32::from(n) {
            out.push_str(&format!("-{}", *GetSidSubAuthority(sid, i)));
        }
        Ok(out)
    }
}

/// `%SystemRoot%\System32\icacls.exe` by full path, so a file named `icacls.exe` beside
/// the panel can never be run instead.
fn icacls() -> PathBuf {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("icacls.exe")
}

fn run(args: &[&std::ffi::OsStr]) -> Result<(), String> {
    let out = Command::new(icacls())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Removes inherited permissions and grants full control only to the current account
/// (by SID), SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544); then makes the
/// current account the owner of everything inside and resets every file and subfolder
/// to inherit exactly that, dropping permissions another account may have set on files
/// it placed there beforehand. Run on every start (not once), so later changes are
/// undone too.
pub fn restrict_to_current_user(dir: &Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let user = format!("*{sid}:(OI)(CI)F");
    let d = dir.as_os_str();
    run(&[
        d,
        "/inheritance:r".as_ref(),
        "/grant:r".as_ref(),
        user.as_ref(),
        "/grant:r".as_ref(),
        "*S-1-5-18:(OI)(CI)F".as_ref(),
        "/grant:r".as_ref(),
        "*S-1-5-32-544:(OI)(CI)F".as_ref(),
        "/Q".as_ref(),
    ])?;
    let has_children = std::fs::read_dir(dir).map(|mut r| r.next().is_some()).unwrap_or(false);
    if has_children {
        let children = dir.join("*");
        run(&[children.as_os_str(), "/reset".as_ref(), "/T".as_ref(), "/C".as_ref(), "/Q".as_ref()])?;
    }
    let owner = format!("*{sid}");
    run(&[d, "/setowner".as_ref(), owner.as_ref(), "/T".as_ref(), "/C".as_ref(), "/Q".as_ref()])
}
