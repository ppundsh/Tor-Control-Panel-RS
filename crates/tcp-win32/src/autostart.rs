//! Start with Windows: one value of this program under
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (the current user only, no
//! administrator rights). Only the program's own value is read, written or removed.

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Where Task Manager's "Startup apps" keeps entries the user turned off.
const APPROVED_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

/// Argument added to the start-up command, so the program knows it was started at sign-in.
pub const AUTOSTART_ARG: &str = "--autostart";

/// Command line for the Run value: the program, [`AUTOSTART_ARG`] and any extra arguments.
pub fn command_line(exe: &std::path::Path, extra_args: &[String]) -> String {
    let mut cmd = format!("\"{}\" {AUTOSTART_ARG}", exe.display());
    for a in extra_args {
        cmd.push(' ');
        cmd.push_str(a);
    }
    cmd
}

fn read_value(key: &str, name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, &HSTRING::from(key), 0, KEY_QUERY_VALUE, &mut hkey).is_err() {
            return None;
        }
        let name = HSTRING::from(name);
        let mut size: u32 = 0;
        let mut ty = REG_VALUE_TYPE::default();
        let mut out = None;
        if RegQueryValueExW(hkey, &name, None, Some(&mut ty), None, Some(&mut size)).is_ok() && size <= 64 * 1024 {
            let mut buf = vec![0u8; size as usize];
            if RegQueryValueExW(hkey, &name, None, Some(&mut ty), Some(buf.as_mut_ptr()), Some(&mut size)).is_ok() {
                buf.truncate(size as usize);
                out = Some((ty, buf));
            }
        }
        let _ = RegCloseKey(hkey);
        out
    }
}

/// The command stored under `name`, if any.
pub fn current(name: &str) -> Option<String> {
    let (ty, buf) = read_value(RUN_KEY, name)?;
    if ty != REG_SZ {
        return None;
    }
    let wide: Vec<u16> = buf.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let s = String::from_utf16_lossy(&wide);
    Some(s.trim_end_matches('\0').to_string())
}

/// True when the user turned the entry off in Task Manager (Startup apps).
pub fn disabled_in_task_manager(name: &str) -> bool {
    read_value(APPROVED_KEY, name).is_some_and(|(_, b)| b.first().is_some_and(|f| f & 1 == 1))
}

/// Writes (`Some(command)`) or removes (`None`) the program's Run value.
pub fn set(name: &str, command: Option<&str>) -> Result<(), String> {
    unsafe {
        let mut hkey = HKEY::default();
        let st = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            &HSTRING::from(RUN_KEY),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_QUERY_VALUE,
            None,
            &mut hkey,
            None,
        );
        if st.is_err() {
            return Err(format!("RegCreateKeyExW: {}", st.0));
        }
        let name = HSTRING::from(name);
        let st = match command {
            Some(cmd) => {
                let wide: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|w| w.to_le_bytes()).collect();
                RegSetValueExW(hkey, &name, 0, REG_SZ, Some(&bytes))
            }
            None => {
                let st = RegDeleteValueW(hkey, &name);
                // Already gone is fine.
                if st.0 == 2 { windows::Win32::Foundation::ERROR_SUCCESS } else { st }
            }
        };
        let _ = RegCloseKey(hkey);
        if st.is_err() {
            return Err(format!("registry: {}", st.0));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_line_quotes_the_path() {
        let cmd = super::command_line(std::path::Path::new(r"C:\Program Files\TCP\tcp.exe"), &["-profile=Work".to_string()]);
        assert_eq!(cmd, r#""C:\Program Files\TCP\tcp.exe" --autostart -profile=Work"#);
    }
}
