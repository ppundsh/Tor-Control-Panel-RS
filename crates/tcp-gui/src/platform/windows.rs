//! Windows implementation of the platform interface: the `tcp-win32` crate.

pub mod autostart {
    pub use tcp_win32::autostart::{command_line, current, set, AUTOSTART_ARG};

    /// The user turned the start-up entry off in the system (Task Manager › Startup apps).
    pub fn disabled_by_user(name: &str) -> bool {
        tcp_win32::autostart::disabled_in_task_manager(name)
    }
}

pub mod secrets {
    //! Data protection bound to the current user account (DPAPI).
    pub use tcp_win32::dpapi::{protect, unprotect};
}

pub mod clipboard {
    pub use tcp_win32::clipboard::copy_private;
}

pub mod identity {
    //! Windows Hello verification and security keys (FIDO2 hmac-secret).
    pub use tcp_win32::hello::{verify, Verification};
    pub use tcp_win32::webauthn::{hmac_secret, register as register_key, supported as keys_supported};
}

pub mod fs_security {
    pub use tcp_win32::acl::restrict_to_current_user;
}

pub mod net {
    pub use tcp_win32::net::verify_listener_owner;

    /// Full path of the program at the application end of a Tor stream.
    pub fn source_program(src: &str) -> Option<String> {
        tcp_win32::conn_owner::source_program(src).map(|p| p.to_string_lossy().into_owned())
    }

    /// The program's icon as RGBA pixels (width, height, pixels).
    pub fn program_icon(path: &str) -> Option<(u32, u32, Vec<u8>)> {
        tcp_win32::conn_owner::program_icon(std::path::Path::new(path))
    }
}

pub mod notify {
    pub use tcp_win32::notify::show_notification;
}

pub mod fonts {
    pub use tcp_win32::fonts::map_file;
}

pub mod locale {
    pub use tcp_win32::locale::display_language_is_chinese;
}

pub mod power {
    pub use tcp_win32::power::{set_efficiency_mode, trim_working_set, window_shown};
}

pub mod process {
    pub use tcp_win32::process::TorProcessHandle;
}

pub mod profile {
    pub use tcp_core::profile::{parse_profile_arg, resolve_profile_paths, ProfilePaths};
    pub use tcp_win32::profile::{error_box, ProfileLock};
}

pub mod theme {
    use crate::platform::SystemTheme;

    pub fn query_system_theme() -> SystemTheme {
        let t = tcp_win32::theme::query_system_theme();
        SystemTheme { dark_mode: t.dark_mode, accent_rgb: t.accent_rgb }
    }

    pub use tcp_win32::theme::{popup_menu_open, set_native_menu_theme};
}

pub mod tor_binary {
    pub use tcp_win32::version::{detect_tor_version, keygen_family};
}

pub mod window {
    //! The main window as a native handle (`isize`, `0` = none).
    pub use tcp_win32::theme::{
        ensure_borderless_window_style, find_current_process_hwnd as find_main_window,
        find_window_by_title_in_current_process as find_window_by_title, hide_window_to_tray,
        restore_window_from_tray, wake_hidden_window,
    };

    /// Icon sizes in pixels at the current scale (window: small and big), and the window's
    /// icons from images of an `.ico` file.
    pub use tcp_win32::icon::{set_window_icons, tray_icon_size, window_icon_sizes};

    /// Maximizing fills the monitor's work area, not the taskbar (the window has no caption).
    pub fn keep_maximized_in_work_area(hwnd: isize) {
        tcp_win32::maximize::keep_in_work_area(hwnd);
    }

    /// Window frame effects of the system (Windows 11: dark title area, Mica backdrop).
    pub fn apply_backdrop(hwnd: isize, dark_mode: bool) {
        tcp_win32::theme::apply_win11_dwm(hwnd, dark_mode);
    }
}
