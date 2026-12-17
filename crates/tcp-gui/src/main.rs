#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Product name shown in the window title, tray, notifications and About page.
pub const APP_NAME: &str = "Tor Control Panel RS";

mod app;
mod diagnostics;
mod i18n;
mod i18n_adv;
mod i18n_ui;
mod list_anim;
mod live_status;
mod log_i18n;
mod motion;
mod platform;
mod sbom;
mod self_update;
mod theme_win11;
mod translations;
mod views;
mod widgets;

use app::TcpApp;
use crate::platform::profile::{parse_profile_arg, resolve_profile_paths, ProfileLock};

fn main() -> eframe::Result<()> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));

    let profile_name = parse_profile_arg();
    // A crash writes what happened to Data\crash.log (beside the profiles) and says so,
    // instead of leaving a frozen window.
    {
        let crash_file = exe_dir.join("Data").join("crash.log");
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let bt = std::backtrace::Backtrace::force_capture();
            let thread = std::thread::current().name().unwrap_or("?").to_string();
            let text = format!(
                "{} {} panicked on thread '{thread}':\n{info}\n\n{bt}\n",
                crate::APP_NAME,
                env!("CARGO_PKG_VERSION"),
            );
            let _ = std::fs::create_dir_all(crash_file.parent().unwrap_or(std::path::Path::new(".")));
            let _ = std::fs::write(&crash_file, &text);
            default_hook(info);
            if thread == "main" {
                crate::platform::profile::error_box(
                    crate::APP_NAME,
                    &format!("程式發生錯誤，已將詳細資訊寫入：\n{}\n\n{info}", crash_file.display()),
                );
                std::process::exit(101);
            }
        }));
    }
    // Everything lives in the program's Data\ folder.
    let profile_paths = match resolve_profile_paths(&exe_dir, &profile_name) {
        Ok(p) => p,
        Err(e) => {
            crate::platform::profile::error_box(
                crate::APP_NAME,
                &format!(
                    "無法使用程式資料夾中的 Data\\ 存放設定（{e}）。\n請將程式放在目前使用者可寫入的資料夾（例如 D:\\Tools\\TorControlPanelRS），不要放在 Program Files。\n\nCannot keep the settings in the program's Data\\ folder ({e}). Put the program in a folder you can write to."
                ),
            );
            return Ok(());
        }
    };
    // After an update the previous program may still be closing: wait for its profile lock.
    self_update::cleanup_after_update();
    let mut acquired = ProfileLock::acquire(&profile_paths.profile_dir);
    if acquired.is_err() && self_update::started_after_update() {
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            acquired = ProfileLock::acquire(&profile_paths.profile_dir);
            if acquired.is_ok() {
                break;
            }
        }
        self_update::cleanup_after_update();
    }
    let lock = match acquired {
        Ok(l) => Some(l),
        Err(e) => {
            crate::platform::profile::error_box(
                crate::APP_NAME,
                &format!(
                    "此設定檔（{}）已由另一個 {} 使用中，請關閉該視窗後再開啟。\n\nThis profile is already in use by another instance ({e}).",
                    profile_paths.profile_name,
                    crate::APP_NAME
                ),
            );
            return Ok(());
        }
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1120.0, 740.0])
        .with_min_inner_size([880.0, 560.0])
        .with_decorations(false)
        .with_transparent(true)
        .with_title(crate::APP_NAME);
    // Window size and place from the last run, only when they make sense (a size saved
    // while minimized or hidden would open a tiny window).
    if let Some(g) = app::WindowGeometry::load(&profile_paths.profile_dir) {
        viewport = viewport.with_inner_size([g.w, g.h]).with_position([g.x, g.y]).with_maximized(g.maximized);
    }

    let rgba = app::render_status_icon_rgba(app::TrayStatusKind::Disconnected, 64);
    let viewport = viewport.with_icon(std::sync::Arc::new(egui::IconData {
        rgba,
        width: 64,
        height: 64,
    }));

    let options = eframe::NativeOptions {
        viewport,
        // egui's own state stays in the profile folder, not in the user's AppData. The
        // window's size and place are kept by the program itself (checked before use).
        persistence_path: Some(profile_paths.window_state_file.clone()),
        persist_window: false,
        ..Default::default()
    };

    eframe::run_native(
        crate::APP_NAME,
        options,
        Box::new(move |cc| {
            Ok(Box::new(TcpApp::new(
                cc,
                profile_paths,
                lock,
                exe_dir,
            )))
        }),
    )
}
