#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Product name shown in the window title, tray, notifications and About page.
pub const APP_NAME: &str = "Tor Control Panel RS";

mod app;
mod diagnostics;
mod display_reset;
mod i18n;
mod i18n_adv;
mod i18n_ui;
mod ident;
mod list_anim;
mod live_status;
mod log_i18n;
mod log_tor_zh;
mod motion;
mod platform;
mod reflow;
mod sbom;
mod self_update;
mod shell_layout;
mod theme_win11;
mod translations;
mod views;
mod widgets;

use app::TcpApp;
use crate::platform::profile::{parse_profile_arg, resolve_profile_paths, ProfileLock};

/// The two steps of the release workflow that need this very program. They end it before
/// it opens a window or creates its Data folder.
fn release_step() -> Option<Result<(), String>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [step, file] = args.as_slice() else { return None };
    let file = std::path::Path::new(file);
    match step.to_str()? {
        "--write-sbom" => {
            Some(sbom::release_cyclonedx_json().and_then(|t| std::fs::write(file, t).map_err(|e| e.to_string())))
        }
        "--verify-update" => Some(tcp_core::update::verify_release_folder(file).map(|name| println!("signature valid: {name}"))),
        _ => None,
    }
}

fn main() -> eframe::Result<()> {
    if let Some(result) = release_step() {
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return Ok(());
    }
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
                // The graphics driver was reset: start again instead of ending.
                if info.location().is_some_and(|l| display_reset::is_display_failure(l.file())) && display_reset::restart() {
                    std::process::exit(101);
                }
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
    let resumed = display_reset::resumed();
    // After a restart the previous program may still be closing: wait for its profile lock.
    self_update::cleanup_after_update();
    let mut acquired = ProfileLock::acquire(&profile_paths.profile_dir);
    if acquired.is_err() && (self_update::started_after_update() || resumed.is_some()) {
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

    if let Some(r) = &resumed {
        std::thread::sleep(r.wait());
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1120.0, 740.0])
        .with_min_inner_size(shell_layout::MIN_WINDOW)
        .with_decorations(false)
        .with_transparent(true)
        .with_title(crate::APP_NAME);
    // Window size and place from the last run, only when they make sense (a size saved
    // while minimized or hidden would open a tiny window).
    if let Some(g) = app::WindowGeometry::load(&profile_paths.profile_dir) {
        viewport = viewport.with_inner_size([g.w, g.h]).with_position([g.x, g.y]).with_maximized(g.maximized);
    }

    // An empty icon keeps eframe from setting one scaled from a single image, which it does
    // whenever the window is first activated; the program sets its own (`sync_status_icons`).
    let viewport = viewport.with_icon(std::sync::Arc::new(egui::IconData::default()));

    let options = eframe::NativeOptions {
        viewport,
        // egui's own state stays in the profile folder, not in the user's AppData. The
        // window's size and place are kept by the program itself (checked before use).
        persistence_path: Some(profile_paths.window_state_file.clone()),
        persist_window: false,
        ..Default::default()
    };

    let ended = eframe::run_native(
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
    );
    // The window could not be opened or a frame could not be shown.
    if let Err(e) = &ended {
        if display_reset::is_display_error(e) {
            if display_reset::restart() {
                return Ok(());
            }
            crate::platform::profile::error_box(crate::APP_NAME, &format!("無法使用顯示卡繪製視窗。\nCannot draw the window with the graphics card.\n\n{e}"));
        }
    }
    ended
}
