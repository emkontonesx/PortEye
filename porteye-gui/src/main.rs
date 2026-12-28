#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use porteye_core::system::{get_system_theme, is_elevated, open_folder, relaunch_elevated};
use porteye_core::watch::WatchEngine;
use porteye_core::{
    AppConfig, BackendKind, KillMode, KillReport, PortEye, ProcessDetails, RefreshMode,
    ScanSnapshot, SystemThemeInfo, ThemePreference, WatchCondition, WatchEvent, WatchRule,
};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow, WindowEvent};
use tauri_plugin_notification::NotificationExt;

struct AppState {
    eye: Mutex<PortEye>,
    config: Mutex<AppConfig>,
    watch_engine: Mutex<WatchEngine>,
    watch_events: Mutex<Vec<WatchEvent>>,
    last_snapshot: Mutex<Option<ScanSnapshot>>,
    force_exit: AtomicBool,
    #[cfg(windows)]
    etw_rx: Mutex<Option<std::sync::mpsc::Receiver<u64>>>,
}

#[derive(Debug, Clone, Serialize)]
struct BootstrapInfo {
    config: AppConfig,
    system_theme: SystemThemeInfo,
    is_elevated: bool,
    etw_active: bool,
    etw_warning: Option<String>,
    watch_rules: Vec<WatchRule>,
    watch_events: Vec<WatchEvent>,
    initial_snapshot: ScanSnapshot,
}

#[derive(Debug, Clone, Serialize)]
struct UpdateConfigResult {
    config: AppConfig,
    etw_active: bool,
    warning: Option<String>,
}

fn apply_window_effect(window: &WebviewWindow, theme_pref: ThemePreference) {
    #[cfg(target_os = "windows")]
    {
        let sys = get_system_theme();
        let dark = match theme_pref {
            ThemePreference::System => Some(sys.is_dark),
            ThemePreference::Dark => Some(true),
            ThemePreference::Light => Some(false),
        };
        if sys.is_windows_11 {
            let _ = window_vibrancy::apply_mica(window, dark);
        } else {
            let tint = if dark.unwrap_or(true) {
                Some((24, 24, 28, 200))
            } else {
                Some((245, 245, 248, 210))
            };
            let _ = window_vibrancy::apply_acrylic(window, tint);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, theme_pref);
    }
}

fn run_scan_and_notify(app: &AppHandle, state: &AppState) -> Result<ScanSnapshot, String> {
    let snapshot = {
        let mut eye = state.eye.lock().map_err(|_| "PortEye lock poisoned")?;
        eye.scan_all_raw().map_err(|e| e.to_string())?
    };

    // Evaluate watch rules
    let events = {
        let mut engine = state
            .watch_engine
            .lock()
            .map_err(|_| "WatchEngine lock poisoned")?;
        engine.evaluate(&snapshot.entries, snapshot.timestamp_ms)
    };

    if !events.is_empty() {
        let notify_enabled = state
            .config
            .lock()
            .map(|c| c.watch_notifications)
            .unwrap_or(true);

        if let Ok(mut history) = state.watch_events.lock() {
            for ev in &events {
                history.insert(0, ev.clone());
            }
            history.truncate(200);
        }

        for ev in events {
            let _ = app.emit("porteye://watch-event", &ev);
            if notify_enabled {
                let _ = app
                    .notification()
                    .builder()
                    .title(format!("PortEye • Port {}", ev.port))
                    .body(&ev.message)
                    .show();
            }
        }
    }

    if let Ok(mut last) = state.last_snapshot.lock() {
        *last = Some(snapshot.clone());
    }

    let _ = app.emit("porteye://snapshot", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
fn get_bootstrap_info(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<BootstrapInfo, String> {
    let config = state
        .config
        .lock()
        .map_err(|_| "config lock poisoned")?
        .clone();
    let watch_rules = state
        .watch_engine
        .lock()
        .map_err(|_| "watch lock poisoned")?
        .rules()
        .to_vec();
    let watch_events = state
        .watch_events
        .lock()
        .map_err(|_| "watch events lock poisoned")?
        .clone();

    let snapshot = run_scan_and_notify(&app, &state)?;
    let etw_active = snapshot.etw_active;
    let etw_warning = if config.backend == BackendKind::WinApiEtw && !etw_active && !is_elevated() {
        Some("ETW mode requires Administrator privileges; using WinAPI polling fallback.".into())
    } else {
        None
    };

    Ok(BootstrapInfo {
        config,
        system_theme: get_system_theme(),
        is_elevated: is_elevated(),
        etw_active,
        etw_warning,
        watch_rules,
        watch_events,
        initial_snapshot: snapshot,
    })
}

#[tauri::command]
fn scan_now(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<ScanSnapshot, String> {
    run_scan_and_notify(&app, &state)
}

#[tauri::command]
fn inspect_pid(pid: u32, state: State<'_, Arc<AppState>>) -> Result<ProcessDetails, String> {
    let mut eye = state.eye.lock().map_err(|_| "PortEye lock poisoned")?;
    eye.inspect_pid(pid).map_err(|e| e.to_string())
}

#[tauri::command]
fn kill_process(
    pid: u32,
    mode: KillMode,
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<KillReport, String> {
    let report = {
        let eye = state.eye.lock().map_err(|_| "PortEye lock poisoned")?;
        eye.kill_pid(pid, mode).map_err(|e| e.to_string())?
    };
    // Give the OS socket table a brief moment to update, then push fresh snapshot
    std::thread::sleep(Duration::from_millis(120));
    let _ = run_scan_and_notify(&app, &state);
    Ok(report)
}

#[tauri::command]
fn open_process_folder(path: String) -> Result<(), String> {
    open_folder(&path).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_os_theme() -> SystemThemeInfo {
    get_system_theme()
}

#[tauri::command]
fn update_config(
    mut new_config: AppConfig,
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, Arc<AppState>>,
) -> Result<UpdateConfigResult, String> {
    new_config.refresh_interval_ms = new_config.refresh_interval_ms.clamp(250, 30_000);

    let mut warning: Option<String> = None;
    let etw_active;

    {
        let mut eye = state.eye.lock().map_err(|_| "PortEye lock poisoned")?;
        eye.set_backend(new_config.backend)
            .map_err(|e| e.to_string())?;

        #[cfg(windows)]
        {
            if new_config.backend == BackendKind::WinApiEtw {
                match eye.start_etw() {
                    Ok(rx) => {
                        if let Ok(mut rx_slot) = state.etw_rx.lock() {
                            *rx_slot = Some(rx);
                        }
                    }
                    Err(err) => {
                        if let Ok(mut rx_slot) = state.etw_rx.lock() {
                            *rx_slot = None;
                        }
                        warning = Some(err.to_string());
                    }
                }
            } else {
                eye.stop_etw();
                if let Ok(mut rx_slot) = state.etw_rx.lock() {
                    *rx_slot = None;
                }
            }
        }
        etw_active = eye.is_etw_active();
    }

    {
        let mut cfg = state.config.lock().map_err(|_| "config lock poisoned")?;
        *cfg = new_config.clone();
    }
    let _ = new_config.save();
    apply_window_effect(&window, new_config.theme);

    let _ = run_scan_and_notify(&app, &state);

    Ok(UpdateConfigResult {
        config: new_config,
        etw_active,
        warning,
    })
}

#[tauri::command]
fn relaunch_as_admin(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    relaunch_elevated().map_err(|e| e.to_string())?;
    state.force_exit.store(true, Ordering::SeqCst);
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn add_watch_rule(
    port: u16,
    condition: WatchCondition,
    label: Option<String>,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<WatchRule>, String> {
    let id = format!(
        "w-{}-{}",
        port,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let mut engine = state
        .watch_engine
        .lock()
        .map_err(|_| "watch lock poisoned")?;
    engine.add_rule(WatchRule {
        id,
        port,
        condition,
        enabled: true,
        label,
    });
    // Prime state with latest snapshot so immediate baseline is known
    if let Ok(last) = state.last_snapshot.lock() {
        if let Some(ref snap) = *last {
            let _ = engine.evaluate(&snap.entries, snap.timestamp_ms);
        }
    }
    Ok(engine.rules().to_vec())
}

#[tauri::command]
fn remove_watch_rule(id: String, state: State<'_, Arc<AppState>>) -> Result<Vec<WatchRule>, String> {
    let mut engine = state
        .watch_engine
        .lock()
        .map_err(|_| "watch lock poisoned")?;
    engine.remove_rule(&id);
    Ok(engine.rules().to_vec())
}

#[tauri::command]
fn toggle_watch_rule(
    id: String,
    enabled: bool,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<WatchRule>, String> {
    let mut engine = state
        .watch_engine
        .lock()
        .map_err(|_| "watch lock poisoned")?;
    engine.set_enabled(&id, enabled);
    Ok(engine.rules().to_vec())
}

#[tauri::command]
fn clear_watch_events(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let mut history = state
        .watch_events
        .lock()
        .map_err(|_| "watch events lock poisoned")?;
    history.clear();
    Ok(())
}

fn spawn_monitor_loop(app: AppHandle, state: Arc<AppState>) {
    std::thread::Builder::new()
        .name("porteye-monitor".into())
        .spawn(move || {
            let mut last_scan = Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(120));

                let (mode, interval_ms, has_watches) = {
                    let cfg = match state.config.lock() {
                        Ok(c) => c.clone(),
                        Err(_) => continue,
                    };
                    let watches = state
                        .watch_engine
                        .lock()
                        .map(|w| w.rules().iter().any(|r| r.enabled))
                        .unwrap_or(false);
                    (cfg.refresh_mode, cfg.refresh_interval_ms, watches)
                };

                let mut etw_triggered = false;
                #[cfg(windows)]
                {
                    if let Ok(rx_guard) = state.etw_rx.lock() {
                        if let Some(ref rx) = *rx_guard {
                            while rx.try_recv().is_ok() {
                                etw_triggered = true;
                            }
                        }
                    }
                }

                let elapsed_ms = last_scan.elapsed().as_millis() as u64;
                let should_scan = match mode {
                    RefreshMode::Auto => {
                        (etw_triggered && elapsed_ms >= 200) || elapsed_ms >= interval_ms
                    }
                    RefreshMode::Manual => {
                        // In Manual mode, only background-scan if user has active watch rules
                        has_watches && (etw_triggered || elapsed_ms >= interval_ms.max(1000))
                    }
                };

                if should_scan {
                    last_scan = Instant::now();
                    let _ = run_scan_and_notify(&app, &state);
                }
            }
        })
        .ok();
}

fn main() {
    let config = AppConfig::load();
    let mut eye = PortEye::new(config.backend);

    #[cfg(windows)]
    let initial_etw_rx = if config.backend == BackendKind::WinApiEtw && is_elevated() {
        eye.start_etw().ok()
    } else {
        None
    };

    let state = Arc::new(AppState {
        eye: Mutex::new(eye),
        config: Mutex::new(config.clone()),
        watch_engine: Mutex::new(WatchEngine::new()),
        watch_events: Mutex::new(Vec::new()),
        last_snapshot: Mutex::new(None),
        force_exit: AtomicBool::new(false),
        #[cfg(windows)]
        etw_rx: Mutex::new(initial_etw_rx),
    });

    let state_for_setup = Arc::clone(&state);
    let state_for_window = Arc::clone(&state);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(state)
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                apply_window_effect(&window, config.theme);
            }

            // System tray setup
            let show_item = MenuItem::with_id(app, "show", "Show PortEye", true, None::<&str>)?;
            let refresh_item =
                MenuItem::with_id(app, "refresh", "Refresh Now", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &refresh_item, &quit_item])?;

            let tray_state = Arc::clone(&state_for_setup);
            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("PortEye — Port & Process Monitor")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                    "refresh" => {
                        let _ = run_scan_and_notify(app, &tray_state);
                    }
                    "quit" => {
                        tray_state.force_exit.store(true, Ordering::SeqCst);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app);

            spawn_monitor_loop(app.handle().clone(), Arc::clone(&state_for_setup));
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let force = state_for_window.force_exit.load(Ordering::SeqCst);
                let minimize_to_tray = state_for_window
                    .config
                    .lock()
                    .map(|c| c.minimize_to_tray)
                    .unwrap_or(false);
                if !force && minimize_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_info,
            scan_now,
            inspect_pid,
            kill_process,
            open_process_folder,
            get_os_theme,
            update_config,
            relaunch_as_admin,
            add_watch_rule,
            remove_watch_rule,
            toggle_watch_rule,
            clear_watch_events,
        ])
        .run(tauri::generate_context!())
        .expect("error while running PortEye GUI");
}
