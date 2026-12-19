// Prevents additional console window on Windows in release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use muse_agent_core::{server, Agent, PermissionMode, TunnelMode};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Manager, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

struct AppState {
    agent: Arc<Agent>,
}

#[tauri::command]
fn get_state(state: State<AppState>) -> serde_json::Value {
    state.agent.state_snapshot()
}

#[tauri::command]
async fn save_connection(
    state: State<'_, AppState>,
    agent_name: String,
    port: u16,
    hostname: String,
    tunnel_mode: String,
    bind_address: String,
) -> Result<(), String> {
    let mode = if tunnel_mode == "behind-shared-tunnel" {
        TunnelMode::BehindSharedTunnel
    } else {
        TunnelMode::Gateway
    };
    state
        .agent
        .save_connection(agent_name, port, hostname, mode, bind_address)
        .await
}

#[tauri::command]
fn set_token(state: State<AppState>, token: String) -> Result<(), String> {
    if token.trim().is_empty() {
        return Err("Token is empty".into());
    }
    state.agent.set_token(&token)?;
    state.agent.apply_tunnel();
    Ok(())
}

#[tauri::command]
fn delete_token(state: State<AppState>) -> Result<(), String> {
    state.agent.delete_token()
}

#[tauri::command]
fn reveal_api_key(state: State<AppState>) -> String {
    state.agent.reveal_api_key()
}

#[tauri::command]
fn regenerate_api_key(state: State<AppState>) -> Result<String, String> {
    state.agent.regenerate_api_key()
}

#[tauri::command]
fn set_paused(state: State<AppState>, paused: bool) {
    state.agent.paused.store(paused, Ordering::SeqCst);
}

#[tauri::command]
fn stop_tunnel(state: State<AppState>) -> Result<(), String> {
    state.agent.stop_tunnel()
}

#[tauri::command]
fn start_tunnel(state: State<AppState>) -> Result<(), String> {
    state.agent.start_tunnel()
}

/// Manual cloudflared download / re-download / retry (gateway only;
/// core refuses in behind-shared-tunnel mode). Async: UI polls state.
/// Re-harvest the PowerShell profile environment (blocking up to
/// 15s, so run it off the UI thread).
#[tauri::command]
async fn refresh_env() -> Result<String, String> {
    tokio::task::spawn_blocking(muse_agent_core::shell_env::harvest)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn download_cloudflared(state: State<AppState>, force: bool) -> Result<(), String> {
    state.agent.download_cloudflared(force)
}

#[tauri::command]
async fn test_connection(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    Ok(state.agent.test_connection().await)
}

#[tauri::command]
fn save_permissions(
    state: State<AppState>,
    mode: String,
    allowed_roots: Vec<String>,
) -> Result<(), String> {
    let mode = match mode.as_str() {
        "read-only" => PermissionMode::ReadOnly,
        "full" => PermissionMode::Full,
        _ => PermissionMode::Normal,
    };
    state.agent.save_permissions(mode, allowed_roots)
}

#[tauri::command]
fn resolve_approval(state: State<AppState>, id: String, approve: bool) -> Result<(), String> {
    state.agent.resolve_approval(&id, approve)
}

#[tauri::command]
fn kill_job(state: State<AppState>, id: String) -> Result<serde_json::Value, String> {
    let rec = state.agent.jobs.kill(&id)?;
    Ok(serde_json::json!({"job_id": rec.id, "status": rec.status}))
}

#[tauri::command]
fn get_job_output(state: State<AppState>, id: String) -> Result<serde_json::Value, String> {
    state.agent.jobs.output(&id, 0)
}

#[tauri::command]
fn get_autostart(app: tauri::AppHandle) -> bool {
    app.autolaunch().is_enabled().unwrap_or(false)
}

#[tauri::command]
fn set_autostart(app: tauri::AppHandle, enabled: bool) -> Result<(), String> {
    let manager = app.autolaunch();
    if enabled {
        manager.enable().map_err(|e| e.to_string())
    } else {
        manager.disable().map_err(|e| e.to_string())
    }
}

fn main() {
    let agent = Agent::new(muse_agent_core::config::data_dir());
    let agent_for_setup = agent.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .manage(AppState { agent })
        .invoke_handler(tauri::generate_handler![
            get_state,
            save_connection,
            set_token,
            delete_token,
            reveal_api_key,
            regenerate_api_key,
            set_paused,
            stop_tunnel,
            start_tunnel,
            download_cloudflared,
            refresh_env,
            test_connection,
            save_permissions,
            resolve_approval,
            kill_job,
            get_job_output,
            get_autostart,
            set_autostart
        ])
        .setup(move |app| {
            // Start MCP server + tunnel supervision.
            let agent = agent_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                server::start(agent.clone());
                agent.apply_tunnel();
            });

            // Tray icon: Pause/Resume, Show, Quit.
            let pause_item =
                MenuItem::with_id(app, "pause", "Pause / Resume MCP", true, None::<&str>)?;
            let show_item = MenuItem::with_id(app, "show", "Show muse-agent", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&pause_item, &show_item, &quit_item])?;
            let agent_for_tray = agent_for_setup.clone();
            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("muse-agent")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "pause" => {
                        let current = agent_for_tray.paused.load(Ordering::SeqCst);
                        agent_for_tray.paused.store(!current, Ordering::SeqCst);
                    }
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            // Autostart launches with --minimized: stay in tray.
            if std::env::args().any(|a| a == "--minimized") {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Close-to-tray: closing the window hides it; Quit is in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running muse-agent");
}
