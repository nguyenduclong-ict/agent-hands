// Prevents additional console window on Windows in release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use agent_hands_core::{
    server, DeviceAgent, PermissionMode, SandboxMode, TunnelMode, TunnelProtocol,
};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{Manager, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_dialog::DialogExt;

struct AppState {
    device: Arc<DeviceAgent>,
}

#[tauri::command]
fn get_state(state: State<AppState>) -> serde_json::Value {
    state.device.state_snapshot()
}

#[tauri::command]
async fn save_connection(
    state: State<'_, AppState>,
    device_name: String,
    port: u16,
    hostname: String,
    tunnel_mode: String,
    tunnel_protocol: String,
    bind_address: String,
) -> Result<(), String> {
    let mode = if tunnel_mode == "behind-shared-tunnel" {
        TunnelMode::BehindSharedTunnel
    } else {
        TunnelMode::Gateway
    };
    let protocol = TunnelProtocol::parse(&tunnel_protocol)
        .ok_or_else(|| format!("Giao thức tunnel không hợp lệ: {tunnel_protocol}"))?;
    state
        .device
        .save_connection(device_name, port, hostname, mode, protocol, bind_address)
        .await
}

#[tauri::command]
fn set_token(state: State<AppState>, token: String) -> Result<(), String> {
    if token.trim().is_empty() {
        return Err("Token is empty".into());
    }
    state.device.set_token(&token)?;
    state.device.apply_tunnel();
    Ok(())
}

#[tauri::command]
fn delete_token(state: State<AppState>) -> Result<(), String> {
    state.device.delete_token()
}

#[tauri::command]
fn reveal_api_key(state: State<AppState>) -> String {
    state.device.reveal_api_key()
}

#[tauri::command]
fn regenerate_api_key(state: State<AppState>) -> Result<String, String> {
    state.device.regenerate_api_key()
}

#[tauri::command]
fn reveal_file_key(state: State<AppState>) -> String {
    state.device.reveal_file_key()
}

#[tauri::command]
fn regenerate_file_key(state: State<AppState>) -> Result<String, String> {
    state.device.regenerate_file_key()
}

#[tauri::command]
fn set_paused(state: State<AppState>, paused: bool) {
    state.device.paused.store(paused, Ordering::SeqCst);
}

#[tauri::command]
fn stop_tunnel(state: State<AppState>) -> Result<(), String> {
    state.device.stop_tunnel()
}

#[tauri::command]
fn start_tunnel(state: State<AppState>) -> Result<(), String> {
    state.device.start_tunnel()
}

/// Manual cloudflared download / re-download / retry (gateway only;
/// core refuses in behind-shared-tunnel mode). Async: UI polls state.
/// Re-harvest the PowerShell profile environment (blocking up to
/// 15s, so run it off the UI thread).
#[tauri::command]
async fn refresh_env() -> Result<String, String> {
    tokio::task::spawn_blocking(agent_hands_core::shell_env::harvest)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn download_cloudflared(state: State<AppState>, force: bool) -> Result<(), String> {
    state.device.download_cloudflared(force)
}

#[tauri::command]
async fn test_connection(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    Ok(state.device.test_connection().await)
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
    state.device.save_permissions(mode, allowed_roots)
}

#[tauri::command]
fn save_approval_timeout(state: State<AppState>, timeout_secs: u64) -> Result<(), String> {
    state.device.set_approval_timeout(timeout_secs)
}

#[tauri::command]
fn set_sandbox_mode(state: State<AppState>, mode: String) -> Result<(), String> {
    let mode = match mode.as_str() {
        "managed" => SandboxMode::Managed,
        "external" => SandboxMode::External,
        "disabled" => SandboxMode::Disabled,
        _ => return Err(format!("Invalid sandbox mode: {mode}")),
    };
    state.device.set_sandbox_mode(mode)
}

/// Open the OS folder picker (Settings → Thêm project). Returns the
/// chosen absolute path, or None when the user cancels. Runs on a
/// blocking thread: the native dialog waits for the user.
#[tauri::command]
async fn pick_folder(app: tauri::AppHandle, current: Option<String>) -> Option<String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = app.dialog().file().set_title("Chọn thư mục project");
        if let Some(current) = current
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
        {
            let path = std::path::PathBuf::from(&current);
            let start = if path.is_dir() {
                Some(path)
            } else {
                path.parent()
                    .map(|p| p.to_path_buf())
                    .filter(|p| p.is_dir())
            };
            if let Some(start) = start {
                dialog = dialog.set_directory(start);
            }
        }
        dialog
            .blocking_pick_folder()
            .and_then(|picked| picked.into_path().ok())
            .map(|path| path.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
fn add_project(
    state: State<AppState>,
    path: String,
    name: Option<String>,
) -> Result<serde_json::Value, String> {
    state.device.add_project(&path, name.as_deref())
}

#[tauri::command]
fn remove_project(state: State<AppState>, id: String) -> Result<(), String> {
    state.device.remove_project(&id)
}

#[tauri::command]
fn set_project_trust(state: State<AppState>, id: String, trusted: bool) -> Result<(), String> {
    state.device.set_project_trust(&id, trusted)
}

#[tauri::command]
fn set_project_permission(state: State<AppState>, id: String, mode: String) -> Result<(), String> {
    let permission_override = match mode.as_str() {
        "inherit" => None,
        "read-only" => Some(PermissionMode::ReadOnly),
        "normal" => Some(PermissionMode::Normal),
        "full" => Some(PermissionMode::Full),
        _ => return Err(format!("Invalid project permission mode: {mode}")),
    };
    state
        .device
        .set_project_permission(&id, permission_override)
}

#[tauri::command]
fn set_project_sandbox(state: State<AppState>, id: String, mode: String) -> Result<(), String> {
    let sandbox_override = match mode.as_str() {
        "inherit" => None,
        "managed" => Some(SandboxMode::Managed),
        "external" => Some(SandboxMode::External),
        "disabled" => Some(SandboxMode::Disabled),
        _ => return Err(format!("Invalid project sandbox mode: {mode}")),
    };
    state.device.set_project_sandbox(&id, sandbox_override)
}

#[tauri::command]
fn set_default_project(state: State<AppState>, id: Option<String>) -> Result<(), String> {
    state.device.set_default_project(id.as_deref())
}

#[tauri::command]
fn cancel_pairing(state: State<AppState>, id: String) {
    state.device.cancel_pairing(&id)
}

#[tauri::command]
fn revoke_oauth_client(state: State<AppState>, client_id: String) -> Result<(), String> {
    state.device.revoke_oauth_client(&client_id)
}

#[tauri::command]
fn create_manual_oauth_client(
    state: State<AppState>,
    redirect_uri: String,
) -> Result<serde_json::Value, String> {
    state.device.create_manual_oauth_client(&redirect_uri)
}

/// Owner approval of an OAuth redirect origin seen in a blocked
/// registration attempt (Connections → AI clients).
#[tauri::command]
fn allow_oauth_redirect_origin(state: State<AppState>, origin: String) -> Result<(), String> {
    state.device.allow_oauth_redirect_origin(&origin)
}

#[tauri::command]
fn remove_oauth_redirect_origin(state: State<AppState>, origin: String) -> Result<(), String> {
    state.device.remove_oauth_redirect_origin(&origin)
}

#[tauri::command]
fn clear_oauth_rejected_redirects(state: State<AppState>) {
    state.device.clear_oauth_rejected_redirects()
}

#[tauri::command]
fn resolve_approval(state: State<AppState>, id: String, approve: bool) -> Result<(), String> {
    state.device.resolve_approval(&id, approve)
}

#[tauri::command]
fn kill_job(state: State<AppState>, id: String) -> Result<serde_json::Value, String> {
    let rec = state.device.jobs.kill(&id)?;
    Ok(serde_json::json!({"job_id": rec.id, "status": rec.status}))
}

#[tauri::command]
fn get_job_output(state: State<AppState>, id: String) -> Result<serde_json::Value, String> {
    state.device.jobs.output(&id, 0)
}

/// Paginated light history rows (no output); search/filter run
/// backend-side over the whole history.
#[tauri::command]
fn history_page(
    state: State<AppState>,
    page: usize,
    page_size: usize,
    query: String,
    status: String,
    tool: String,
    principal: String,
) -> serde_json::Value {
    let (total, items) = state
        .device
        .history
        .page(page, page_size, &query, &status, &tool, &principal);
    serde_json::json!({"total": total, "page": page, "page_size": page_size, "items": items})
}

/// Paginated jobs (newest first); the UI never loads the whole history.
#[tauri::command]
fn jobs_page(
    state: State<AppState>,
    page: usize,
    page_size: usize,
    status: String,
) -> serde_json::Value {
    let page_size = page_size.clamp(1, 200);
    let (items, total) = state.device.jobs.list_page(
        page_size,
        page * page_size,
        if status.is_empty() {
            None
        } else {
            Some(&status)
        },
    );
    serde_json::json!({"total": total, "page": page, "page_size": page_size, "items": items})
}

/// Full detail incl. stored output, lazy-loaded on row click.
#[tauri::command]
fn history_detail(state: State<AppState>, id: String) -> Option<serde_json::Value> {
    state
        .device
        .history
        .get(&id)
        .map(|e| serde_json::to_value(e).unwrap_or_default())
}

/// UI-only destructive cleanup. This is deliberately a Tauri command rather
/// than an MCP tool, so it never appears in tools/list or becomes remotely callable.
#[tauri::command]
fn cleanup_history(state: State<AppState>, scope: String) -> Result<serde_json::Value, String> {
    let scope = scope.trim().to_ascii_lowercase();
    let tool_history = if matches!(scope.as_str(), "tool" | "all") {
        Some(state.device.history.clear_history()?)
    } else {
        None
    };
    let task_history = if matches!(scope.as_str(), "task" | "all") {
        Some(state.device.jobs.clear_history()?)
    } else {
        None
    };

    if tool_history.is_none() && task_history.is_none() {
        return Err(format!("Unknown cleanup scope: {scope}"));
    }

    let tool_deleted = tool_history
        .as_ref()
        .and_then(|value| value.get("deleted"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let task_deleted = task_history
        .as_ref()
        .and_then(|value| value.get("deleted"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let tool_bytes = tool_history
        .as_ref()
        .and_then(|value| value.get("bytes_freed"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let task_bytes = task_history
        .as_ref()
        .and_then(|value| value.get("bytes_freed"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);

    Ok(serde_json::json!({
        "scope": scope,
        "tool_history": tool_history,
        "task_history": task_history,
        "deleted": tool_deleted + task_deleted,
        "bytes_freed": tool_bytes + task_bytes,
    }))
}

#[tauri::command]
fn dashboard_analytics(state: State<AppState>, days: usize) -> serde_json::Value {
    state.device.dashboard_analytics(days)
}

#[tauri::command]
async fn probe_mcp_diagnostics(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    state.device.probe_mcp_diagnostics().await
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
    let device = DeviceAgent::new(agent_hands_core::config::data_dir());
    let device_for_setup = device.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .manage(AppState { device })
        .invoke_handler(tauri::generate_handler![
            get_state,
            save_connection,
            set_token,
            delete_token,
            reveal_api_key,
            regenerate_api_key,
            reveal_file_key,
            regenerate_file_key,
            set_paused,
            stop_tunnel,
            start_tunnel,
            download_cloudflared,
            refresh_env,
            test_connection,
            save_permissions,
            save_approval_timeout,
            set_sandbox_mode,
            dashboard_analytics,
            probe_mcp_diagnostics,
            pick_folder,
            add_project,
            remove_project,
            set_project_trust,
            set_project_permission,
            set_project_sandbox,
            set_default_project,
            cancel_pairing,
            revoke_oauth_client,
            create_manual_oauth_client,
            allow_oauth_redirect_origin,
            remove_oauth_redirect_origin,
            clear_oauth_rejected_redirects,
            resolve_approval,
            kill_job,
            get_job_output,
            history_page,
            jobs_page,
            history_detail,
            cleanup_history,
            get_autostart,
            set_autostart
        ])
        .setup(move |app| {
            // Start MCP server + tunnel supervision.
            let device = device_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                server::start(device.clone());
                device.apply_tunnel();
            });

            // Tray icon: Pause/Resume, Show, Quit.
            let pause_item =
                MenuItem::with_id(app, "pause", "Pause / Resume MCP", true, None::<&str>)?;
            let show_item = MenuItem::with_id(app, "show", "Show agent-hands", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&pause_item, &show_item, &quit_item])?;
            let device_for_tray = device_for_setup.clone();
            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("agent-hands")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "pause" => {
                        let current = device_for_tray.paused.load(Ordering::SeqCst);
                        device_for_tray.paused.store(!current, Ordering::SeqCst);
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
        .expect("error while running agent-hands");
}
