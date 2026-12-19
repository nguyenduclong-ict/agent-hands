use muse_device_agent_core::{server, DeviceAgent, PermissionMode, TunnelMode};
use std::io::{Read, Write};
use std::sync::Arc;

fn http(port: u16, request: &str) -> String {
    // Server binds asynchronously; retry connect briefly instead of
    // racing it (flaky ConnectionRefused on CI).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut stream = loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) if std::time::Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => panic!("connect to test server failed: {e}"),
        }
    };
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).unwrap();
    body
}

fn post_mcp(port: u16, key: Option<&str>, payload: &str) -> String {
    let auth = key
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    http(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        ),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn health_tools_list_and_call() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("work");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("hello.txt"), "xin chao boss").unwrap();

    let device = DeviceAgent::new(dir.path().join("data"));
    // Pick a free port.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    device
        .save_permissions(
            PermissionMode::Normal,
            vec![root.to_string_lossy().into_owned()],
        )
        .unwrap();
    device
        .save_connection(
            "test-device".into(),
            port,
            String::new(),
            TunnelMode::BehindSharedTunnel,
            "127.0.0.1".into(),
        )
        .await
        .unwrap();
    server::start(device.clone());
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    // /health unauthenticated, minimal.
    let health = http(
        port,
        &format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    );
    assert!(health.contains("\"ok\":true"), "{health}");
    assert!(
        !health.contains("ma_"),
        "health must not leak key: {health}"
    );

    let key = device.reveal_api_key();

    // No auth -> 401.
    let unauth = post_mcp(
        port,
        None,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    assert!(unauth.contains("401"), "{unauth}");

    // tools/list with auth.
    let list = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    assert!(list.contains("system_status"), "{list}");
    assert!(list.contains("run_background"), "{list}");
    assert!(list.contains("upload_begin"), "{list}");
    assert!(list.contains("upload_complete"), "{list}");

    // initialize exactly as Muse's custom-connector MCP client does:
    // it rejects any negotiated protocol outside 2025-11-25/2025-06-18/2025-03-26.
    let init = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"muse-custom-connector","version":"1"}}}"#,
    );
    assert!(init.contains("muse-device-agent"), "{init}");
    assert!(
        init.contains(r#""protocolVersion":"2025-11-25""#),
        "initialize must negotiate a Muse-supported protocol: {init}"
    );
    assert!(init.contains(r#""capabilities":{"tools":{}}"#), "{init}");

    // notifications/initialized must be accepted with 202 (no body needed).
    let notified = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#,
    );
    assert!(notified.contains("202"), "{notified}");

    // tools/call read_file inside allowed root.
    let call = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"hello.txt"}}}"#,
    );
    assert!(call.contains("xin chao boss"), "{call}");

    // tools/call escaping allowed root is an error result, not a leak.
    let escape = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/passwd"}}}"#,
    );
    assert!(escape.contains("\"isError\":true"), "{escape}");
    assert!(!escape.contains("root:"), "{escape}");

    // Pause switch rejects tool calls.
    device
        .paused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let paused = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"system_status","arguments":{}}}"#,
    );
    assert!(paused.contains("PAUSED"), "{paused}");
    device
        .paused
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Read-only mode blocks commands.
    device
        .save_permissions(
            PermissionMode::ReadOnly,
            vec![root.to_string_lossy().into_owned()],
        )
        .unwrap();
    let ro = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"echo hi"}}}"#,
    );
    assert!(ro.contains("Read-only"), "{ro}");

    // History recorded, secrets redacted.
    let snapshot = device.state_snapshot();
    let history = snapshot["history"].to_string();
    assert!(history.contains("read_file"), "{history}");
    assert!(!history.contains(&key), "history leaked api key");
    let _: Arc<DeviceAgent> = device;
}

/// Regression guard (v0.1.3): dynamically rendered UI buttons must not
/// use inline event-handler attributes. Tauri v2 injects CSP hashes for
/// inline scripts, which makes WebView2/Chromium ignore 'unsafe-inline'
/// and silently block inline handlers — the cloudflared download button
/// (and approval/job/history actions) did nothing on Windows.
#[test]
fn ui_has_no_inline_event_handlers() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/index.html");
    let html =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    for attr in ["onclick=\"", "onchange=\"", "oninput=\"", "onsubmit=\""] {
        assert!(
            !html.contains(attr),
            "dist/index.html contains inline handler {attr} — use data-action + delegated listener"
        );
    }
    assert!(
        html.contains("data-action=\"download-cloudflared\""),
        "download button must use delegated data-action"
    );
    assert!(
        html.contains("addEventListener(\"click\""),
        "delegated click listener missing"
    );
}
