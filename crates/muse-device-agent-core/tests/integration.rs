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
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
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

    // History recorded, secrets redacted. Snapshot carries only the
    // total; rows/detail load paginated via history_page/detail.
    let snapshot = device.state_snapshot();
    assert!(snapshot["history_total"].as_u64().unwrap() > 0);
    let history = serde_json::to_string(&device.history.list(50)).unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn file_endpoint_range_auth_and_rotate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("work");
    std::fs::create_dir_all(root.join("render")).unwrap();
    let video: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(root.join("render/clip.mp4"), &video).unwrap();
    std::fs::write(root.join("pic.png"), b"\x89PNG").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();

    let device = DeviceAgent::new(dir.path().join("data"));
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

    let file_key = device.reveal_file_key();
    assert!(file_key.starts_with("mf_"), "file key minted on first run");
    assert_ne!(file_key, device.reveal_api_key());

    let get = |path_qs: &str, range: Option<&str>| -> String {
        let range_hdr = range.map(|r| format!("Range: {r}\r\n")).unwrap_or_default();
        http(
            port,
            &format!(
                "GET /file?{path_qs} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{range_hdr}Connection: close\r\n\r\n"
            ),
        )
    };
    let qs = format!("path=render/clip.mp4&key={file_key}");

    // Full file + MIME + inline disposition.
    let full = get(&qs, None);
    assert!(full.contains("200"), "{:.200}", full);
    assert!(full.contains("video/mp4"), "{:.300}", full);
    assert!(
        full.contains("content-disposition: inline"),
        "{:.400}",
        full.to_lowercase()
    );

    // Range head / middle / tail -> 206 + Content-Range.
    for (range, expect) in [
        ("bytes=0-9", "bytes 0-9/1000"),
        ("bytes=400-499", "bytes 400-499/1000"),
        ("bytes=990-", "bytes 990-999/1000"),
        ("bytes=-10", "bytes 990-999/1000"),
    ] {
        let r = get(&qs, Some(range));
        assert!(r.contains("206"), "{range}: {:.200}", r);
        assert!(
            r.to_lowercase()
                .contains(&format!("content-range: {expect}")),
            "{range}: {:.400}",
            r
        );
    }
    // Invalid range -> 416.
    let bad = get(&qs, Some("bytes=5000-6000"));
    assert!(bad.contains("416"), "{:.200}", bad);

    // Wrong / missing key -> 401, MCP key does NOT work as file key.
    assert!(get("path=render/clip.mp4&key=wrong", None).contains("401"));
    assert!(get("path=render/clip.mp4", None).contains("401"));
    let mcp_qs = format!("path=render/clip.mp4&key={}", device.reveal_api_key());
    assert!(get(&mcp_qs, None).contains("401"));

    // Outside roots, traversal, symlink escape, directory, missing -> 404.
    for p in [
        "../data/config.json",
        "/etc/passwd",
        "render",
        "nope.mp4",
        #[cfg(unix)]
        "escape/passwd",
    ] {
        let r = get(&format!("path={p}&key={file_key}"), None);
        assert!(r.contains("404"), "{p}: {:.200}", r);
    }

    // Image MIME.
    let img = get(&format!("path=pic.png&key={file_key}"), None);
    assert!(img.contains("image/png"), "{:.300}", img);

    // file_link tool builds the URL; history never contains the key.
    let link = device
        .call_tool("file_link", &serde_json::json!({"path": "render/clip.mp4"}))
        .await
        .unwrap();
    assert!(link["url"].as_str().unwrap().contains(&file_key), "{link}");
    assert_eq!(link["mime"], "video/mp4");
    device.record_history_output(
        "file_link",
        serde_json::json!({"path": "render/clip.mp4"}),
        1,
        "ok",
        "",
        &link.to_string(),
    );
    let hist = device.state_snapshot()["history_total"].to_string();
    let _ = hist;
    let detail = device.history.list(5);
    assert!(
        !serde_json::to_string(&detail).unwrap().contains(&file_key),
        "history leaked file key"
    );

    // Rotate: old link dies, new key works.
    device.regenerate_file_key().unwrap();
    assert!(get(&qs, None).contains("401"), "old link must die");
    let new_qs = format!("path=render/clip.mp4&key={}", device.reveal_file_key());
    assert!(get(&new_qs, None).contains("200"));
}
