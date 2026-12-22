use agent_hands_core::{server, DeviceAgent, PermissionMode, TunnelMode, TunnelProtocol};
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
            TunnelProtocol::Http2,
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
    assert!(list.contains("run_task"), "{list}");
    assert!(list.contains("execute"), "{list}");
    assert!(
        !list.contains("run_background"),
        "alias must stay hidden: {list}"
    );
    assert!(list.contains("upload_begin"), "{list}");
    assert!(list.contains("upload_complete"), "{list}");

    // initialize exactly as Muse's custom-connector MCP client does:
    // it rejects any negotiated protocol outside 2025-11-25/2025-06-18/2025-03-26.
    let init = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"muse-custom-connector","version":"1"}}}"#,
    );
    assert!(init.contains("agent-hands"), "{init}");
    // Connector icon metadata: a clean title and three icon sizes, served
    // below; clients that read serverInfo.icons can show the connector logo.
    assert!(init.contains(r#""title":"agent-hands""#), "{init}");
    assert!(
        init.contains("/icon.png")
            && init.contains("/icon-128.png")
            && init.contains("/icon-256.png"),
        "icon sizes advertised in serverInfo.icons: {init}"
    );
    assert!(
        init.contains(r#""protocolVersion":"2025-11-25""#),
        "initialize must negotiate a Muse-supported protocol: {init}"
    );
    assert!(
        init.contains(r#""capabilities":{"resources":{},"tools":{}}"#),
        "{init}"
    );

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
            TunnelProtocol::Http2,
            "127.0.0.1".into(),
        )
        .await
        .unwrap();
    server::start(device.clone());
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let file_key = device.reveal_file_key();
    assert!(file_key.starts_with("ah_"), "file key minted on first run");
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

    // get_file_link tool builds the URL; history never contains the key.
    let link = device
        .call_tool(
            "get_file_link",
            &serde_json::json!({"path": "render/clip.mp4"}),
        )
        .await
        .unwrap();
    assert!(link["url"].as_str().unwrap().contains(&file_key), "{link}");
    assert_eq!(link["mime"], "video/mp4");
    device.record_history_output(
        "get_file_link",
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

fn http_req(port: u16, method: &str, path: &str, headers: &str, body: &str) -> String {
    http(
        port,
        &format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn body_json(response: &str) -> serde_json::Value {
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str(body).unwrap_or_else(|e| panic!("bad json {e}: {response}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn oauth_gemini_flow_and_new_tools() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("work");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("AGENTS.md"), "# Project rules\nBe careful.").unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn alpha() {}\nfn beta() {}\n").unwrap();
    std::fs::write(root.join("hello.txt"), "hello agent-hands").unwrap();

    let device = DeviceAgent::new(dir.path().join("data"));
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    device
        .save_permissions(
            PermissionMode::Full,
            vec![root.to_string_lossy().into_owned()],
        )
        .unwrap();
    device
        .save_connection(
            "test-device".into(),
            port,
            String::new(),
            TunnelMode::BehindSharedTunnel,
            TunnelProtocol::Http2,
            "127.0.0.1".into(),
        )
        .await
        .unwrap();
    server::start(device.clone());
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    // Discovery + 401 pointer + foreign Host.
    let discovery = http_req(port, "GET", "/.well-known/oauth-protected-resource", "", "");
    assert!(
        discovery.contains("oauth-authorization-server") || discovery.contains("/mcp"),
        "{discovery}"
    );
    let as_meta = http_req(
        port,
        "GET",
        "/.well-known/oauth-authorization-server",
        "",
        "",
    );
    assert!(
        as_meta.contains("/register") && as_meta.contains("S256"),
        "{as_meta}"
    );
    assert!(
        as_meta.contains(r#""authorization_response_iss_parameter_supported":true"#)
            || as_meta.contains(r#""authorization_response_iss_parameter_supported": true"#),
        "RFC 9207 advertised: {as_meta}"
    );
    assert!(
        discovery.contains(r#""resource_name":"agent-hands""#),
        "{discovery}"
    );
    assert!(
        as_meta.contains(r#""logo_uri":"#),
        "logo_uri in AS metadata: {as_meta}"
    );
    for icon in ["/icon.png", "/icon-128.png", "/icon-256.png"] {
        let resp = http_req(port, "GET", icon, "", "");
        assert!(
            resp.contains("200") && resp.contains("image/png"),
            "{icon} not served: {resp}"
        );
    }
    // Discovery aliases clients may derive on their own: RFC 9728
    // path-suffixed variants + OIDC fallback. Same metadata as the
    // canonical routes.
    let pr_alias = http_req(
        port,
        "GET",
        "/.well-known/oauth-protected-resource/mcp",
        "",
        "",
    );
    assert!(pr_alias.contains("200"), "{pr_alias}");
    assert_eq!(body_json(&pr_alias), body_json(&discovery));
    for alias in [
        "/.well-known/oauth-authorization-server/mcp",
        "/.well-known/openid-configuration",
    ] {
        let resp = http_req(port, "GET", alias, "", "");
        assert!(resp.contains("200"), "{alias}: {resp}");
        assert_eq!(body_json(&resp), body_json(&as_meta), "{alias}");
    }
    let unauth = post_mcp(
        port,
        None,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    assert!(unauth.contains("401"), "{unauth}");
    assert!(
        unauth.to_lowercase().contains("www-authenticate") && unauth.contains("resource_metadata"),
        "{unauth}"
    );
    let foreign = http(
        port,
        "GET /health HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
    );
    // /health is host-agnostic liveness; /mcp is not.
    let foreign_mcp = http(
        port,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: evil.example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    );
    assert!(foreign_mcp.contains("403"), "{foreign_mcp}");
    let _ = foreign;

    // DCR: bad redirect rejected, Google redirect + public client ok.
    let bad = http_req(
        port,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        r#"{"redirect_uris":["https://evil.example.com/r/x"],"token_endpoint_auth_method":"none"}"#,
    );
    assert!(bad.contains("400"), "{bad}");
    let registered = http_req(
        port,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        r#"{"redirect_uris":["https://oauth-redirect.googleusercontent.com/r/test"],"token_endpoint_auth_method":"none","client_name":"Gemini"}"#,
    );
    assert!(registered.contains("201"), "{registered}");
    let client = body_json(&registered);
    let client_id = client["client_id"].as_str().unwrap().to_string();
    assert!(
        client.get("client_secret").is_none(),
        "public client: {client}"
    );

    // Authorize page creates a pairing; wrong code, then approve
    // with the 6-digit code shown in the app snapshot.
    let verifier = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
    let challenge = agent_hands_core::oauth::pkce_challenge(verifier);
    let redirect = "https://oauth-redirect.googleusercontent.com/r/test";
    let authorize_qs = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz",
        agent_hands_core::oauth::percent_encode(redirect)
    );
    let page = http_req(port, "GET", &format!("/authorize?{authorize_qs}"), "", "");
    assert!(page.contains("Mã ghép nối"), "{page}");
    let pairing_id = page
        .split("name=\"pairing_id\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let pairing_code = device.state_snapshot()["oauth"]["pending_pairings"][0]["code"]
        .as_str()
        .expect("pairing code in snapshot")
        .to_string();
    assert_eq!(pairing_code.len(), 6);
    let wrong_code = if pairing_code == "000000" {
        "111111"
    } else {
        "000000"
    };
    let form = |code: &str| {
        format!("client_id={client_id}&redirect_uri={}&code_challenge={challenge}&state=xyz&pairing_id={pairing_id}&pairing_code={code}", agent_hands_core::oauth::percent_encode(redirect))
    };
    let wrong = http_req(
        port,
        "POST",
        "/authorize",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(wrong_code),
    );
    assert!(wrong.contains("401"), "{wrong}");
    let approved = http_req(
        port,
        "POST",
        "/authorize",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &form(&pairing_code),
    );
    assert!(approved.contains("302"), "{approved}");
    let location = approved
        .lines()
        .find(|l| l.to_lowercase().starts_with("location:"))
        .unwrap()
        .to_string();
    assert!(location.contains("state=xyz"), "{location}");
    assert!(
        location.contains(&format!(
            "iss={}",
            agent_hands_core::oauth::percent_encode(&format!("http://127.0.0.1:{port}"))
        )),
        "RFC 9207 iss matches metadata issuer: {location}"
    );

    // ChatGPT plugin: stable redirect registers via DCR; a
    // request-layer authorize error redirects back with iss.
    let chatgpt = http_req(
        port,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        r#"{"redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"none","client_name":"ChatGPT"}"#,
    );
    assert!(chatgpt.contains("201"), "{chatgpt}");
    let chatgpt_id = body_json(&chatgpt)["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let bad_chatgpt = http_req(
        port,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        r#"{"redirect_uris":["https://chatgpt.com/other"],"token_endpoint_auth_method":"none"}"#,
    );
    assert!(bad_chatgpt.contains("400"), "{bad_chatgpt}");
    // Grok custom MCP connector: the exact callback the client sends
    // registers via DCR, and an unknown path on the same host is still
    // rejected (owner approval is what widens the allowlist).
    let grok = http_req(
        port,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        r#"{"redirect_uris":["https://grok.com/connectors-oauth-exchange-code/"],"token_endpoint_auth_method":"none","client_name":"Grok"}"#,
    );
    assert!(grok.contains("201"), "{grok}");
    assert_eq!(
        body_json(&grok)["redirect_uris"],
        serde_json::json!(["https://grok.com/connectors-oauth-exchange-code/"])
    );
    let bad_grok = http_req(
        port,
        "POST",
        "/register",
        "Content-Type: application/json\r\n",
        r#"{"redirect_uris":["https://grok.com/connectors-oauth-exchange-code/extra"],"token_endpoint_auth_method":"none"}"#,
    );
    assert!(bad_grok.contains("400"), "{bad_grok}");
    let err_qs = format!(
        "response_type=token&client_id={chatgpt_id}&redirect_uri={}&state=c1",
        agent_hands_core::oauth::percent_encode(
            "https://chatgpt.com/connector_platform_oauth_redirect"
        )
    );
    let err_resp = http_req(port, "GET", &format!("/authorize?{err_qs}"), "", "");
    assert!(err_resp.contains("302"), "{err_resp}");
    assert!(
        err_resp.contains("error=unsupported_response_type")
            && err_resp.contains(&format!(
                "iss={}",
                agent_hands_core::oauth::percent_encode(&format!("http://127.0.0.1:{port}"))
            )),
        "iss on ChatGPT error redirect: {err_resp}"
    );
    let code = location
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .trim()
        .to_string();

    // Token exchange (public client, PKCE) + tools/list via OAuth.
    let token_body = format!(
        "grant_type=authorization_code&client_id={client_id}&code={code}&redirect_uri={}&code_verifier={verifier}",
        agent_hands_core::oauth::percent_encode(redirect)
    );
    let token_resp = http_req(
        port,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &token_body,
    );
    let tokens = body_json(&token_resp);
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    let list = post_mcp(
        port,
        Some(&access),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    );
    assert!(
        list.contains("manage_task") && list.contains("execute"),
        "{list}"
    );
    assert!(!list.contains("run_background"), "alias hidden: {list}");

    // Principal isolation: OAuth session_memory vs API-key scope.
    let set = post_mcp(
        port,
        Some(&access),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"session_memory","arguments":{"action":"set","key":"k","value":"oauth-value"}}}"#,
    );
    assert!(set.contains("stored"), "{set}");
    let api_get = device
        .call_tool(
            "session_memory",
            &serde_json::json!({"action":"get","key":"k"}),
        )
        .await
        .unwrap();
    assert_eq!(
        api_get["found"], false,
        "api-key scope must not see oauth value"
    );

    // Refresh rotation; reuse revokes the family.
    let refresh_body =
        format!("grant_type=refresh_token&client_id={client_id}&refresh_token={refresh}");
    let rotated = body_json(&http_req(
        port,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &refresh_body,
    ));
    assert!(rotated["access_token"].is_string(), "{rotated}");
    let reuse = http_req(
        port,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &refresh_body,
    );
    assert!(reuse.contains("invalid_grant"), "{reuse}");
    let revoked_access = rotated["access_token"].as_str().unwrap();
    let after_revoke = post_mcp(
        port,
        Some(revoked_access),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    );
    assert!(after_revoke.contains("401"), "{after_revoke}");

    // Manual static client fallback (Gemini DCR-failure form):
    // owner creates it in the UI, full authorize→token→tools/list.
    assert!(
        device
            .create_manual_oauth_client("https://evil.example.com/r/x")
            .is_err(),
        "foreign redirect must be rejected for manual clients too"
    );
    let manual_redirect = "https://oauth-redirect.googleusercontent.com/r/manual-it";
    let manual = device.create_manual_oauth_client(manual_redirect).unwrap();
    let manual_id = manual["client_id"].as_str().unwrap().to_string();
    let manual_secret = manual["client_secret"].as_str().unwrap().to_string();
    let manual_qs = format!(
        "response_type=code&client_id={manual_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=m1",
        agent_hands_core::oauth::percent_encode(manual_redirect)
    );
    let manual_page = http_req(port, "GET", &format!("/authorize?{manual_qs}"), "", "");
    assert!(manual_page.contains("Mã ghép nối"), "{manual_page}");
    let manual_pairing_id = manual_page
        .split("name=\"pairing_id\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    let manual_pairing_code = device.state_snapshot()["oauth"]["pending_pairings"][0]["code"]
        .as_str()
        .unwrap()
        .to_string();
    let manual_form = format!("client_id={manual_id}&redirect_uri={}&code_challenge={challenge}&state=m1&pairing_id={manual_pairing_id}&pairing_code={manual_pairing_code}", agent_hands_core::oauth::percent_encode(manual_redirect));
    let manual_approved = http_req(
        port,
        "POST",
        "/authorize",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &manual_form,
    );
    assert!(manual_approved.contains("302"), "{manual_approved}");
    let manual_code = manual_approved
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .trim()
        .to_string();
    let manual_token_body = format!(
        "grant_type=authorization_code&client_id={manual_id}&client_secret={manual_secret}&code={manual_code}&redirect_uri={}&code_verifier={verifier}",
        agent_hands_core::oauth::percent_encode(manual_redirect)
    );
    let manual_tokens = body_json(&http_req(
        port,
        "POST",
        "/token",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        &manual_token_body,
    ));
    let manual_access = manual_tokens["access_token"].as_str().unwrap().to_string();
    let manual_list = post_mcp(
        port,
        Some(&manual_access),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
    );
    assert!(manual_list.contains("manage_task"), "{manual_list}");

    // OAuth failures land in history with sanitized reasons and
    // never carry secret/code/token/pairing-code values.
    let details: Vec<String> = device
        .history
        .list(200)
        .into_iter()
        .filter(|e| e.status == "auth_failure")
        .map(|e| e.detail)
        .collect();
    for expected in [
        "oauth_register_failure: invalid_redirect_uri host=evil.example.com path=/r/x blocked=1",
        "oauth_register_failure: invalid_redirect_uri host=chatgpt.com path=/other blocked=1",
        "oauth_authorize_failure: access_denied pairing_code_wrong",
        "oauth_authorize_failure: unsupported_response_type",
        "oauth_token_failure: invalid_grant refresh_reuse_family_revoked",
    ] {
        assert!(
            details.iter().any(|d| d == expected),
            "missing history {expected}: {details:?}"
        );
    }
    for secret in [&manual_secret, &pairing_code, &manual_access, &code] {
        assert!(
            details.iter().all(|d| !d.contains(secret.as_str())),
            "secret value must never reach history: {details:?}"
        );
    }

    // New tools through device dispatch.
    let ws = device
        .call_tool("workspace_context", &serde_json::json!({}))
        .await
        .unwrap();
    assert!(ws.to_string().contains("Project rules"), "{ws}");
    let outline = device
        .call_tool("code_outline", &serde_json::json!({"path":"src/lib.rs"}))
        .await
        .unwrap();
    assert!(outline.to_string().contains("alpha"), "{outline}");
    let todos = device
        .call_tool(
            "create_todos",
            &serde_json::json!({"todos":[{"done":false,"value":"ship"},{"done":true,"value":"code"}]}),
        )
        .await
        .unwrap();
    assert!(todos.to_string().contains("ship"), "{todos}");
    assert!(device.state_snapshot()["todos"]
        .to_string()
        .contains("ship"));

    // Background task lifecycle: wait defaults to 30s and a short wait timeout
    // returns the current output snapshot without requiring status/output polling.
    #[cfg(windows)]
    let wait_command = "echo start & ping 127.0.0.1 -n 4 > nul & echo late";
    #[cfg(not(windows))]
    let wait_command = "echo start; sleep 3; echo late";
    let task = device
        .call_tool("run_task", &serde_json::json!({"command": wait_command}))
        .await
        .unwrap();
    let task_id = task["task_id"].as_str().unwrap().to_string();

    // Task observation is intentionally wait-only; legacy polling actions must fail.
    for action in ["list", "status", "output"] {
        let err = device
            .call_tool(
                "manage_task",
                &serde_json::json!({"action": action, "task_id": task_id}),
            )
            .await
            .expect_err("legacy polling action must be rejected");
        assert!(err.to_string().contains("not supported"), "{err}");
    }

    // Unknown task IDs must fail instead of creating a polling loop.
    let err = device
        .call_tool(
            "manage_task",
            &serde_json::json!({
                "action":"wait",
                "task_id":"00000000-0000-0000-0000-000000000000",
                "wait_timeout_secs":1
            }),
        )
        .await
        .expect_err("unknown task_id must fail");
    assert!(err.to_string().contains("Unknown task_id"), "{err}");

    let timed = device
        .call_tool(
            "manage_task",
            &serde_json::json!({
                "action":"wait",
                "task_id":task_id,
                "wait_timeout_secs":1,
                "poll_interval_ms":100
            }),
        )
        .await
        .unwrap();
    assert_eq!(timed["wait_status"], "timeout", "{timed}");
    assert_eq!(timed["status"], "running", "{timed}");
    assert!(
        timed["output"].as_str().unwrap_or("").contains("start"),
        "{timed}"
    );
    assert!(timed["next_offset"].as_u64().unwrap_or(0) > 0, "{timed}");
    let completed = device
        .call_tool(
            "manage_task",
            &serde_json::json!({
                "action":"wait",
                "task_id":task_id,
                "wait_timeout_secs":5,
                "poll_interval_ms":100
            }),
        )
        .await
        .unwrap();
    assert_eq!(completed["status"], "done", "{completed}");
    assert!(
        completed["output"].as_str().unwrap_or("").contains("late"),
        "{completed}"
    );

    // Alias dispatch + promote + send_input (unix cat).
    let promoted = device
        .call_tool(
            "run_command",
            &serde_json::json!({"command":"echo promoted-done","wait_ms_before_async":5000}),
        )
        .await
        .unwrap();
    assert_eq!(promoted["promoted"], false, "{promoted}");
    assert!(promoted["stdout"]
        .as_str()
        .unwrap()
        .contains("promoted-done"));
    #[cfg(unix)]
    {
        let task = device
            .call_tool("run_background", &serde_json::json!({"command":"cat"}))
            .await
            .unwrap();
        let task_id = task["task_id"].as_str().unwrap().to_string();
        assert_eq!(task["job_id"], task_id);
        device
            .call_tool(
                "manage_task",
                &serde_json::json!({"action":"send_input","task_id":task_id,"input":"ping-stdin\n","close_stdin":true}),
            )
            .await
            .unwrap();
        let out = device
            .call_tool(
                "manage_task",
                &serde_json::json!({
                    "action":"wait",
                    "task_id":task_id,
                    "wait_timeout_secs":5,
                    "poll_interval_ms":100
                }),
            )
            .await
            .unwrap();
        let output = out["output"].as_str().unwrap_or("");
        assert_eq!(out["status"], "done", "{out}");
        assert!(output.contains("ping-stdin"), "send_input echo: {output}");
        let slow = device
            .call_tool(
                "run_command",
                &serde_json::json!({"command":"sleep 2; echo late","wait_ms_before_async":100,"timeout_secs":10}),
            )
            .await
            .unwrap();
        assert_eq!(slow["promoted"], true, "{slow}");
        device
            .call_tool("kill_job", &serde_json::json!({"job_id": slow["task_id"]}))
            .await
            .unwrap();
    }

    // Execute: tools + gather same-file writes serialize, mem shared.
    let exec = device
        .call_tool(
            "execute",
            &serde_json::json!({"code": r#"
                let r = tools.read_file(#{path: "hello.txt"});
                mem.set("greeting", r.content);
                let both = tools.gather([
                    #{tool: "write_file", arguments: #{path: "race.txt", content: "first"}},
                    #{tool: "write_file", arguments: #{path: "race.txt", content: "second"}},
                ]);
                #{greeting: mem.get("greeting"), ok: both[0].ok && both[1].ok}
            "#}),
        )
        .await
        .unwrap();
    assert_eq!(exec["status"], "done", "{exec}");
    assert_eq!(exec["result"]["greeting"], "hello agent-hands");
    assert_eq!(exec["result"]["ok"], true);
    let race = std::fs::read_to_string(root.join("race.txt")).unwrap();
    assert!(race == "first" || race == "second", "{race}");
    let escape = device
        .call_tool(
            "execute",
            &serde_json::json!({"code": r#"tools.read_file(#{path: "/etc/passwd"})"#}),
        )
        .await
        .unwrap();
    assert_eq!(escape["status"], "failed", "{escape}");

    // Destructive tool inside execute still needs UI approval.
    device
        .save_permissions(
            PermissionMode::Normal,
            vec![root.to_string_lossy().into_owned()],
        )
        .unwrap();
    std::fs::write(root.join("victim.txt"), "keep me").unwrap();
    let device2 = device.clone();
    let handle = tokio::spawn(async move {
        device2
            .call_tool(
                "execute",
                &serde_json::json!({"code": r#"tools.run_command(#{command: "rm -rf victim.txt"})"#, "wait_ms_before_async": 20000}),
            )
            .await
    });
    let mut approval_id = String::new();
    for _ in 0..100 {
        let pending = device.pending_approvals();
        if let Some(first) = pending.first() {
            approval_id = first.id.clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!approval_id.is_empty(), "execute must surface approval");
    device.resolve_approval(&approval_id, false).unwrap();
    let denied = handle.await.unwrap().unwrap();
    assert_eq!(denied["status"], "failed", "{denied}");
    assert!(
        root.join("victim.txt").exists(),
        "denied command must not run"
    );
}

/// MCP Apps UI: resources/list+read serve the Todos widget; render_todos
/// carries _meta.ui while data tools stay plain.
#[tokio::test(flavor = "multi_thread")]
async fn mcp_apps_ui_resources_and_meta() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("work");
    std::fs::create_dir_all(&root).unwrap();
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
            TunnelProtocol::Http2,
            "127.0.0.1".into(),
        )
        .await
        .unwrap();
    server::start(device.clone());
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let key = device.reveal_api_key();

    let init = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
    );
    assert!(init.contains(r#""resources":{}"#), "{init}");

    let list = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":2,"method":"resources/list"}"#,
    );
    let list_json = body_json(&list);
    let resources = list_json["result"]["resources"].as_array().unwrap();
    assert!(resources
        .iter()
        .any(|r| r["uri"] == "ui://agent-hands/todos.html"));
    assert_eq!(
        resources
            .iter()
            .find(|r| r["uri"] == "ui://agent-hands/todos.html")
            .unwrap()["mimeType"],
        "text/html;profile=mcp-app"
    );

    let missing = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"ui://agent-hands/nope.html"}}"#,
    );
    assert!(missing.contains("Resource not found"), "{missing}");

    let tools = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
    );
    let tools_json = body_json(&tools);
    let arr = tools_json["result"]["tools"].as_array().unwrap();
    let render = arr
        .iter()
        .find(|tool| tool["name"] == "render_todos")
        .unwrap();
    assert_eq!(
        render["_meta"]["ui"]["resourceUri"],
        "ui://agent-hands/todos.html"
    );
    let plain = arr.iter().find(|t| t["name"] == "read_file").unwrap();
    assert!(
        plain.get("_meta").is_none(),
        "read_file must stay plain: {plain}"
    );
    assert!(arr.iter().all(|t| t["name"] != "manage_plan"));

    let set = post_mcp(
        port,
        Some(&key),
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"create_todos","arguments":{"todos":[{"done":false,"value":"build"},{"done":true,"value":"test"}]}}}"#,
    );
    let set_json = body_json(&set);
    assert_eq!(set_json["result"]["isError"], false, "{set}");
    let session_id = set_json["result"]["structuredContent"]["session_id"]
        .as_str()
        .unwrap();
    assert_eq!(
        set_json["result"]["structuredContent"]["todos"][0]["value"], "build",
        "{set}"
    );

    let rendered = post_mcp(
        port,
        Some(&key),
        &format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"render_todos","arguments":{{"session_id":"{session_id}"}}}}}}"#
        ),
    );
    let rendered_json = body_json(&rendered);
    assert_eq!(rendered_json["result"]["isError"], false, "{rendered}");
    assert_eq!(
        rendered_json["result"]["structuredContent"]["todos"][1]["done"], true,
        "{rendered}"
    );
}
