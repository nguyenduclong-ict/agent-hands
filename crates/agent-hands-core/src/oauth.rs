//! OAuth 2.1 authorization server for Gemini web custom connectors,
//! ChatGPT plugins and Grok custom MCP connectors.
//!
//! All three are OAuth clients: with Client ID/Secret left empty they
//! register themselves via Dynamic Client Registration (RFC 7591), then
//! run Authorization Code + PKCE S256 against `/authorize`, where the
//! machine owner approves with a 6-digit pairing code shown in the
//! app for that exact request (5-minute, single-use, RAM-only).
//! Authorization responses carry the RFC 9207 `iss` parameter,
//! which lets ChatGPT use its stable redirect URI. Bearer API-key auth
//! stays in parallel for Emi / ordinary MCP clients.
//!
//! Redirect URIs are restricted to a built-in allowlist (Google,
//! ChatGPT, Grok). The owner can additionally approve an origin from
//! the app when a client is blocked; blocked attempts are kept in RAM
//! so the UI can offer a one-click approval.
//!
//! Storage: `<data_dir>/oauth.json`, atomic tmp+rename, 0600 on Unix.
//! Client secrets, authorization codes and tokens are stored only as
//! SHA-256 hex digests; comparisons are constant-time.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

const MAX_CLIENTS: usize = 20;
const REGISTER_RATE_LIMIT: usize = 10; // per 60 s, global bucket
const UNAPPROVED_CLIENT_TTL_SECS: i64 = 24 * 3600;
const CODE_TTL_SECS: i64 = 300;
const ACCESS_TTL_SECS: i64 = 3600;
const REFRESH_TTL_SECS: i64 = 30 * 24 * 3600;
const PAIRING_TTL_SECS: i64 = 300;
const PAIRING_MAX_ATTEMPTS: usize = 5;
/// Blocked-redirect list: keep the most recent attempts only.
const REJECTED_MAX: usize = 20;
const REJECTED_TTL_SECS: i64 = 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Client {
    id: String,
    #[serde(default)]
    secret_hash: Option<String>,
    redirect_uris: Vec<String>,
    /// "none" (public PKCE client) | "client_secret_basic" |
    /// "client_secret_post" | "" (unspecified: accept either).
    #[serde(default)]
    auth_method: String,
    #[serde(default)]
    name: String,
    /// Created by the owner in the UI as a static fallback when DCR
    /// fails (Gemini manual Client ID/Secret form). Manual clients
    /// are exempt from the unapproved-client prune/eviction and may
    /// authenticate with the secret via Basic or form body.
    #[serde(default)]
    manual: bool,
    created_at: i64,
    #[serde(default)]
    approved_at: Option<i64>,
    #[serde(default)]
    last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthCode {
    hash: String,
    client_id: String,
    redirect_uri: String,
    challenge: String,
    resource: String,
    expires_at: i64,
    #[serde(default)]
    used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccessToken {
    hash: String,
    client_id: String,
    resource: String,
    expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshToken {
    hash: String,
    family: String,
    client_id: String,
    resource: String,
    expires_at: i64,
    #[serde(default)]
    used: bool,
    #[serde(default)]
    revoked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OAuthData {
    // Legacy owner_salt/owner_hash fields in old oauth.json are
    // ignored on load and dropped on the next persist.
    #[serde(default)]
    clients: Vec<Client>,
    #[serde(default)]
    codes: Vec<AuthCode>,
    #[serde(default)]
    access: Vec<AccessToken>,
    #[serde(default)]
    refresh: Vec<RefreshToken>,
}

/// Why a presented OAuth access token did not validate. Recorded
/// in local history only — the client always gets a generic 401.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessTokenFailure {
    /// No stored token hash matches the presented token.
    Unknown,
    /// Hash matches a token whose expiry has passed.
    Expired,
    /// Hash matches a live token bound to a different resource host.
    HostMismatch,
}

impl AccessTokenFailure {
    /// Stable reason string for history: `auth_failure: <reason>`.
    pub fn as_str(&self) -> &'static str {
        match self {
            AccessTokenFailure::Unknown => "unknown_token",
            AccessTokenFailure::Expired => "expired_token",
            AccessTokenFailure::HostMismatch => "host_mismatch",
        }
    }
}

/// A pending authorize request waiting for its pairing code.
/// RAM-only: the plaintext code exists solely so the app UI can
/// display it; only its SHA-256 hash is compared, and nothing
/// pairing-related is ever persisted to disk.
struct PendingPairing {
    id: String,
    req: AuthorizeRequest,
    code: String,
    code_hash: String,
    expires_at: i64,
    attempts: usize,
}

pub struct OAuthStore {
    path: PathBuf,
    data: Mutex<OAuthData>,
    pendings: Mutex<Vec<PendingPairing>>,
    register_attempts: Mutex<Vec<Instant>>,
    /// Redirect URIs blocked by the allowlist, kept RAM-only so the owner
    /// can approve the exact origin from the desktop UI. Sanitized to
    /// host+path (no query/fragment/userinfo). The durable audit trail
    /// remains the `auth_failure` history row.
    rejected_redirects: Mutex<Vec<RejectedRedirect>>,
}

/// One blocked DCR/manual-client redirect attempt.
#[derive(Debug, Clone, Serialize)]
pub struct RejectedRedirect {
    pub host: String,
    pub path: String,
    pub client_name: String,
    pub count: u32,
    pub last_seen: i64,
}

fn sha256_hex(s: &str) -> String {
    let digest = Sha256::digest(s.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_token(prefix: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::from(prefix);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Base64url without padding (PKCE S256 challenge encoding).
fn base64url_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

pub fn pkce_challenge(verifier: &str) -> String {
    base64url_nopad(&Sha256::digest(verifier.as_bytes()))
}

/// Percent-decode one form/query component (`+` = space in forms).
pub fn percent_decode(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parse `application/x-www-form-urlencoded` / query string.
pub fn parse_form(body: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k, true), percent_decode(v, true));
    }
    out
}

/// Standard base64 decode (HTTP Basic client credentials).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    crate::uploads::decode_base64(s.trim()).ok()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Redirect URIs accepted at Dynamic Client Registration: Google's
/// OAuth redirect hosts for Gemini connected apps, ChatGPT's plugin
/// callbacks (the stable redirect, used because this server returns
/// the RFC 9207 `iss` parameter, plus the callback-ID form), and
/// Grok's custom-MCP connector callback. Anything else — other
/// hosts, other paths on those hosts, userinfo, fragments — is
/// rejected so a registered client can only ever receive codes at
/// Gemini/ChatGPT/Grok. The owner can additionally approve an origin
/// in the app (see `redirect_origin_allowed`).
fn redirect_uri_allowed(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    if uri.contains('#') || rest.contains('@') {
        return false;
    }
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    match host {
        "oauth-redirect.googleusercontent.com"
        | "oauth-redirect-sandbox.googleusercontent.com"
        | "oauth-redirect-test.googleusercontent.com" => {
            path.starts_with("/r/") || path.starts_with("/a/")
        }
        "chatgpt.com" => {
            if path == "/connector_platform_oauth_redirect" {
                return true;
            }
            // /connector/oauth/{callback_id}: exactly one segment of
            // unreserved characters — no query, no extra path parts.
            match path.strip_prefix("/connector/oauth/") {
                Some(id) => {
                    !id.is_empty()
                        && id.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
                        })
                }
                None => false,
            }
        }
        // Grok custom MCP connector (grok.com/connectors). The web
        // connector exchanges the code at this exact path.
        "grok.com" => {
            path == "/connectors-oauth-exchange-code" || path == "/connectors-oauth-exchange-code/"
        }
        _ => false,
    }
}

/// Does `path` match an optional owner-approved path prefix? A prefix
/// matches the exact path or a deeper path under it, so
/// `/connectors-oauth-exchange-code` covers `…/` and `…/step2`.
fn path_prefix_matches(path: &str, prefix: Option<&str>) -> bool {
    match prefix {
        None => true,
        Some(prefix) => path == prefix || path.starts_with(&format!("{prefix}/")),
    }
}

/// Owner-approved origins beyond the built-in allowlist. Entries are
/// `host` / `host/path-prefix` (https) or a loopback
/// `localhost:PORT` / `127.0.0.1:PORT` / `[::1]:PORT` (http), parsed
/// by `config::parse_redirect_origin`. The host must match exactly —
/// no suffix or wildcard matching — so `grok.com.evil.com` and
/// `evil-grok.com` never qualify.
fn redirect_origin_allowed(uri: &str, origins: &[String]) -> bool {
    if uri.contains('#') || uri.contains('@') {
        return false;
    }
    let Some((scheme, rest)) = uri.split_once("://") else {
        return false;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    origins.iter().any(|raw| {
        let Ok(entry) = crate::config::parse_redirect_origin(raw) else {
            return false;
        };
        match entry {
            crate::config::RedirectOrigin::Https { host, path: prefix } => {
                scheme == "https"
                    && authority.eq_ignore_ascii_case(&host)
                    && path_prefix_matches(&path, prefix.as_deref())
            }
            crate::config::RedirectOrigin::Loopback {
                authority: want,
                path: prefix,
            } => {
                scheme == "http"
                    && authority.eq_ignore_ascii_case(&want)
                    && path_prefix_matches(&path, prefix.as_deref())
            }
        }
    })
}

/// Built-in allowlist OR an owner-approved origin.
fn redirect_uri_allowed_with(uri: &str, origins: &[String]) -> bool {
    redirect_uri_allowed(uri) || redirect_origin_allowed(uri, origins)
}

#[derive(Debug)]
pub struct OAuthError {
    pub status: u16,
    pub error: &'static str,
    pub description: String,
    /// Sanitized one-line diagnosis for the local history (never
    /// sent to the client, never contains secret/code/token/
    /// password values): e.g. `invalid_redirect_uri
    /// host=evil.example.com path=/r/x`.
    pub history: Option<String>,
}

impl OAuthError {
    fn new(status: u16, error: &'static str, description: impl Into<String>) -> Self {
        OAuthError {
            status,
            error,
            description: description.into(),
            history: None,
        }
    }
    fn with_history(mut self, history: impl Into<String>) -> Self {
        self.history = Some(history.into());
        self
    }
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"error": self.error, "error_description": self.description})
    }
}

/// Host+path of a URI, with query, fragment and userinfo stripped (they
/// can carry codes/secrets) and length capped. Shared by the history
/// diagnosis string and the blocked-redirect list.
/// `https://evil.example.com/r/x?code=…` → `("evil.example.com", "/r/x")`.
fn split_host_path(uri: &str) -> (String, String) {
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .unwrap_or(uri);
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let rest = rest.rsplit('@').next().unwrap_or("");
    let (host, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, String::new()),
    };
    let clean = |v: &str| -> String {
        v.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '/' | '~' | ':'))
            .take(80)
            .collect()
    };
    (clean(host), clean(&path))
}

/// Sanitized host+path for history diagnosis.
fn history_uri(uri: &str) -> String {
    let (host, path) = split_host_path(uri);
    format!("host={host} path={path}")
}

/// Attacker-controlled short string (auth method, grant type) for
/// history: keep only token characters, cap length.
fn history_token(v: &str) -> String {
    let out: String = v
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(48)
        .collect();
    if out.is_empty() {
        "<empty>".to_string()
    } else {
        out
    }
}

impl OAuthStore {
    pub fn load(data_dir: &std::path::Path) -> Self {
        let path = data_dir.join("oauth.json");
        let data: OAuthData = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let store = OAuthStore {
            path,
            data: Mutex::new(data),
            pendings: Mutex::new(Vec::new()),
            register_attempts: Mutex::new(Vec::new()),
            rejected_redirects: Mutex::new(Vec::new()),
        };
        store.prune();
        store.persist();
        store
    }

    fn persist(&self) {
        let data = self.data.lock().unwrap();
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(&*data) {
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, text).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
                }
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }

    fn prune(&self) {
        let now = crate::util::now_unix();
        let mut data = self.data.lock().unwrap();
        data.codes.retain(|c| c.expires_at > now);
        // Keep expired access-token hashes for a day past expiry so
        // validate_access can still classify a presented token as
        // expired_token (vs unknown_token) in the history diagnosis.
        // Only the SHA-256 hash is retained, never the token itself.
        data.access.retain(|t| t.expires_at + 24 * 3600 > now);
        data.refresh.retain(|t| t.expires_at > now);
        data.clients.retain(|c| {
            c.manual || c.approved_at.is_some() || now - c.created_at < UNAPPROVED_CLIENT_TTL_SECS
        });
    }

    /// Create a pending pairing for a validated authorize request
    /// and return its id. The 6-digit code is unique among live
    /// pendings; a repeat GET for the same client+challenge
    /// replaces the older pending (page refresh).
    pub fn create_pairing(&self, req: AuthorizeRequest) -> String {
        use rand::Rng;
        let now = crate::util::now_unix();
        let mut pendings = self.pendings.lock().unwrap();
        pendings.retain(|p| {
            p.expires_at > now
                && !(p.req.client_id == req.client_id && p.req.challenge == req.challenge)
        });
        let mut rng = rand::thread_rng();
        let code = loop {
            let candidate = format!("{:06}", rng.gen_range(0..1_000_000));
            if !pendings.iter().any(|p| p.code == candidate) {
                break candidate;
            }
        };
        let id = random_token("ah-pair-");
        pendings.push(PendingPairing {
            id: id.clone(),
            code_hash: sha256_hex(&code),
            code,
            req,
            expires_at: now + PAIRING_TTL_SECS,
            attempts: 0,
        });
        id
    }

    /// Live pending pairings for the app UI (code shown to owner).
    pub fn pairings_snapshot(&self) -> Vec<serde_json::Value> {
        let now = crate::util::now_unix();
        let mut pendings = self.pendings.lock().unwrap();
        pendings.retain(|p| p.expires_at > now);
        pendings
            .iter()
            .map(|p| {
                serde_json::json!({
                    "id": p.id,
                    "client_name": p.req.client_name,
                    "code": p.code,
                    "expires_in_secs": p.expires_at - now,
                })
            })
            .collect()
    }

    pub fn cancel_pairing(&self, id: &str) {
        self.pendings.lock().unwrap().retain(|p| p.id != id);
    }

    /// RFC 7591 dynamic client registration.
    pub fn register_with_origins(
        &self,
        body: &serde_json::Value,
        origins: &[String],
    ) -> Result<serde_json::Value, OAuthError> {
        {
            let mut attempts = self.register_attempts.lock().unwrap();
            let now = Instant::now();
            attempts.retain(|t| now.duration_since(*t).as_secs() < 60);
            if attempts.len() >= REGISTER_RATE_LIMIT {
                return Err(OAuthError::new(
                    429,
                    "temporarily_unavailable",
                    "Too many client registrations; retry in a minute",
                )
                .with_history("temporarily_unavailable register_rate_limited"));
            }
            attempts.push(now);
        }
        let redirect_uris: Vec<String> = body
            .get("redirect_uris")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if redirect_uris.is_empty() {
            return Err(
                OAuthError::new(400, "invalid_redirect_uri", "redirect_uris is required")
                    .with_history("invalid_redirect_uri redirect_uris_missing"),
            );
        }
        // A registration body may carry several redirect URIs; collect every
        // blocked one so the owner can approve them all in a single pass.
        let client_name: String = body
            .get("client_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .chars()
            .take(120)
            .collect();
        let blocked: Vec<&String> = redirect_uris
            .iter()
            .filter(|uri| !redirect_uri_allowed_with(uri, origins))
            .collect();
        if !blocked.is_empty() {
            for uri in &blocked {
                self.record_rejected_redirect(uri, &client_name);
            }
            let first = blocked[0];
            return Err(OAuthError::new(
                400,
                "invalid_redirect_uri",
                format!(
                    "Redirect URI is not an allowed client callback (Gemini / ChatGPT / Grok): {first}"
                ),
            )
            .with_history(format!(
                "invalid_redirect_uri {} blocked={}",
                history_uri(first),
                blocked.len()
            )));
        }
        let auth_method = body
            .get("token_endpoint_auth_method")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !matches!(
            auth_method.as_str(),
            "" | "none" | "client_secret_basic" | "client_secret_post"
        ) {
            return Err(OAuthError::new(
                400,
                "invalid_client_metadata",
                format!("Unsupported token_endpoint_auth_method: {auth_method}"),
            )
            .with_history(format!(
                "invalid_client_metadata token_endpoint_auth_method={}",
                history_token(&auth_method)
            )));
        }
        // Public clients ("none") get no secret; PKCE protects them.
        let secret = if auth_method == "none" {
            None
        } else {
            Some(random_token("ah-secret-"))
        };
        let (client_id, now) = self.insert_client(
            redirect_uris.clone(),
            &auth_method,
            client_name,
            secret.as_deref(),
            false,
        )?;
        let mut out = serde_json::json!({
            "client_id": client_id,
            "client_id_issued_at": now,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": if auth_method.is_empty() { "client_secret_basic" } else { &auth_method },
        });
        if let Some(secret) = secret {
            out["client_secret"] = serde_json::Value::String(secret);
            out["client_secret_expires_at"] = serde_json::json!(0);
        }
        Ok(out)
    }

    /// Test/back-compat entry point: no owner-approved extra origins.
    #[cfg(test)]
    pub fn register(&self, body: &serde_json::Value) -> Result<serde_json::Value, OAuthError> {
        self.register_with_origins(body, &[])
    }

    /// Insert a client (DCR or manual), enforcing MAX_CLIENTS by
    /// evicting the oldest never-approved non-manual client first
    /// so registration spam cannot lock Gemini out — and can never
    /// evict a client the owner created by hand.
    fn insert_client(
        &self,
        redirect_uris: Vec<String>,
        auth_method: &str,
        name: String,
        secret: Option<&str>,
        manual: bool,
    ) -> Result<(String, i64), OAuthError> {
        self.prune();
        let client_id = random_token("ah-client-");
        let now = crate::util::now_unix();
        {
            let mut data = self.data.lock().unwrap();
            if data.clients.len() >= MAX_CLIENTS {
                if let Some(pos) = data
                    .clients
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.approved_at.is_none() && !c.manual)
                    .min_by_key(|(_, c)| c.created_at)
                    .map(|(i, _)| i)
                {
                    data.clients.remove(pos);
                } else {
                    return Err(OAuthError::new(
                        400,
                        "invalid_client_metadata",
                        "Client limit reached; revoke a client in the agent-hands UI first",
                    )
                    .with_history("invalid_client_metadata client_limit_reached"));
                }
            }
            data.clients.push(Client {
                id: client_id.clone(),
                secret_hash: secret.map(sha256_hex),
                redirect_uris,
                auth_method: auth_method.to_string(),
                name,
                manual,
                created_at: now,
                approved_at: None,
                last_used_at: None,
            });
        }
        self.persist();
        Ok((client_id, now))
    }

    /// Static client fallback created by the owner in the UI for
    /// when DCR fails: Gemini then asks for a manual Client ID /
    /// Secret and shows a "Copy redirect URI" button — the owner
    /// pastes that URI here and copies the generated pair back.
    /// The redirect URI passes the same built-in allowlist (plus any
    /// owner-approved origins) as DCR. The secret is returned exactly
    /// once (hash stored).
    pub fn create_manual_client_with_origins(
        &self,
        redirect_uri: &str,
        origins: &[String],
    ) -> Result<serde_json::Value, OAuthError> {
        let redirect_uri = redirect_uri.trim();
        if !redirect_uri_allowed_with(redirect_uri, origins) {
            self.record_rejected_redirect(redirect_uri, "manual client");
            return Err(OAuthError::new(
                400,
                "invalid_redirect_uri",
                "Redirect URI is not an allowed client callback (Gemini / ChatGPT / Grok)",
            )
            .with_history(format!(
                "invalid_redirect_uri manual {}",
                history_uri(redirect_uri)
            )));
        }
        let name = if redirect_uri.contains("grok.com") {
            "Grok (thủ công)"
        } else if redirect_uri.contains("chatgpt.com") {
            "ChatGPT (thủ công)"
        } else {
            "Gemini (thủ công)"
        };
        let secret = random_token("ah-secret-");
        let (client_id, _now) = self.insert_client(
            vec![redirect_uri.to_string()],
            "client_secret_post",
            name.to_string(),
            Some(&secret),
            true,
        )?;
        Ok(serde_json::json!({
            "client_id": client_id,
            "client_secret": secret,
            "redirect_uri": redirect_uri,
            "name": name,
        }))
    }

    /// Test/back-compat entry point: no owner-approved extra origins.
    #[cfg(test)]
    pub fn create_manual_client(
        &self,
        redirect_uri: &str,
    ) -> Result<serde_json::Value, OAuthError> {
        self.create_manual_client_with_origins(redirect_uri, &[])
    }

    /// Remember a blocked redirect so the owner can approve it in the UI.
    fn record_rejected_redirect(&self, uri: &str, client_name: &str) {
        let (host, path) = split_host_path(uri);
        if host.is_empty() {
            return;
        }
        let now = crate::util::now_unix();
        let mut list = self.rejected_redirects.lock().unwrap();
        list.retain(|r| now - r.last_seen < REJECTED_TTL_SECS);
        if let Some(entry) = list.iter_mut().find(|r| r.host == host && r.path == path) {
            entry.count = entry.count.saturating_add(1);
            entry.last_seen = now;
            if !client_name.is_empty() {
                entry.client_name = client_name.to_string();
            }
            return;
        }
        if list.len() >= REJECTED_MAX {
            list.remove(0);
        }
        list.push(RejectedRedirect {
            host,
            path,
            client_name: client_name.to_string(),
            count: 1,
            last_seen: now,
        });
    }

    /// Blocked redirect attempts for the desktop UI (RAM-only, newest last).
    pub fn rejected_redirects_snapshot(&self) -> Vec<serde_json::Value> {
        let now = crate::util::now_unix();
        let mut list = self.rejected_redirects.lock().unwrap();
        list.retain(|r| now - r.last_seen < REJECTED_TTL_SECS);
        list.iter()
            .map(|r| {
                serde_json::json!({
                    "host": r.host,
                    "path": r.path,
                    "client_name": r.client_name,
                    "count": r.count,
                    "last_seen": r.last_seen,
                })
            })
            .collect()
    }

    pub fn clear_rejected_redirects(&self) {
        self.rejected_redirects.lock().unwrap().clear();
    }

    fn find_client(&self, client_id: &str) -> Option<Client> {
        self.data
            .lock()
            .unwrap()
            .clients
            .iter()
            .find(|c| c.id == client_id)
            .cloned()
    }

    /// Validate an authorize request. `Err` is either a plain
    /// error page (client/redirect layer — never redirect) or a
    /// 302 back to the client; both carry a sanitized `history`
    /// diagnosis. `Ok` carries the validated fields for the form.
    pub fn validate_authorize(
        &self,
        params: &HashMap<String, String>,
        expected_resource: &str,
        issuer: &str,
    ) -> Result<AuthorizeRequest, AuthorizeFailure> {
        let plain = |msg: &str, history: String| AuthorizeFailure {
            status: 400,
            body: error_page(msg),
            history,
        };
        let client_id = params.get("client_id").cloned().unwrap_or_default();
        let Some(client) = self.find_client(&client_id) else {
            return Err(plain(
                "Unknown OAuth client. Reconnect the app in Gemini/ChatGPT/Grok.",
                "invalid_client unknown_client".to_string(),
            ));
        };
        let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
        if !client.redirect_uris.iter().any(|u| u == &redirect_uri) {
            return Err(plain(
                "redirect_uri does not match the registered client.",
                format!(
                    "invalid_request redirect_uri_mismatch {}",
                    history_uri(&redirect_uri)
                ),
            ));
        }
        // From here errors can safely redirect back to the client.
        let state = params.get("state").cloned().unwrap_or_default();
        let redirect_err = |error: &str, desc: &str| {
            let sep = if redirect_uri.contains('?') { '&' } else { '?' };
            let mut url = format!(
                "{redirect_uri}{sep}error={}&error_description={}&iss={}",
                percent_encode(error),
                percent_encode(desc),
                percent_encode(issuer)
            );
            if !state.is_empty() {
                url.push_str(&format!("&state={}", percent_encode(&state)));
            }
            AuthorizeFailure {
                status: 302,
                body: url,
                history: error.to_string(),
            }
        };
        if params.get("response_type").map(String::as_str) != Some("code") {
            return Err(redirect_err(
                "unsupported_response_type",
                "Only response_type=code is supported",
            ));
        }
        let challenge = params.get("code_challenge").cloned().unwrap_or_default();
        if challenge.is_empty()
            || params.get("code_challenge_method").map(String::as_str) != Some("S256")
        {
            return Err(redirect_err(
                "invalid_request",
                "PKCE code_challenge with method S256 is required",
            ));
        }
        let resource = params.get("resource").cloned().unwrap_or_default();
        let resource = if resource.is_empty() {
            expected_resource.to_string()
        } else if resource == expected_resource
            || resource.trim_end_matches('/') == expected_resource.trim_end_matches("/mcp")
        {
            expected_resource.to_string()
        } else {
            return Err(redirect_err(
                "invalid_target",
                "resource does not match this MCP server",
            ));
        };
        Ok(AuthorizeRequest {
            client_id,
            client_name: client.name,
            redirect_uri,
            challenge,
            resource,
            state,
            issuer: issuer.to_string(),
        })
    }

    fn check_pairing_code(
        &self,
        req: &AuthorizeRequest,
        pairing_id: &str,
        presented: &str,
    ) -> Result<(), OAuthError> {
        let now = crate::util::now_unix();
        let mut pendings = self.pendings.lock().unwrap();
        let Some(pos) = pendings.iter().position(|p| p.id == pairing_id) else {
            return Err(OAuthError::new(
                401,
                "access_denied",
                "Pairing request expired or cancelled; reconnect in Gemini/ChatGPT/Grok",
            )
            .with_history("access_denied pairing_not_found"));
        };
        if pendings[pos].expires_at <= now {
            pendings.remove(pos);
            return Err(OAuthError::new(
                401,
                "access_denied",
                "Pairing code expired; reconnect in Gemini/ChatGPT/Grok",
            )
            .with_history("access_denied pairing_expired"));
        }
        // The pending must be for exactly this authorize request.
        let p = &pendings[pos];
        if p.req.client_id != req.client_id || p.req.challenge != req.challenge {
            return Err(OAuthError::new(
                401,
                "access_denied",
                "Pairing code does not match this request",
            )
            .with_history("access_denied pairing_request_mismatch"));
        }
        let presented_hash = sha256_hex(presented);
        if crate::util::constant_time_eq(presented_hash.as_bytes(), p.code_hash.as_bytes()) {
            pendings.remove(pos); // single-use
            return Ok(());
        }
        pendings[pos].attempts += 1;
        if pendings[pos].attempts >= PAIRING_MAX_ATTEMPTS {
            pendings.remove(pos);
            return Err(OAuthError::new(
                401,
                "access_denied",
                "Too many wrong pairing codes; reconnect in Gemini/ChatGPT/Grok",
            )
            .with_history("access_denied pairing_code_wrong_limit"));
        }
        Err(OAuthError::new(401, "access_denied", "Wrong pairing code")
            .with_history("access_denied pairing_code_wrong"))
    }

    /// Owner approved: verify the pairing code for this exact
    /// pending request, mint a one-time code, return redirect URL.
    pub fn approve(
        &self,
        req: &AuthorizeRequest,
        pairing_id: &str,
        presented_code: &str,
    ) -> Result<String, OAuthError> {
        self.check_pairing_code(req, pairing_id, presented_code.trim())?;
        let code = random_token("ah-code-");
        let now = crate::util::now_unix();
        {
            let mut data = self.data.lock().unwrap();
            data.codes.push(AuthCode {
                hash: sha256_hex(&code),
                client_id: req.client_id.clone(),
                redirect_uri: req.redirect_uri.clone(),
                challenge: req.challenge.clone(),
                resource: req.resource.clone(),
                expires_at: now + CODE_TTL_SECS,
                used: false,
            });
            if let Some(client) = data.clients.iter_mut().find(|c| c.id == req.client_id) {
                client.approved_at = Some(now);
                client.last_used_at = Some(now);
            }
        }
        self.persist();
        let sep = if req.redirect_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        let mut url = format!(
            "{}{}code={}&iss={}",
            req.redirect_uri,
            sep,
            percent_encode(&code),
            percent_encode(&req.issuer)
        );
        if !req.state.is_empty() {
            url.push_str(&format!("&state={}", percent_encode(&req.state)));
        }
        Ok(url)
    }

    fn verify_client_secret(
        &self,
        client: &Client,
        presented: Option<&str>,
        via_basic: bool,
    ) -> Result<(), OAuthError> {
        match client.auth_method.as_str() {
            // Public PKCE client: no secret exists or is required.
            "none" => Ok(()),
            // Manual static client: Gemini's manual form does not
            // say whether it will present the secret via Basic or
            // form body, and the owner cannot configure it — accept
            // either so the fallback cannot dead-end on that detail.
            // The secret itself is still required and compared
            // constant-time below; DCR clients keep their exact
            // registered method.
            _ if client.manual => {
                let expected = client.secret_hash.clone().unwrap_or_default();
                let presented_hash = sha256_hex(presented.unwrap_or(""));
                if !expected.is_empty()
                    && crate::util::constant_time_eq(presented_hash.as_bytes(), expected.as_bytes())
                {
                    Ok(())
                } else {
                    Err(
                        OAuthError::new(401, "invalid_client", "Wrong client secret").with_history(
                            format!(
                                "invalid_client wrong_secret manual via={}",
                                if via_basic { "basic" } else { "post" }
                            ),
                        ),
                    )
                }
            }
            "client_secret_basic" if !via_basic => Err(OAuthError::new(
                401,
                "invalid_client",
                "Client must authenticate with HTTP Basic",
            )
            .with_history(
                "invalid_client auth_method_mismatch registered=client_secret_basic via=post",
            )),
            "client_secret_post" if via_basic => Err(OAuthError::new(
                401,
                "invalid_client",
                "Client must authenticate in the form body",
            )
            .with_history(
                "invalid_client auth_method_mismatch registered=client_secret_post via=basic",
            )),
            _ => {
                let expected = client.secret_hash.clone().unwrap_or_default();
                let presented_hash = sha256_hex(presented.unwrap_or(""));
                if !expected.is_empty()
                    && crate::util::constant_time_eq(presented_hash.as_bytes(), expected.as_bytes())
                {
                    Ok(())
                } else {
                    Err(
                        OAuthError::new(401, "invalid_client", "Wrong client secret").with_history(
                            format!(
                                "invalid_client wrong_secret via={}",
                                if via_basic { "basic" } else { "post" }
                            ),
                        ),
                    )
                }
            }
        }
    }

    fn issue_tokens(
        &self,
        client_id: &str,
        resource: &str,
        family: Option<String>,
    ) -> serde_json::Value {
        let access = random_token("ah-access-");
        let refresh = random_token("ah-refresh-");
        let now = crate::util::now_unix();
        {
            let mut data = self.data.lock().unwrap();
            data.access.push(AccessToken {
                hash: sha256_hex(&access),
                client_id: client_id.to_string(),
                resource: resource.to_string(),
                expires_at: now + ACCESS_TTL_SECS,
            });
            data.refresh.push(RefreshToken {
                hash: sha256_hex(&refresh),
                family: family.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                client_id: client_id.to_string(),
                resource: resource.to_string(),
                expires_at: now + REFRESH_TTL_SECS,
                used: false,
                revoked: false,
            });
            if let Some(client) = data.clients.iter_mut().find(|c| c.id == client_id) {
                client.last_used_at = Some(now);
            }
        }
        self.persist();
        serde_json::json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL_SECS,
            "refresh_token": refresh,
            "scope": "mcp",
        })
    }

    /// POST /token. `basic` = decoded (client_id, secret) if the
    /// request carried HTTP Basic credentials.
    pub fn token(
        &self,
        form: &HashMap<String, String>,
        basic: Option<(String, String)>,
    ) -> Result<serde_json::Value, OAuthError> {
        let (client_id, secret, via_basic) = match &basic {
            Some((id, secret)) => (id.clone(), Some(secret.clone()), true),
            None => (
                form.get("client_id").cloned().unwrap_or_default(),
                form.get("client_secret").cloned(),
                false,
            ),
        };
        let Some(client) = self.find_client(&client_id) else {
            return Err(OAuthError::new(401, "invalid_client", "Unknown client")
                .with_history("invalid_client unknown_client"));
        };
        self.verify_client_secret(&client, secret.as_deref(), via_basic)?;
        let now = crate::util::now_unix();
        match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") => {
                let code = form.get("code").cloned().unwrap_or_default();
                let code_hash = sha256_hex(&code);
                let record = {
                    let mut data = self.data.lock().unwrap();
                    let found = data
                        .codes
                        .iter_mut()
                        .find(|c| {
                            crate::util::constant_time_eq(c.hash.as_bytes(), code_hash.as_bytes())
                        })
                        .map(|c| {
                            // Burn the code the moment it is presented,
                            // even if PKCE then fails (anti-probing).
                            let was_used = c.used;
                            c.used = true;
                            (c.clone(), was_used)
                        });
                    found
                };
                self.persist();
                let Some((record, was_used)) = record else {
                    return Err(OAuthError::new(400, "invalid_grant", "Unknown code")
                        .with_history("invalid_grant unknown_code"));
                };
                if was_used || record.expires_at <= now {
                    return Err(OAuthError::new(
                        400,
                        "invalid_grant",
                        "Code already used or expired",
                    )
                    .with_history("invalid_grant code_used_or_expired"));
                }
                if record.client_id != client_id {
                    return Err(OAuthError::new(
                        400,
                        "invalid_grant",
                        "Code was issued to another client",
                    )
                    .with_history("invalid_grant code_client_mismatch"));
                }
                if form.get("redirect_uri").map(String::as_str)
                    != Some(record.redirect_uri.as_str())
                {
                    return Err(OAuthError::new(
                        400,
                        "invalid_grant",
                        "redirect_uri does not match the authorize request",
                    )
                    .with_history(format!(
                        "invalid_grant redirect_uri_mismatch {}",
                        history_uri(form.get("redirect_uri").map(String::as_str).unwrap_or(""))
                    )));
                }
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                if verifier.is_empty()
                    || !crate::util::constant_time_eq(
                        pkce_challenge(&verifier).as_bytes(),
                        record.challenge.as_bytes(),
                    )
                {
                    return Err(
                        OAuthError::new(400, "invalid_grant", "PKCE verification failed")
                            .with_history("invalid_grant pkce_failed"),
                    );
                }
                Ok(self.issue_tokens(&client_id, &record.resource, None))
            }
            Some("refresh_token") => {
                let presented = form.get("refresh_token").cloned().unwrap_or_default();
                let presented_hash = sha256_hex(&presented);
                enum Outcome {
                    Rotate(String, String), // family, resource
                    Reuse(String),          // family to revoke
                    Invalid,
                }
                let outcome = {
                    let mut data = self.data.lock().unwrap();
                    let mut outcome = Outcome::Invalid;
                    for token in data.refresh.iter_mut() {
                        if crate::util::constant_time_eq(
                            token.hash.as_bytes(),
                            presented_hash.as_bytes(),
                        ) {
                            if token.client_id != client_id
                                || token.revoked
                                || token.expires_at <= now
                            {
                                outcome = Outcome::Invalid;
                            } else if token.used {
                                outcome = Outcome::Reuse(token.family.clone());
                            } else {
                                token.used = true;
                                outcome =
                                    Outcome::Rotate(token.family.clone(), token.resource.clone());
                            }
                            break;
                        }
                    }
                    if let Outcome::Reuse(family) = &outcome {
                        for token in data.refresh.iter_mut() {
                            if &token.family == family {
                                token.revoked = true;
                            }
                        }
                        // Kill the family's access tokens too: they
                        // share the client; simplest safe scope is
                        // every access token of that client.
                        data.access.retain(|t| t.client_id != client_id);
                    }
                    outcome
                };
                self.persist();
                match outcome {
                    Outcome::Rotate(family, resource) => {
                        Ok(self.issue_tokens(&client_id, &resource, Some(family)))
                    }
                    Outcome::Reuse(_) => Err(OAuthError::new(
                        400,
                        "invalid_grant",
                        "Refresh token reuse detected; token family revoked, reconnect in Gemini",
                    )
                    .with_history("invalid_grant refresh_reuse_family_revoked")),
                    Outcome::Invalid => Err(OAuthError::new(
                        400,
                        "invalid_grant",
                        "Unknown or expired refresh token",
                    )
                    .with_history("invalid_grant refresh_unknown_or_expired")),
                }
            }
            other => Err(OAuthError::new(
                400,
                "unsupported_grant_type",
                "Only authorization_code and refresh_token are supported",
            )
            .with_history(format!(
                "unsupported_grant_type grant_type={}",
                history_token(other.unwrap_or(""))
            ))),
        }
    }

    /// Validate an OAuth access token for this host. Returns the
    /// client_id (principal) on success, or the failure reason for
    /// the local history diagnosis (never sent to the client).
    pub fn validate_access(
        &self,
        presented: &str,
        host: &str,
    ) -> Result<String, AccessTokenFailure> {
        let hash = sha256_hex(presented);
        let now = crate::util::now_unix();
        let data = self.data.lock().unwrap();
        let Some(record) = data
            .access
            .iter()
            .find(|t| crate::util::constant_time_eq(t.hash.as_bytes(), hash.as_bytes()))
        else {
            return Err(AccessTokenFailure::Unknown);
        };
        if record.expires_at <= now {
            return Err(AccessTokenFailure::Expired);
        }
        if resource_host(&record.resource) != host.to_lowercase() {
            return Err(AccessTokenFailure::HostMismatch);
        }
        Ok(record.client_id.clone())
    }

    pub fn clients_snapshot(&self) -> Vec<serde_json::Value> {
        self.prune();
        let data = self.data.lock().unwrap();
        data.clients
            .iter()
            .map(|c| {
                serde_json::json!({
                    "client_id": c.id,
                    "name": c.name,
                    "approved": c.approved_at.is_some(),
                    "approved_at": c.approved_at,
                    "created_at": c.created_at,
                    "last_used_at": c.last_used_at,
                    "manual": c.manual,
                    "redirect_uris": c.redirect_uris,
                })
            })
            .collect()
    }

    /// Revoke a client and every code/token it holds, immediately.
    pub fn revoke_client(&self, client_id: &str) -> Result<(), String> {
        {
            let mut data = self.data.lock().unwrap();
            let before = data.clients.len();
            data.clients.retain(|c| c.id != client_id);
            if data.clients.len() == before {
                return Err(format!("Unknown OAuth client: {client_id}"));
            }
            data.codes.retain(|c| c.client_id != client_id);
            data.access.retain(|t| t.client_id != client_id);
            data.refresh.retain(|t| t.client_id != client_id);
        }
        self.persist();
        Ok(())
    }
}

fn resource_host(resource: &str) -> String {
    let rest = resource
        .strip_prefix("https://")
        .or_else(|| resource.strip_prefix("http://"))
        .unwrap_or(resource);
    rest.split('/').next().unwrap_or("").to_lowercase()
}

/// Failed authorize validation: HTTP status + body (error page
/// HTML, or redirect URL when status is 302) + sanitized history
/// diagnosis (no secret/code/token values).
#[derive(Debug, Clone)]
pub struct AuthorizeFailure {
    pub status: u16,
    pub body: String,
    pub history: String,
}

#[derive(Debug, Clone)]
pub struct AuthorizeRequest {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub resource: String,
    pub state: String,
    /// Issuer identifier advertised in the authorization-server
    /// metadata for this host; echoed as RFC 9207 `iss` on every
    /// authorization response redirect.
    pub issuer: String,
}

pub fn error_page(message: &str) -> String {
    format!(
        "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\">\
         <title>agent-hands — lỗi kết nối</title></head>\
         <body style=\"font-family:system-ui,sans-serif;margin:40px auto;max-width:520px;padding:0 16px\">\
         <h1>Không kết nối được</h1><p>{}</p></body></html>",
        html_escape(message)
    )
}

/// Owner approve page. All echoed values are escaped; the form posts
/// back to /authorize with the validated fields as hidden inputs.
pub fn authorize_page(req: &AuthorizeRequest, pairing_id: &str, error: Option<&str>) -> String {
    let client_label = if req.client_name.trim().is_empty() {
        "Ứng dụng AI".to_string()
    } else {
        req.client_name.clone()
    };
    let error_html = error
        .map(|e| {
            format!(
                "<p style=\"color:#b00020;border:1px solid #b00020;padding:8px 12px\">{}</p>",
                html_escape(e)
            )
        })
        .unwrap_or_default();
    format!(
        "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>agent-hands — cho phép kết nối</title></head>\
         <body style=\"font-family:system-ui,sans-serif;margin:40px auto;max-width:520px;padding:0 16px;color:#1c1c1c\">\
         <h1>Cho phép {client} dùng máy này?</h1>\
         <p>{client} muốn gọi các tool của <b>agent-hands</b> trên máy này \
         (đọc/ghi file trong thư mục được phép, chạy lệnh theo chế độ quyền đã đặt trong app).</p>\
         {error_html}\
         <form method=\"post\" action=\"/authorize\">\
         <input type=\"hidden\" name=\"client_id\" value=\"{client_id}\">\
         <input type=\"hidden\" name=\"redirect_uri\" value=\"{redirect_uri}\">\
         <input type=\"hidden\" name=\"response_type\" value=\"code\">\
         <input type=\"hidden\" name=\"code_challenge\" value=\"{challenge}\">\
         <input type=\"hidden\" name=\"code_challenge_method\" value=\"S256\">\
         <input type=\"hidden\" name=\"resource\" value=\"{resource}\">\
         <input type=\"hidden\" name=\"state\" value=\"{state}\">\
         <input type=\"hidden\" name=\"pairing_id\" value=\"{pairing_id}\">\
         <label>Mã ghép nối 6 số (mở app agent-hands, tab Kết nối, mục Yêu cầu kết nối đang chờ)<br>\
         <input type=\"text\" name=\"pairing_code\" inputmode=\"numeric\" pattern=\"[0-9]{{6}}\" \
         autocomplete=\"one-time-code\" required placeholder=\"123456\" \
         style=\"width:100%;padding:8px;margin:6px 0 12px;box-sizing:border-box;font-size:20px;letter-spacing:4px\"></label>\
         <button type=\"submit\" style=\"padding:8px 18px\">Cho phép kết nối</button>\
         </form>\
         <p style=\"color:#666;font-size:13px\">Mã chỉ sống 5 phút và dùng một lần. \
         Không nhập nếu bạn không vừa thêm connector trong Gemini/ChatGPT/Grok.</p>\
         </body></html>",
        client = html_escape(&client_label),
        client_id = html_escape(&req.client_id),
        redirect_uri = html_escape(&req.redirect_uri),
        challenge = html_escape(&req.challenge),
        resource = html_escape(&req.resource),
        state = html_escape(&req.state),
        pairing_id = html_escape(pairing_id),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, OAuthStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = OAuthStore::load(dir.path());
        (dir, store)
    }

    /// Approve via a fresh pairing, reading the code the way the
    /// app UI snapshot would show it to the owner.
    fn approve_ok(store: &OAuthStore, req: &AuthorizeRequest) -> String {
        let pairing_id = store.create_pairing(req.clone());
        let code = store.pairings_snapshot()[0]["code"]
            .as_str()
            .unwrap()
            .to_string();
        store.approve(req, &pairing_id, &code).unwrap()
    }

    fn register_body(method: &str) -> serde_json::Value {
        serde_json::json!({
            "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/abc"],
            "token_endpoint_auth_method": method,
            "client_name": "Gemini",
        })
    }

    #[test]
    fn redirect_allowlist() {
        assert!(redirect_uri_allowed(
            "https://oauth-redirect.googleusercontent.com/r/x"
        ));
        assert!(redirect_uri_allowed(
            "https://oauth-redirect-sandbox.googleusercontent.com/a/x"
        ));
        assert!(redirect_uri_allowed(
            "https://oauth-redirect-test.googleusercontent.com/r/x"
        ));
        assert!(!redirect_uri_allowed("https://evil.example.com/r/x"));
        assert!(!redirect_uri_allowed(
            "http://oauth-redirect.googleusercontent.com/r/x"
        ));
        assert!(!redirect_uri_allowed(
            "https://oauth-redirect.googleusercontent.com/other"
        ));
        assert!(!redirect_uri_allowed(
            "https://oauth-redirect.googleusercontent.com@evil.example.com/r/x"
        ));
        assert!(!redirect_uri_allowed(
            "https://oauth-redirect.googleusercontent.com/r/x#frag"
        ));
        // ChatGPT plugin callbacks: stable redirect + callback-ID form.
        assert!(redirect_uri_allowed(
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
        assert!(redirect_uri_allowed(
            "https://chatgpt.com/connector/oauth/abc123XYZ-_~.x"
        ));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com/connector/oauth/"
        ));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com/connector/oauth/a/b"
        ));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com/connector/oauth/a?x=1"
        ));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com/connector/oauth/a%2Fb"
        ));
        assert!(!redirect_uri_allowed("https://chatgpt.com/other"));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com/connector_platform_oauth_redirect/extra"
        ));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com.evil.example.com/connector_platform_oauth_redirect"
        ));
        assert!(!redirect_uri_allowed(
            "https://chatgpt.com@evil.example.com/connector_platform_oauth_redirect"
        ));
        assert!(!redirect_uri_allowed(
            "http://chatgpt.com/connector_platform_oauth_redirect"
        ));
        // Grok custom MCP connector: exact exchange path, either slash form.
        assert!(redirect_uri_allowed(
            "https://grok.com/connectors-oauth-exchange-code/"
        ));
        assert!(redirect_uri_allowed(
            "https://grok.com/connectors-oauth-exchange-code"
        ));
        assert!(!redirect_uri_allowed("https://grok.com/"));
        assert!(!redirect_uri_allowed(
            "https://grok.com/connectors-oauth-exchange-code/extra"
        ));
        assert!(!redirect_uri_allowed("https://grok.com/other"));
        assert!(!redirect_uri_allowed(
            "https://grok.com.evil.example.com/connectors-oauth-exchange-code/"
        ));
        assert!(!redirect_uri_allowed(
            "https://evil.example.com/connectors-oauth-exchange-code/"
        ));
        assert!(!redirect_uri_allowed(
            "http://grok.com/connectors-oauth-exchange-code/"
        ));
        assert!(!redirect_uri_allowed(
            "https://grok.com/connectors-oauth-exchange-code/#frag"
        ));
        assert!(!redirect_uri_allowed(
            "https://grok.com@evil.example.com/connectors-oauth-exchange-code/"
        ));
    }

    #[test]
    fn extra_origin_allowlist_is_strict() {
        // Nothing is allowed while no origin is configured.
        assert!(!redirect_uri_allowed_with(
            "https://connectors.example.com/callback",
            &[]
        ));
        let origins = vec!["connectors.example.com".to_string()];
        // Host-only entry accepts any path on that exact host.
        assert!(redirect_uri_allowed_with(
            "https://connectors.example.com/callback",
            &origins
        ));
        assert!(redirect_uri_allowed_with(
            "https://connectors.example.com/other/path",
            &origins
        ));
        // …but never a different or look-alike host, scheme or userinfo.
        assert!(!redirect_uri_allowed_with(
            "https://evil.example.com/callback",
            &origins
        ));
        assert!(!redirect_uri_allowed_with(
            "https://connectors.example.com.evil.example.com/callback",
            &origins
        ));
        assert!(!redirect_uri_allowed_with(
            "https://evil-connectors.example.com/callback",
            &origins
        ));
        assert!(!redirect_uri_allowed_with(
            "http://connectors.example.com/callback",
            &origins
        ));
        assert!(!redirect_uri_allowed_with(
            "https://connectors.example.com@evil.example.com/callback",
            &origins
        ));
        assert!(!redirect_uri_allowed_with(
            "https://connectors.example.com/callback#frag",
            &origins
        ));
        // Path-prefix entry only matches that path or something under it.
        let scoped = vec!["connectors.example.com/oauth".to_string()];
        assert!(redirect_uri_allowed_with(
            "https://connectors.example.com/oauth",
            &scoped
        ));
        assert!(redirect_uri_allowed_with(
            "https://connectors.example.com/oauth/step2",
            &scoped
        ));
        assert!(!redirect_uri_allowed_with(
            "https://connectors.example.com/oauth-other",
            &scoped
        ));
        assert!(!redirect_uri_allowed_with(
            "https://connectors.example.com/",
            &scoped
        ));
        // Loopback dev callbacks: http, exact host:port.
        let loopback = vec!["localhost:3000".to_string()];
        assert!(redirect_uri_allowed_with(
            "http://localhost:3000/callback",
            &loopback
        ));
        assert!(!redirect_uri_allowed_with(
            "https://localhost:3000/callback",
            &loopback
        ));
        assert!(!redirect_uri_allowed_with(
            "http://localhost:4000/callback",
            &loopback
        ));
        assert!(!redirect_uri_allowed_with(
            "http://localhost.evil.example.com:3000/callback",
            &loopback
        ));
        // The built-in allowlist still applies alongside extra origins.
        assert!(redirect_uri_allowed_with(
            "https://grok.com/connectors-oauth-exchange-code/",
            &[]
        ));
    }

    #[test]
    fn grok_registration_and_blocked_attempts() {
        let (_dir, store) = store();
        // The exact redirect Grok sent (from the app's own history log).
        let reg = store
            .register_with_origins(
                &serde_json::json!({
                    "redirect_uris": ["https://grok.com/connectors-oauth-exchange-code/"],
                    "token_endpoint_auth_method": "none",
                    "client_name": "Grok",
                }),
                &[],
            )
            .unwrap();
        assert_eq!(
            reg["redirect_uris"],
            serde_json::json!(["https://grok.com/connectors-oauth-exchange-code/"])
        );
        assert!(store.rejected_redirects_snapshot().is_empty());

        // An unknown host is blocked and recorded for owner approval.
        let err = store
            .register_with_origins(
                &serde_json::json!({
                    "redirect_uris": [
                        "https://connectors.example.com/callback",
                        "http://localhost:3000/cb",
                    ],
                    "client_name": "Future Client",
                }),
                &[],
            )
            .unwrap_err();
        assert_eq!(err.error, "invalid_redirect_uri");
        let blocked = store.rejected_redirects_snapshot();
        assert_eq!(blocked.len(), 2, "{blocked:?}");
        assert!(blocked.iter().any(|r| r["host"] == "connectors.example.com"
            && r["path"] == "/callback"
            && r["client_name"] == "Future Client"));
        assert!(blocked
            .iter()
            .any(|r| r["host"] == "localhost:3000" && r["path"] == "/cb"));

        // Approving the origins lets the same registration through.
        let origins = vec![
            "connectors.example.com".to_string(),
            "localhost:3000".to_string(),
        ];
        store
            .register_with_origins(
                &serde_json::json!({
                    "redirect_uris": [
                        "https://connectors.example.com/callback",
                        "http://localhost:3000/cb",
                    ],
                    "client_name": "Future Client",
                }),
                &origins,
            )
            .unwrap();

        // Repeating a blocked attempt bumps its counter instead of duplicating.
        let _ = store.register_with_origins(
            &serde_json::json!({"redirect_uris": ["https://connectors.example.com/callback"]}),
            &[],
        );
        let again = store.rejected_redirects_snapshot();
        let entry = again
            .iter()
            .find(|r| r["host"] == "connectors.example.com")
            .unwrap();
        assert_eq!(entry["count"], 2, "{entry}");
        store.clear_rejected_redirects();
        assert!(store.rejected_redirects_snapshot().is_empty());
    }

    #[test]
    fn manual_client_naming_covers_grok() {
        let (_dir, store) = store();
        let grok = store
            .create_manual_client_with_origins(
                "https://grok.com/connectors-oauth-exchange-code/",
                &[],
            )
            .unwrap();
        assert_eq!(grok["name"], "Grok (thủ công)");
        let chatgpt = store
            .create_manual_client_with_origins(
                "https://chatgpt.com/connector_platform_oauth_redirect",
                &[],
            )
            .unwrap();
        assert_eq!(chatgpt["name"], "ChatGPT (thủ công)");
        // A blocked manual URI is recorded too.
        let err = store
            .create_manual_client_with_origins("https://nope.example.com/cb", &[])
            .unwrap_err();
        assert_eq!(err.error, "invalid_redirect_uri");
        assert!(store
            .rejected_redirects_snapshot()
            .iter()
            .any(|r| r["host"] == "nope.example.com"));
    }

    #[test]
    fn chatgpt_registration_and_iss_on_error_redirect() {
        let (_dir, store) = store();
        // DCR with the ChatGPT stable redirect registers fine.
        let reg = store
            .register(&serde_json::json!({
                "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                "token_endpoint_auth_method": "none",
                "client_name": "ChatGPT",
            }))
            .unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        // A request-layer error redirects back with iss (RFC 9207).
        let mut params = HashMap::new();
        params.insert("client_id".into(), client_id);
        params.insert(
            "redirect_uri".into(),
            "https://chatgpt.com/connector_platform_oauth_redirect".into(),
        );
        params.insert("response_type".into(), "token".into());
        params.insert("state".into(), "s1".into());
        let failure = store
            .validate_authorize(
                &params,
                "https://host.example.com/mcp",
                "https://host.example.com",
            )
            .unwrap_err();
        let (status, url) = (failure.status, failure.body);
        assert_eq!(failure.history, "unsupported_response_type");
        assert_eq!(status, 302);
        assert!(url.contains("error=unsupported_response_type"), "{url}");
        assert!(
            url.contains("iss=https%3A%2F%2Fhost.example.com"),
            "RFC 9207 iss on error redirect: {url}"
        );
        assert!(url.contains("state=s1"), "{url}");
    }

    #[test]
    fn pkce_and_form_parsing() {
        // RFC 7636 appendix B vector.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let form = parse_form("a=1&b=hello+world&c=%2Fr%2Fx");
        assert_eq!(form["b"], "hello world");
        assert_eq!(form["c"], "/r/x");
    }

    #[test]
    fn full_flow_public_client_and_refresh_reuse() {
        let (_dir, store) = store();
        let reg = store.register(&register_body("none")).unwrap();
        assert!(reg.get("client_secret").is_none());
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        let verifier = "test-verifier-0123456789-0123456789-0123456789";
        let mut params = HashMap::new();
        params.insert("client_id".into(), client_id.clone());
        params.insert(
            "redirect_uri".into(),
            "https://oauth-redirect.googleusercontent.com/r/abc".into(),
        );
        params.insert("response_type".into(), "code".into());
        params.insert("code_challenge".into(), pkce_challenge(verifier));
        params.insert("code_challenge_method".into(), "S256".into());
        params.insert("state".into(), "xyz".into());
        let req = store
            .validate_authorize(
                &params,
                "https://host.example.com/mcp",
                "https://host.example.com",
            )
            .unwrap();
        let pairing_id = store.create_pairing(req.clone());
        assert!(
            store.approve(&req, &pairing_id, "000000").is_err()
                || store.pairings_snapshot().is_empty()
        );
        let url = approve_ok(&store, &req);
        assert!(url.contains("code=ah-code-"), "{url}");
        assert!(url.contains("state=xyz"), "{url}");
        assert!(
            url.contains("iss=https%3A%2F%2Fhost.example.com"),
            "RFC 9207 iss on success redirect: {url}"
        );
        let code = url
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        let mut form = HashMap::new();
        form.insert("grant_type".into(), "authorization_code".into());
        form.insert("client_id".into(), client_id.clone());
        form.insert("code".into(), code.clone());
        form.insert(
            "redirect_uri".into(),
            "https://oauth-redirect.googleusercontent.com/r/abc".into(),
        );
        form.insert("code_verifier".into(), "wrong-verifier".into());
        assert!(store.token(&form, None).is_err(), "bad PKCE must fail");
        // Code is burned even though PKCE failed.
        form.insert("code_verifier".into(), verifier.into());
        assert!(store.token(&form, None).is_err(), "code reuse must fail");

        // Fresh code, correct PKCE, public client without secret.
        let url = approve_ok(&store, &req);
        let code = url
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_string();
        form.insert("code".into(), code);
        let tokens = store.token(&form, None).unwrap();
        let access = tokens["access_token"].as_str().unwrap().to_string();
        let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
        assert_eq!(
            store.validate_access(&access, "host.example.com"),
            Ok(client_id.clone())
        );
        assert_eq!(
            store.validate_access(&access, "other.example.com"),
            Err(AccessTokenFailure::HostMismatch)
        );
        assert_eq!(
            store.validate_access("ah-access-never-issued", "host.example.com"),
            Err(AccessTokenFailure::Unknown)
        );

        // Refresh rotation, then reuse of the old token revokes family.
        let mut rform = HashMap::new();
        rform.insert("grant_type".into(), "refresh_token".into());
        rform.insert("client_id".into(), client_id.clone());
        rform.insert("refresh_token".into(), refresh.clone());
        let tokens2 = store.token(&rform, None).unwrap();
        let refresh2 = tokens2["refresh_token"].as_str().unwrap().to_string();
        assert_ne!(refresh, refresh2);
        assert!(store.token(&rform, None).is_err(), "reuse must fail");
        rform.insert("refresh_token".into(), refresh2);
        assert!(
            store.token(&rform, None).is_err(),
            "family revoked after reuse"
        );
        assert_eq!(
            store.validate_access(&access, "host.example.com"),
            Err(AccessTokenFailure::Unknown),
            "revoked family reads as unknown_token"
        );

        // Revoke removes the client entirely.
        store.revoke_client(&client_id).unwrap();
        assert!(store.clients_snapshot().is_empty());
    }

    #[test]
    fn expired_access_token_classified_and_survives_prune() {
        let (_dir, store) = store();
        let now = crate::util::now_unix();
        store.data.lock().unwrap().access.push(AccessToken {
            hash: sha256_hex("ah-access-expired"),
            client_id: "client-1".into(),
            resource: "https://host.example.com/mcp".into(),
            expires_at: now - 60,
        });
        assert_eq!(
            store.validate_access("ah-access-expired", "host.example.com"),
            Err(AccessTokenFailure::Expired)
        );
        // Prune keeps the hash for a day past expiry so the reason
        // stays expired_token instead of degrading to unknown_token.
        store.prune();
        assert_eq!(
            store.validate_access("ah-access-expired", "host.example.com"),
            Err(AccessTokenFailure::Expired)
        );
        assert_eq!(AccessTokenFailure::Expired.as_str(), "expired_token");
        assert_eq!(AccessTokenFailure::Unknown.as_str(), "unknown_token");
        assert_eq!(AccessTokenFailure::HostMismatch.as_str(), "host_mismatch");
    }

    #[test]
    fn manual_client_flow_both_secret_methods_and_history_detail() {
        let (_dir, store) = store();
        // Foreign redirect URI rejected, history detail sanitized.
        let err = store
            .create_manual_client("https://evil.example.com/r/x?code=leak-me")
            .unwrap_err();
        assert_eq!(err.error, "invalid_redirect_uri");
        let history = err.history.clone().unwrap();
        assert_eq!(
            history,
            "invalid_redirect_uri manual host=evil.example.com path=/r/x"
        );
        assert!(!history.contains("leak-me"), "{history}");

        let created = store
            .create_manual_client("https://oauth-redirect.googleusercontent.com/r/manual1")
            .unwrap();
        let client_id = created["client_id"].as_str().unwrap().to_string();
        let secret = created["client_secret"].as_str().unwrap().to_string();
        assert!(secret.starts_with("ah-secret-"));
        // Snapshot shows it as manual, secret never in snapshot.
        let snap = store.clients_snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0]["manual"], true);
        assert!(!snap[0].to_string().contains(&secret));

        let verifier = "manual-verifier-0123456789-0123456789-0123456789";
        let mut params = HashMap::new();
        params.insert("client_id".into(), client_id.clone());
        params.insert(
            "redirect_uri".into(),
            "https://oauth-redirect.googleusercontent.com/r/manual1".into(),
        );
        params.insert("response_type".into(), "code".into());
        params.insert("code_challenge".into(), pkce_challenge(verifier));
        params.insert("code_challenge_method".into(), "S256".into());
        let req = store
            .validate_authorize(
                &params,
                "https://host.example.com/mcp",
                "https://host.example.com",
            )
            .unwrap();
        let code_of = |url: &str| {
            url.split("code=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap()
                .to_string()
        };
        let mut form = HashMap::new();
        form.insert("grant_type".into(), "authorization_code".into());
        form.insert(
            "redirect_uri".into(),
            "https://oauth-redirect.googleusercontent.com/r/manual1".into(),
        );
        form.insert("code_verifier".into(), verifier.into());

        // client_secret_post (registered method).
        let url = approve_ok(&store, &req);
        form.insert("code".into(), code_of(&url));
        form.insert("client_id".into(), client_id.clone());
        form.insert("client_secret".into(), secret.clone());
        let tokens = store.token(&form, None).unwrap();
        assert_eq!(
            store.validate_access(tokens["access_token"].as_str().unwrap(), "host.example.com"),
            Ok(client_id.clone())
        );

        // client_secret_basic also accepted for manual clients.
        let url = approve_ok(&store, &req);
        form.insert("code".into(), code_of(&url));
        form.remove("client_id");
        form.remove("client_secret");
        let tokens = store
            .token(&form, Some((client_id.clone(), secret.clone())))
            .unwrap();
        assert!(tokens["access_token"].is_string());

        // Wrong secret rejected either way; history has no secret.
        let url = approve_ok(&store, &req);
        form.insert("code".into(), code_of(&url));
        form.insert("client_id".into(), client_id.clone());
        form.insert("client_secret".into(), "wrong-secret-value".into());
        let err = store.token(&form, None).unwrap_err();
        assert_eq!(err.error, "invalid_client");
        let history = err.history.unwrap();
        assert_eq!(history, "invalid_client wrong_secret manual via=post");
        assert!(!history.contains("wrong-secret-value"));

        // Register failure history: shortened host/path, auth method.
        let err = store
            .register(&serde_json::json!({
                "redirect_uris": ["https://evil.example.com/r/x?token=leak"],
                "token_endpoint_auth_method": "private_key_jwt",
            }))
            .unwrap_err();
        // Redirect checked before auth method.
        assert_eq!(
            err.history.as_deref(),
            Some("invalid_redirect_uri host=evil.example.com path=/r/x blocked=1")
        );
        let err = store
            .register(&serde_json::json!({
                "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/ok"],
                "token_endpoint_auth_method": "private_key_jwt",
            }))
            .unwrap_err();
        assert_eq!(
            err.history.as_deref(),
            Some("invalid_client_metadata token_endpoint_auth_method=private_key_jwt")
        );
    }

    #[test]
    fn confidential_client_secret_and_rate_limits() {
        let (_dir, store) = store();
        let bad = store.register(&serde_json::json!({
            "redirect_uris": ["https://evil.example.com/r/x"]
        }));
        assert!(bad.is_err());
        let reg = store
            .register(&register_body("client_secret_basic"))
            .unwrap();
        let client_id = reg["client_id"].as_str().unwrap().to_string();
        let secret = reg["client_secret"].as_str().unwrap().to_string();
        let mut form = HashMap::new();
        form.insert("grant_type".into(), "refresh_token".into());
        form.insert("refresh_token".into(), "nope".into());
        // Form-body secret rejected for a basic client.
        form.insert("client_id".into(), client_id.clone());
        form.insert("client_secret".into(), secret.clone());
        let err = store.token(&form, None).unwrap_err();
        assert_eq!(err.error, "invalid_client");
        // Basic with wrong secret rejected; right secret reaches grant check.
        let err = store
            .token(&form, Some((client_id.clone(), "wrong".into())))
            .unwrap_err();
        assert_eq!(err.error, "invalid_client");
        let err = store.token(&form, Some((client_id, secret))).unwrap_err();
        assert_eq!(err.error, "invalid_grant");
    }
    fn pairing_req(store: &OAuthStore, state: &str) -> AuthorizeRequest {
        let reg = store.register(&register_body("none")).unwrap();
        let mut params = HashMap::new();
        params.insert(
            "client_id".into(),
            reg["client_id"].as_str().unwrap().into(),
        );
        params.insert(
            "redirect_uri".into(),
            "https://oauth-redirect.googleusercontent.com/r/abc".into(),
        );
        params.insert("response_type".into(), "code".into());
        params.insert("code_challenge".into(), pkce_challenge(state));
        params.insert("code_challenge_method".into(), "S256".into());
        params.insert("state".into(), state.into());
        store
            .validate_authorize(
                &params,
                "https://host.example.com/mcp",
                "https://host.example.com",
            )
            .unwrap()
    }

    #[test]
    fn pairing_code_lifecycle() {
        let (_dir, store) = store();
        let req = pairing_req(&store, "pairing-verifier-0123456789-0123456789");
        // Two live pendings have distinct codes.
        let req2 = pairing_req(&store, "pairing-verifier2-0123456789-012345678");
        let id1 = store.create_pairing(req.clone());
        let id2 = store.create_pairing(req2.clone());
        let snap = store.pairings_snapshot();
        assert_eq!(snap.len(), 2);
        assert_ne!(snap[0]["code"], snap[1]["code"]);
        let code1 = snap.iter().find(|p| p["id"] == id1).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string();
        let wrong = if code1 == "000000" {
            "111111"
        } else {
            "000000"
        };
        // 4 wrong attempts keep it alive, 5th cancels; even the
        // right code then fails.
        for _ in 0..4 {
            let err = store.approve(&req, &id1, wrong).unwrap_err();
            assert_eq!(
                err.history.as_deref(),
                Some("access_denied pairing_code_wrong")
            );
        }
        let err = store.approve(&req, &id1, wrong).unwrap_err();
        assert_eq!(
            err.history.as_deref(),
            Some("access_denied pairing_code_wrong_limit")
        );
        assert!(store.approve(&req, &id1, &code1).is_err());
        // Expiry.
        store
            .pendings
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|p| p.expires_at = 0);
        let code2 = "123456";
        let err = store.approve(&req2, &id2, code2).unwrap_err();
        assert_eq!(
            err.history.as_deref(),
            Some("access_denied pairing_expired")
        );
        assert!(store.pairings_snapshot().is_empty());
        // Single-use: correct code approves once, reuse fails.
        let id3 = store.create_pairing(req.clone());
        let code3 = store.pairings_snapshot()[0]["code"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(store.approve(&req, &id3, &code3).is_ok());
        assert!(store.approve(&req, &id3, &code3).is_err());
        // Cancel from the app.
        let id4 = store.create_pairing(req.clone());
        store.cancel_pairing(&id4);
        assert!(store.pairings_snapshot().is_empty());
    }

    #[test]
    fn legacy_owner_fields_dropped_tokens_survive() {
        let dir = tempfile::tempdir().unwrap();
        let access = "ah-access-legacy";
        let legacy = serde_json::json!({
            "owner_salt": "salt", "owner_hash": "hash",
            "clients": [{"id": "ah-client-legacy", "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"], "auth_method": "none", "name": "ChatGPT", "created_at": 1, "approved_at": 1}],
            "codes": [],
            "access": [{"hash": sha256_hex(access), "client_id": "ah-client-legacy", "resource": "https://host.example.com/mcp", "expires_at": crate::util::now_unix() + 3600}],
            "refresh": []
        });
        std::fs::write(dir.path().join("oauth.json"), legacy.to_string()).unwrap();
        let store = OAuthStore::load(dir.path());
        assert_eq!(
            store.validate_access(access, "host.example.com"),
            Ok("ah-client-legacy".to_string())
        );
        let persisted = std::fs::read_to_string(dir.path().join("oauth.json")).unwrap();
        assert!(!persisted.contains("owner_hash"), "{persisted}");
        assert!(!persisted.contains("owner_salt"), "{persisted}");
    }
}
