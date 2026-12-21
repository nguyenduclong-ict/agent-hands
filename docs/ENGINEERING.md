# agent-hands — engineering notes

Technical reference for maintainers. For the user-facing guide see
[../README.md](../README.md).

- [Repository layout](#repository-layout)
- [Security model](#security-model)
- [Tools (28)](#tools-28)
- [Tasks, memory, plan, outline](#tasks-memory-plan-outline)
- [execute (Code Mode, Rhai)](#execute-code-mode-rhai)
- [Projects, cwd and the MCP proxy](#projects-cwd-and-the-mcp-proxy)
- [Binary upload](#binary-upload)
- [File streaming into chat (GET /file)](#file-streaming-into-chat-get-file)
- [batch_call](#batch_call)
- [edit_file / undo_edit](#edit_file--undo_edit)
- [Operations history](#operations-history)
- [OAuth clients (Gemini / ChatGPT / Grok)](#oauth-clients-gemini--chatgpt--grok)
- [Tunnel model](#tunnel-model)
- [Build and release](#build-and-release)
- [cloudflared auto-download](#cloudflared-auto-download)
- [Rename migration](#rename-migration)
- [UI design language](#ui-design-language)
- [Verification status and known gaps](#verification-status-and-known-gaps)

## Repository layout

```
crates/agent-hands-core/  testable core, no GUI dependency
  device.rs      state, permission gate, approvals, tool dispatch, test-connection
  server.rs      axum MCP server: POST /mcp (initialize/ping/tools/list/tools/call), GET /health
  jobs.rs        background tasks, JSONL persistence + per-task log files, tree kill, stdin
  guard.rs       allowed-roots path guard (traversal, symlink escape, system/credential block)
  classifier.rs  dangerous-command classifier for Normal mode (unit-tested)
  tunnel.rs      cloudflared supervisor (spawn, log capture, restart with backoff)
  cloudflared.rs pinned cloudflared auto-download (SHA-256 verified, sidecar trust)
  secrets.rs     Windows Credential Manager (cfg(windows)) / DEV-ONLY 0600 file elsewhere
  history.rs     operations history JSONL, secrets redacted before writing
  diagnostics.rs OS/CPU/RAM/disk/GPU/cloudflared/ffmpeg/node probes
  config.rs      config.json (no secrets), validation, rename migration
  uploads.rs     resumable chunked binary uploads (SHA-256, atomic replace)
  oauth.rs       OAuth 2.1: DCR, authorize (6-digit pairing code), PKCE, refresh rotation
  session.rs     session_memory + manage_plan, scoped per client principal
  outline.rs     code_outline deterministic symbol scanner
  execute.rs     Code Mode: Rhai sandbox, tools.* + gather + mem.*
src-tauri/       Tauri shell: tray (Pause/Resume/Show/Quit), close-to-tray,
                 single-instance, autostart plugin, UI commands
ui/              React + TypeScript + Vite UI (source); built into ui-build/
ui-build/        Vite output, the assets Tauri actually ships (frontendDist)
dist/index.html  legacy pre-React UI, kept for reference only — not shipped
```

Persistence choice: **JSONL** (`jobs.jsonl`, `history.jsonl`, one log file per
task) instead of rusqlite — lighter build, append-only, last record per job id
wins, jobs left `running` at startup are marked `interrupted`.

## Security model

- Server binds `<bind_address>:<port>`, default `127.0.0.1`; no CORS; Host header must be
  localhost or the configured public hostname (DNS-rebinding guard).
- `Authorization: Bearer <api-key>` (constant-time compare) **or** an
  OAuth access token bound to this hostname. 10 auth failures in 60 s
  locks auth for 60 s; failures are audit-logged with the caller
  principal (`api-key` / `oauth:<client_id>`). 401s carry
  `WWW-Authenticate: Bearer resource_metadata="…"` for OAuth discovery.
- OAuth: DCR only accepts the built-in redirect hosts (Google
  `oauth-redirect{,-sandbox,-test}.googleusercontent.com` on `/r/` or `/a/`,
  ChatGPT's stable redirect and `/connector/oauth/{id}`, and Grok's
  `/connectors-oauth-exchange-code`) plus any owner-approved origin. PKCE S256 is
  mandatory, codes are single-use (burned on presentation), refresh tokens rotate and
  reuse revokes the whole token family. Only SHA-256 hashes of secrets/codes/tokens are
  stored (`oauth.json`, atomic write, 0600); pairing codes are RAM-only and never
  persisted.
- API key + Cloudflare token: Windows Credential Manager on Windows;
  on Linux dev a `secrets.dev.json` with 0600 permissions, labelled DEV-ONLY
  in the UI. Secrets are never logged; history args are redacted.
- Allowed roots confine every file tool and command cwd. Path traversal,
  symlink escapes, `.ssh`/`.aws`/`.gnupg`, `Windows\System32` and credential
  stores are always blocked, even in Full mode. `~/.agents` (global skills,
  commands and MCP config) is always present in the allowed roots.
- Permission modes (enforced server-side):
  - **Read-only**: read tools only; writes/commands/kill blocked.
  - **Normal** (default): ordinary work inside allowed roots auto-allows;
    dangerous operations (delete, install, system config, browser/channel
    profile, credential material) wait for UI approval, timeout = deny.
  - **Full**: everything allowed (file tools still confined to allowed roots).
- Pause kill-switch (UI + tray) rejects all tool calls; Stop tunnel separate.
- `run_command`: timeout (default 60 s, max 600 s), 64 KB output caps.
  With `wait_ms_before_async` it spawns as a task and promotes to
  background instead of dying at the wait; `run_task` + `manage_task`
  (list/status/output/send_input/kill) drive long/interactive work so
  a tunnel disconnect never loses it. `send_input` content and
  `execute` code are never written to history (length/hash only).

## Tools (28)

`system_status`, `list_projects`, `get_project_context`,
`workspace_context`, `list_skills`, `code_outline`, `run_command`,
`run_task`, `manage_task`, `read_file`, `edit_file`, `undo_edit`,
`write_file`, `list_dir`, `glob`, `grep`, `upload_begin`,
`upload_chunk`, `upload_status`, `upload_complete`, `upload_abort`,
`batch_call`, `get_file_link`, `session_memory`, `manage_plan`,
`execute`, `poll_execution`, `cancel_execution`.

Every tool carries MCP annotations (`readOnlyHint`,
`destructiveHint`, `idempotentHint`). Deprecated pre-0.5 names
(`run_background`, `file_link`, `list_jobs`, `get_job_output`,
`kill_job`) still dispatch to their canonical tools for one release
but are absent from `tools/list`; history records the canonical name
plus a `deprecated alias:` detail. Downstream MCP proxy tools
(`mcp__<server>__<tool>`) join the list per cwd as before.

## Tasks, memory, plan, outline

- `run_task {command, cwd?, timeout_secs?, idempotency_key?}` starts
  a background task; `manage_task {action: list|status|wait|output|
  send_input|kill, task_id|job_id}` drives it. For required work,
  call `manage_task {action:"wait", task_id}` immediately after
  `run_task`; `wait` blocks until terminal status
  (`done|failed|killed|interrupted`) or its wait timeout. Never
  report required work as complete while the task is still running. `send_input` writes
  to the task's stdin (≤64 KB, `close_stdin` for EOF) — interactive
  CLIs work. Responses carry both `task_id` and `job_id` for one
  release. `run_command` with `wait_ms_before_async` (or
  `is_daemon`) spawns through the same task manager: finished in the
  wait → normal output with `promoted:false`; still running →
  `{task_id, status:"running", promoted:true, output_so_far}`;
  `timeout_secs` remains the hard deadline that kills the tree.
- `workspace_context` / `list_skills`: live root + inlined
  `AGENTS.md`/`CLAUDE.md` (16 KB each) + skill index, JSON ≤56 KB —
  for clients that cache `initialize` instructions (which also carry
  the default project's instructions + skill index, ≤8 KB).
- `code_outline {path, max_depth?, max_files?, include_private?}`:
  deterministic line/regex symbol outline (Rust/TS/JS/Python/Go/
  C/C++/Java/Kotlin/C#/Swift/Ruby/PHP/Shell/Markdown), output ≤48 KB.
- `session_memory` + `manage_plan`: per-client scope (OAuth client
  or API key), 2 h idle TTL. Memory caps 64 keys / 256 KB entry /
  2 MB scope; plan ≤25 steps + 25 findings and is shown live on the
  Dashboard so the owner can see what the agent is doing.

## execute (Code Mode, Rhai)

`execute {code, wait_ms_before_async?}` runs a **Rhai** script
in-process (chosen over Boa/deno_core: pure Rust, no V8, sandbox by
construction — `no_module`/`no_time`, no import/fs/network/clock
outside `tools.*`; new dependency: `rhai` 1.27):

```rhai
let r = tools.read_file(#{path: "src/lib.rs"});
let both = tools.gather([
    #{tool: "grep", arguments: #{query: "TODO"}},
    #{tool: "list_dir", arguments: #{path: "src"}},
]);                       // ≤8 parallel, [{ok,result|error}] in order
mem.set("seen", r.content.len);   // shares session_memory
log("done");
#{files: both.len}        // final expression = result
```

Every `tools.*` call passes the **same** allowed-roots guard,
permission classifier and UI approval as a normal call — Code Mode
cannot bypass approvals. Caps: 64 tool calls, 120 s, 6 concurrent
executions, gather ≤8 (same-file writes serialize), log/result/error
8/24/4 KB. `poll_execution` / `cancel_execution` by execution id,
scoped to the calling principal.

## Projects, cwd and the MCP proxy

Projects are managed on the **Projects** page: registering a folder makes it an
allowed root (so project management replaces hand-editing the roots list),
removing it revokes that grant, and only a project marked trusted may run MCP
servers declared in its `.agents/mcp.json`. `list_projects` (MCP tool) and
`GET /projects` (same bearer auth) return **only registered projects** — no
subfolder discovery — with git branch, `AGENTS.md` / MCP-config markers and MCP
server names (never env values).

`tools/list` and `tools/call` accept a `params.cwd` extension
(project id, name or path): relative file paths and commands resolve
in that project, `batch_call` items inherit it (per-item `cwd`
overrides), and an invalid cwd is an error rather than a fallback.
With a cwd, `tools/list` also maps tools from MCP server configs —
global `~/.agents/mcp.json` plus the project's `.agents/mcp.json`,
project winning on server-name clash — as `mcp__<server>__<tool>`,
and `tools/call` proxies to the downstream stdio server (spawned
lazily, cached per config hash, killed on config change). Project
servers run only for a trusted project whose `mcp.json` still
matches the hash recorded at trust time; global servers are trusted
by placement. One broken server is reported in `mcp_errors` and
never breaks the list. Proxied tools are blocked in Read-only mode
and need one approval per server per session in Normal mode.
Streamable HTTP servers (`url` + `headers`, `${VAR}` expansion in
header values, `Mcp-Session-Id` replay, JSON or SSE responses) are
proxied the same way, over a direct connection that ignores proxy
environment variables; legacy SSE (`"type":"sse"`) is reported as
unsupported in `mcp_errors`.

`get_project_context` returns, in one read-only call for a cwd:
instruction files merged global (`~/.agents/AGENTS.md`) → project
(`AGENTS.md`/`CLAUDE.md`) → nested folders down to the cwd,
skill/agent/command metadata from `.agents/` (name/description/path,
project overriding global; bodies are read on demand), the MCP
servers visible there, and the environment.

## Binary upload

`write_file` is text-only with a 5 MB cap, so MP4s and project zips go
through resumable chunked upload:

1. `upload_begin {path, total_bytes, sha256, chunk_bytes?, overwrite?,
   upload_id?}` — declares the destination (inside allowed roots),
   size (max 4 GiB) and whole-file SHA-256. Chunk size 64 KiB–2 MiB,
   default 1 MiB. `overwrite` defaults to false: an existing
   destination is refused; `overwrite=true` needs UI approval in
   Normal mode. Re-calling begin with the same `upload_id` and the
   same parameters resumes and returns the missing chunk indexes.
2. `upload_chunk {upload_id, index, offset?, data_base64,
   chunk_sha256?}` — chunks may arrive out of order; a duplicate chunk
   with identical bytes is idempotent, conflicting bytes are rejected.
3. `upload_status {upload_id}` — state, received/missing chunks.
4. `upload_complete {upload_id}` — verifies the whole-file SHA-256,
   then atomically moves the temp `.part` file (kept beside the
   destination) into place. A checksum mismatch fails the upload and
   leaves any existing destination untouched. Idempotent once done.
5. `upload_abort {upload_id}` — deletes the temp file.

Upload state persists in `<data dir>/uploads/`, so an upload resumes
after a client or app restart. Read-only mode blocks every upload
mutation. Chunk payloads are never written to the operations history
(only their length).

## File streaming into chat (GET /file)

`get_file_link {path}` (authenticated MCP only) returns a chat-playable
URL on the **same** server/port/hostname — no extra setup, the
Cloudflare ingress line is unchanged:

```
GET /file?path=<relative to an allowed root>&key=<file key>
```

The file key (`ah_…` for new keys; older `mf_…` keys keep working) is separate from the full-control MCP API key,
auto-generated on first run, stored with the same secret backend,
shown/rotated in the UI (Settings → Global Permissions). It only ever reads files
inside allowed roots (guard blocks traversal/symlink escape/system
and credential dirs; directories are never listed). HTTP Range is
supported (206) so video seeks in chat; MIME + inline disposition
are set. Links do not expire — **rotate the file key in the UI to
revoke every old link at once** (MCP key unaffected). Wrong key is a
plain 401. Keys are never written to operations history.

## batch_call

`batch_call {calls:[{tool,arguments}], mode: sequential|parallel,
stop_on_error?}` — max 20 items, 1 MB payload, no nested batches.
Every item passes the same guard/classifier as a solo call;
sensitive items share **one** approval for the whole batch. Results
are per item (ok/result or error); one failure does not lose the
others unless `stop_on_error` in sequential mode. History records
one batch entry with per-item detail in its stored output.

## edit_file / undo_edit

`edit_file {path, old_string, new_string, replace_all?,
expected_sha256?, dry_run?}` edits **one file per call** by exact
string replacement: `old_string` must occur exactly once unless
`replace_all` (0 → `not_found`, >1 → `not_unique` with line
numbers; never silently picks the first). Many files = many calls
or one `batch_call`. No `multi_edit`, no `apply_patch`. CRLF/BOM are
preserved, writes are atomic (temp + rename), text UTF-8 only
(≤10 MB file, ≤256 KB strings). `read_file` has `offset`/`limit`
(1-based lines) and returns `sha256`/`total_lines`/`line_ending`; pass
the hash as `expected_sha256` to refuse stale edits. Each edit
snapshots the previous content; `undo_edit {edit_id}` restores it
(refusing if the file changed again since).

## Operations history

Master–detail UI with backend pagination (default 20/page, selectable
10/20/50/100): list rows are light (no output), search/filter run
backend-side over the whole history, detail + stored output
(stdout/stderr/exit code, tool result, or error; secrets redacted,
16 KB head+tail cap) load lazily by id on click. Timestamps are shown in
the machine's local timezone. The Tasks and Tool History lists poll every
3 s while visible, so new records appear without a manual refresh.

## OAuth clients (Gemini / ChatGPT / Grok)

`oauth.rs` is an OAuth 2.1 authorization server: discovery
(`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`
and their `/mcp` variants, plus `openid-configuration`), Dynamic Client
Registration (RFC 7591) at `/register`, authorization code + PKCE S256 at
`/authorize`, and `/token` with rotating refresh tokens. Authorization
responses carry the RFC 9207 `iss` parameter.

Built-in redirect allowlist:

| Client | Redirect |
|---|---|
| Gemini | `oauth-redirect{,-sandbox,-test}.googleusercontent.com` on `/r/` or `/a/` |
| ChatGPT | `chatgpt.com/connector_platform_oauth_redirect` and `chatgpt.com/connector/oauth/{id}` |
| Grok | `grok.com/connectors-oauth-exchange-code` (either slash form) |

Owner-approved origins (Settings-free, on **Connections → AI clients**) widen this
list for clients that are not built in. Entries live in `config.json` as
`oauth_extra_redirect_origins` and take one of three forms:

- `host` — any path on that exact host over https;
- `host/path-prefix` — that path or anything under it;
- `localhost:PORT` / `127.0.0.1:PORT` / `[::1]:PORT` — loopback over http,
  for local development only.

Matching is strict: https (except loopback), exact host (no suffix or wildcard
matching, so `grok.com.evil.com` and `evil-grok.com` never qualify), and no
userinfo, query or fragment. Every blocked registration is recorded in RAM
(host+path, all offending URIs of the request, 20 entries, 1 h TTL) and shown as
**Blocked connection attempts**, where the owner can allow the exact origin or
the whole host with one click. Allowing an origin only decides where a code may
be delivered — the 6-digit pairing approval is still required for every client.

## Tunnel model

One device agent per machine. Multiple devices means multiple machines/VMs
sharing **one** Cloudflare Tunnel to save cost.

- Exactly **one machine is the gateway**: tunnel mode `Gateway`, it runs
  cloudflared with the token, binds `127.0.0.1`.
- Every other machine: tunnel mode `Behind shared tunnel`. It does **not**
  run cloudflared and needs no token. It binds its **LAN IP** so the gateway
  can reach it, and on the gateway tunnel's ingress each device hostname
  routes to that machine: `gpu-vm-2.example.com -> http://192.168.100.137:8765`.
  The Connections tab shows this ingress line copy-ready and detects the
  machine's LAN IP. The gateway must be able to reach those LAN IPs (same
  LAN / Hyper-V virtual network, or Tailscale/VPN across networks).
- **Never run the same token on multiple machines**: Cloudflare treats them
  as replicas of one tunnel and load-balances requests to the wrong machine.
- Binding beyond localhost: the UI warns clearly. Set **Windows Firewall**
  to allow only the gateway machine's IP to that port. API-key auth is
  mandatory in both modes; avoid `0.0.0.0` unless truly needed.
- Test-connection/status are mode-aware: behind-mode reports server
  listening + bind address + expected ingress instead of a tunnel process.

## Build and release

Prerequisites on Windows: Rust (stable, MSVC), Node 20+, WebView2
(preinstalled on Windows 11).

```powershell
npm ci                                  # UI dependencies
npm run dev:ui                          # Vite dev server on 127.0.0.1:1420
npm run build:ui                        # tsc + vite build into ui-build/
cargo test -p agent-hands-core          # core tests
cargo check -p agent-hands              # Tauri app compiles
npm run dev:app                         # cargo tauri dev
npm run build:app                       # cargo tauri build -> NSIS installer
```

The Tauri config uses `ui-build/` as `frontendDist` and runs `npm run build:ui`
as `beforeBuildCommand`, so a release build always ships the current React UI.
`dist/` is the legacy pre-React UI and is not part of the build.

`.github/workflows/release.yml` runs on tags `v*` and manual dispatch: one
Windows job (tauri-action) publishing a non-draft GitHub Release with the NSIS
`.exe`. The workflow fails if the tag does not match the version in
`src-tauri/tauri.conf.json`. `.github/workflows/ci.yml` is a cache warmer on
`main` only — it is not a test gate.

To release, keep the version in sync across `src-tauri/tauri.conf.json`,
`crates/agent-hands-core/Cargo.toml`, `src-tauri/Cargo.toml`, `package.json`,
`package-lock.json`, `Cargo.lock` and the UI version strings, commit, then:

```bash
git tag vX.Y.Z && git push origin main vX.Y.Z
```

## cloudflared auto-download

**Gateway mode only** — a behind-shared-tunnel machine never downloads and never
runs cloudflared.

- Resolution order: user-managed copy next to the app exe, then the
  app-managed copy in `<data dir>\bin\cloudflared.exe`
  (`%LOCALAPPDATA%\agent-hands-data\bin\` on Windows) **only if it still
  matches the verified-install sidecar** (`cloudflared.exe.sha256`) and
  the pinned hash, then PATH (user-managed). An untrusted app-managed
  copy is never run; it is replaced by a verified download.
- If none is found when the tunnel starts (app start / token saved /
  connection saved in Gateway mode), the app auto-downloads the pinned
  official release **cloudflared 2026.12.2** from
  `github.com/cloudflare/cloudflared/releases`, showing live progress
  on Dashboard / Connections / Diagnostics. Manual **Download cloudflared /
  Retry / Update** buttons are in the same places; concurrent downloads
  are rejected.
- Every asset's SHA-256 is verified before install/run. Hash source:
  the `digest` field of each asset in the official GitHub release
  `2026.12.2`, read via `gh api` on 2026-12-19 and cross-checked by
  downloading the windows-amd64 / linux-amd64 / linux-arm64 assets and
  hashing them locally (exact match). Pinned assets: windows-amd64
  (56,006,800 B), linux-amd64 (40,733,367 B), linux-arm64
  (38,129,246 B), darwin-amd64/arm64 `.tgz`. No official windows-arm64
  asset exists in the pinned release — that platform reports
  "unsupported, install manually" plainly.
- Download streams to a `.part` file, checksum mismatch deletes it and
  surfaces a clear error (never executed), then atomic rename into
  place, `--version` verification, sidecar written. Network/HTTP
  errors surface in the UI with the reason and a retry button.

## Rename migration

Renames must not lose the running install's settings, keys, token,
tunnel config, history or jobs:

- **Data dir**: new `%LOCALAPPDATA%\agent-hands-data`. On first
  start, if it has no `config.json`, config/history/jobs/uploads/
  edits/oauth are copied (never moved/deleted) from the newest
  legacy dir that has one: `muse-device-agent-data` (v0.2–v0.4) →
  `muse-agent-data` (v0.1.5) → `muse-agent` (pre-v0.1.5).
  `AGENT_HANDS_DATA_DIR` overrides; `MUSE_DEVICE_AGENT_DATA_DIR` and
  `MUSE_AGENT_DATA_DIR` are still honored.
- **Secrets**: Credential Manager service `agent-hands`; load falls
  back to `muse-device-agent`, then `muse-agent`, and re-saves under
  the new name. Deleting a token removes all three so it cannot
  resurrect through the fallback.
- **Keys**: API key and file key values are unchanged; new file keys
  get the `ah_` prefix and verification does not depend on prefix,
  so existing `/file` links keep working until rotated.
- **Workspace / device name**: existing workspace folders and the
  configured device name are kept; fresh installs default to
  `~/agent-hands-workspace` and `agent-hands-1`.
- **Tauri identifier** stays `com.muse.agent` so the renamed build
  upgrades the installed app in place (no second autostart /
  single-instance identity).
- **Tool names**: old names dispatch as hidden aliases for one
  release (see Tools).

## UI design language

The React UI in `ui/` follows a dark-first "graphite operations workspace"
language, adapted from orca.dev's token set, with a matching light theme:

- Surfaces: `#08090A` canvas, `#0E0F11` / `#141517` / `#1A1B1E` layered
  panels; hairline borders `rgba(255,255,255,.08)`.
- Accent: sky `#38BDF8` for focus, links and selection; semantic
  `#34D399` / `#FCD34D` / `#FB7185` for status only.
- Radius 12 px panels, 8 px controls; Inter for UI, JetBrains Mono for code.
- Type scale: page title 26 px, panel title 14.5 px, body 13–14 px, table 12.5 px,
  labels 12 px — avoid going smaller for information that matters.
- Status is a coloured pill with a text label, never colour alone.
- Theme preference persists in `localStorage`; the light theme mirrors the same
  tokens.
- Keep the visual language in `ui/src/styles.css` as the single source of truth;
  do not scatter one-off inline colours.

## Verification status and known gaps

Real and tested on the Linux dev VM: MCP server + API-key/OAuth auth + rate
limiting, all 28 tools, allowed-roots guard, dangerous classifier, permission
modes, approval queue with timeout-deny, background tasks with JSONL
persistence/idempotency/stdin/interrupted marking, history with redaction, pause
switch, tunnel supervisor logic, cloudflared auto-download (pinned + SHA-256 +
sidecar trust + real official download), UI build, Tauri shell compile.

Windows releases have shipped since v0.5.0 and install over the previous version;
the items below are the ones that were never exercised end-to-end and are worth
re-checking on a real Windows install:

- Windows Credential Manager secret storage (keyring crate, `cfg(windows)`);
  Linux uses the DEV-ONLY 0600 file fallback.
- The cloudflared Windows download/execute path and the supervisor against a real
  tunnel token.
- NSIS in-place upgrade, plus autostart/tray/single-instance after a rename.
- Public-hostname test-connection (ureq/rustls) against a real tunnel.
- The real Gemini/ChatGPT/Grok DCR flows through the Cloudflare Tunnel and the
  production hostname binding. The OAuth server itself is covered by unit and
  integration tests over localhost HTTP (DCR, authorize, PKCE token, refresh
  rotation/reuse, revoke, tools/list via OAuth, Grok's callback).
- Disk-free/RAM diagnostics on Windows use GetDiskFreeSpaceExW /
  GlobalMemoryStatusEx. GPU: nvidia-smi permission-denied in a passthrough VM is
  distinguished from no-GPU and falls back to the registry display-adapter name.
  Diagnostics and spawned commands use a refreshed PATH (registry Machine+User +
  fnm/nvm/volta/scoop locations) because the autostarted agent's process PATH is a
  stale logon snapshot; on top of that the agent harvests the full environment
  from PowerShell WITH profile at startup and on demand via the `refresh_env`
  Tauri command (not currently wired to a button in the React UI; Diagnostics
  shows the environment source in use).
- Approval popup is in-app (Dashboard / Settings → Global Permissions + pending
  list), not a Windows toast notification.
