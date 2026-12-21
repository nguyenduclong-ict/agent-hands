# agent-hands v0.5

**Local MCP hands for AI agents** (Gemini web, ChatGPT, Muse, Emi, …): a resident
desktop app that gives an AI agent hands on this machine — files,
commands, background tasks and Code Mode inside allowed project
folders, gated by permission modes and UI approvals, reachable
through a Cloudflare Tunnel. Boss approved `SPEC.md` on 2026-12-19.
Renamed **muse-agent → muse-device-agent** on 2026-12-20 (v0.2),
then **muse-device-agent → agent-hands** on 2026-12-21 (v0.5)
together with OAuth for Gemini web + ChatGPT, 28 tools and `execute` Code
Mode; settings, secrets, history and jobs migrate automatically
(see "Rename migration" below).

Repo: https://github.com/nguyenduclong-ict/muse-agent (private; the
GitHub repo rename to agent-hands is a separate boss-approved step
after this release is reviewed — GitHub redirects the old URL).
Windows installer releases are built by CD — see "Release process".

## What it is

A Rust + Tauri 2 desktop app with a small admin UI. Inside it runs an
MCP server (axum + tokio, Streamable HTTP) bound to **127.0.0.1 only**
by default, exposed through a Cloudflare Tunnel. Two auth paths run
side by side:

- **OAuth 2.1** (discovery + Dynamic Client Registration + PKCE +
  RFC 9207 `iss`) for Gemini web custom connectors and ChatGPT
  plugins — no API key to paste.
- **Bearer API key** for ordinary MCP clients (Emi's connector).

Defaults: permission mode **Normal**, **one agent per machine,
multiple machines sharing one tunnel via a gateway**, private repo
with tag-triggered CD releases.

## Connect Gemini web / ChatGPT / Grok

1. In the app, tab **Kết nối → Gemini web / ChatGPT (OAuth)**: copy the MCP URL
   (`https://<hostname>/mcp`). There is no owner password: each
   connect request shows a fresh 6-digit pairing code in the app.
2. In Gemini, add a custom connector with that URL and **leave
   Client ID / Client Secret empty** — Gemini registers itself via
   DCR (RFC 7591), then redirects to this app's `/authorize` page.
   In ChatGPT, go to **chatgpt.com/plugins → Add custom MCP
   server**, paste the same URL, choose **OAuth** and leave the
   client credentials empty — ChatGPT registers via DCR too and
   uses its stable redirect URI (this server returns the RFC 9207
   `iss` parameter ChatGPT requires for it).
   In Grok, go to **grok.com/connectors → New Connector → Custom**,
   paste the same URL and leave the credentials empty: Grok registers
   via DCR and exchanges the code at `grok.com/connectors-oauth-exchange-code/`
   (built in since v0.6.4). Grok needs a publicly reachable URL, so the
   Cloudflare tunnel must be running; a stable named hostname avoids the
   docs' "remove and re-add the connector" step after a tunnel restart.
3. The app's tab **Kết nối → Yêu cầu kết nối đang chờ** now shows a
   6-digit pairing code for that request (5-minute, single-use,
   cancelled after 5 wrong entries); type it into the authorize
   page. The client receives an access token (1 h) + rotating
   refresh token; revoke a client any time in tab Kết nối.
4. Pick a **default project** in the same tab: these clients send
   no cwd, so cwd-less calls land in that project.
5. One connector per hostname: Google binds connectors by hostname,
   and a second connector on the same host can cause 401s. Use a
   distinct hostname per machine/connector.
6. If a client is refused with `invalid_redirect_uri`, the app lists it
   under **Kết nối → AI clients → Blocked connection attempts**. Approve
   the origin (or the whole host) once and retry in the client — no
   rebuild or restart needed. Owner-added origins are stored in
   `config.json` (`oauth_extra_redirect_origins`).

Ordinary MCP clients keep using `Authorization: Bearer <api-key>`
(tab MCP has copy-ready JSON).

## Architecture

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
dist/index.html  vanilla HTML/JS UI, no frontend build step; mock state when
                 the Tauri API is absent (used for screenshots)
screenshots/     UI screenshots for boss review (mock data, clearly labelled MOCK)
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
- OAuth: DCR only accepts Google redirect hosts
  (`oauth-redirect{,-sandbox,-test}.googleusercontent.com`, `/r/` or
  `/a/` paths), PKCE S256 is mandatory, codes are single-use (burned
  on presentation), refresh tokens rotate and reuse revokes the whole
  token family. Only SHA-256 hashes of secrets/codes/tokens are
  stored (`oauth.json`, atomic write, 0600); pairing codes are
  RAM-only and never persisted.
- API key + Cloudflare token: Windows Credential Manager on Windows;
  on Linux dev a `secrets.dev.json` with 0600 permissions, labelled DEV-ONLY
  in the UI. Secrets are never logged; history args are redacted.
- Allowed roots confine every file tool and command cwd. Path traversal,
  symlink escapes, `.ssh`/`.aws`/`.gnupg`, `Windows\System32` and credential
  stores are always blocked, even in Full mode.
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

### Tasks, memory, plan, outline

- `run_task {command, cwd?, timeout_secs?, idempotency_key?}` starts
  a background task; `manage_task {action: list|status|output|
  send_input|kill, task_id|job_id}` drives it. `send_input` writes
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

### execute (Code Mode, Rhai)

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

### Projects

Registered project folders are managed in tab **Cài đặt** (Settings),
which replaced the old allowed-roots textarea: adding a project grants
access to its folder, removing it revokes that grant, and only a
project marked trusted may run MCP servers declared in its
`.agents/mcp.json`. `list_projects` (MCP tool) and `GET /projects`
(same bearer auth) return registered projects plus folders discovered
one level inside the allowed roots, with git branch, `AGENTS.md` /
MCP-config markers and MCP server names (never env values).

### cwd + MCP proxy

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

### Binary upload (push files from Emi's VM into local-vm)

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
(only their length). Emi's client pushes with:

```bash
python3 ~/workspace/custom-connectors/custom.muse-device-agent/bin/client.py \
  push-file --file video.mp4 --dest "projects/video.mp4" [--overwrite]
```

The client derives a deterministic `upload_id` from destination, size
and SHA-256, so re-running the same push resumes where it stopped.

### File streaming into chat (GET /file)

`get_file_link {path}` (authenticated MCP only) returns a chat-playable
URL on the **same** server/port/hostname — no extra setup, the
Cloudflare ingress line is unchanged:

```
GET /file?path=<relative to an allowed root>&key=<file key>
```

The file key (`ah_…` for new keys; older `mf_…` keys keep working) is separate from the full-control MCP API key,
auto-generated on first run, stored with the same secret backend,
shown/rotated in the UI (Kết nối tab). It only ever reads files
inside allowed roots (guard blocks traversal/symlink escape/system
and credential dirs; directories are never listed). HTTP Range is
supported (206) so video seeks in chat; MIME + inline disposition
are set. Links do not expire — **rotate the file key in the UI to
revoke every old link at once** (MCP key unaffected). Wrong key is a
plain 401. Keys are never written to operations history.

### batch_call

`batch_call {calls:[{tool,arguments}], mode: sequential|parallel,
stop_on_error?}` — max 20 items, 1 MB payload, no nested batches.
Every item passes the same guard/classifier as a solo call;
sensitive items share **one** approval for the whole batch. Results
are per item (ok/result or error); one failure does not lose the
others unless `stop_on_error` in sequential mode. History records
one batch entry with per-item detail in its stored output.

### edit_file / undo_edit (Claude Code mechanism only)

`edit_file {path, old_string, new_string, replace_all?,
expected_sha256?, dry_run?}` edits **one file per call** by exact
string replacement: `old_string` must occur exactly once unless
`replace_all` (0 → `not_found`, >1 → `not_unique` with line
numbers; never silently picks the first). Many files = many calls
or one `batch_call`. No `multi_edit`, no `apply_patch` (boss
decision 2026-12-20). CRLF/BOM are preserved, writes are atomic
(temp + rename), text UTF-8 only (≤10 MB file, ≤256 KB strings).
`read_file` gained `offset`/`limit` (1-based lines) and returns
`sha256`/`total_lines`/`line_ending`; pass the hash as
`expected_sha256` to refuse stale edits. Each edit snapshots the
previous content; `undo_edit {edit_id}` restores it (refusing if
the file changed again since).

### Operations history

Master–detail UI with backend pagination (default 50/page): list
rows are light (no output), search/filter run backend-side over the
whole history, detail + stored output (stdout/stderr/exit code,
tool result, or error; secrets redacted, 16 KB head+tail cap) load
lazily by id on click.

## Tunnel model (important) — one device agent per machine, shared tunnel via gateway

Boss decision 2026-12-19: **one device agent per machine**. Multiple devices means
multiple machines/VMs sharing **one** Cloudflare Tunnel to save cost.

- Exactly **one machine is the gateway**: tunnel mode `Gateway`, it runs
  cloudflared with the token, binds `127.0.0.1`.
- Every other machine: tunnel mode `Behind shared tunnel`. It does **not**
  run cloudflared and needs no token. It binds its **LAN IP** so the gateway
  can reach it, and on the gateway tunnel's ingress each device hostname
  routes to that machine: `gpu-vm-2.example.com -> http://192.168.100.137:8765`.
  The Connection tab shows this ingress line copy-ready and detects the
  machine's LAN IP. The gateway must be able to reach those LAN IPs (same
  LAN / Hyper-V virtual network, or Tailscale/VPN across networks).
- **Never run the same token on multiple machines**: Cloudflare treats them
  as replicas of one tunnel and load-balances requests to the wrong machine.
- Binding beyond localhost: the UI warns clearly. Set **Windows Firewall**
  to allow only the gateway machine's IP to that port. API-key auth is
  mandatory in both modes; avoid `0.0.0.0` unless truly needed.
- Test-connection/status are mode-aware: behind-mode reports server
  listening + bind address + expected ingress instead of a tunnel process.

## Build / run

Prerequisites on Windows: Rust (stable, MSVC), WebView2 (preinstalled on
Windows 11), Tauri CLI (`cargo install tauri-cli --version "^2"`).

```powershell
cd C:\Users\ADMIN\Desktop\Code\agent-hands
cargo test -p agent-hands-core          # core tests
cargo tauri dev                        # run the app in dev mode
cargo tauri build                      # NSIS installer in target\release\bundle\nsis\
```

On Linux dev (Emi's VM): `export PATH="$HOME/.cargo/bin:$PATH"`,
`CARGO_BUILD_JOBS=2 cargo test -p agent-hands-core`,
`CARGO_BUILD_JOBS=2 cargo check -p agent-hands`.

### cloudflared auto-download

Implemented 2026-12-19 (boss order). **Gateway mode only** — a
behind-shared-tunnel machine never downloads and never runs cloudflared.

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
  on Dashboard / Kết nối / Chẩn đoán. Manual **Tải cloudflared /
  Thử tải lại / Tải lại-Cập nhật** buttons are in the same places;
  concurrent downloads are rejected.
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
- Verified end-to-end on Emi's Linux VM 2026-12-19: real download of
  the linux-amd64 asset through the app's own download path,
  40,733,367 bytes, SHA-256 verified, `cloudflared version 2026.12.2`
  runs (ignored test `real_download_official_release`). The Windows
  binary download/execution path is **not yet run on Windows**.

## First-run checklist for boss

1. Install/run agent-hands on the VM; it creates an API key automatically and
   a default allowed root `~\agent-hands-workspace` (existing `~\muse-device-agent-workspace` / `~\muse-agent-workspace` stay the default).
2. Tab **Kết nối**: set device name, local port (default 8765), public
   hostname, and tunnel mode. Gateway machine: bind `127.0.0.1`, paste the
   Cloudflare Tunnel token (goes straight into Credential Manager, never
   through chat). On first tunnel start the app auto-downloads the pinned
   cloudflared (~56 MB on Windows, SHA-256 verified) with progress on the
   Dashboard; no manual cloudflared install is needed. Behind-shared-tunnel machine: bind its LAN IP (UI detects
   it), no token; set Windows Firewall to allow only the gateway IP.
3. In Cloudflare (on the gateway tunnel), add each device's Public Hostname
   ingress exactly as the copyable line in tab **Kết nối** shows
   (`<hostname> -> http://<lan-ip>:<port>`; gateway itself:
   `http://localhost:<port>`).
4. Tab **Cài đặt**: confirm Normal mode and register your project folders.
5. Enable autostart in tab **Kết nối**.
6. Dashboard → **Test kết nối**: local health, local tools/list, and public
   hostname tools/list must all pass; failures name the layer
   (local / tunnel / DNS / auth / routing).
7. Give Emi the endpoint + API key via the secure vault flow (MCP parameters
   tab has copy buttons); Emi verifies with a harmless `system_status` call.

## UI design note (anti-slop rules, boss 2026-12-19)

Plain Windows utility, like Windows Settings / Tailscale / Syncthing
admin. Keep future UI work inside these rules:

- Light neutral background (white / #f7f7f5), dark text, Segoe UI
  system stack, 13-14 px. Single light theme.
- Left sidebar plain-text nav; content sections separated by 1 px
  rules and whitespace. Status/history/jobs/diagnostics as tables or
  definition rows — no nested cards.
- Border radius 4-6 px max; no gradients, glow, or drop shadows; one
  functional accent color for primary buttons/links only.
- Status is a small colored dot + plain text, never pill badges.
  Danger styling only on truly destructive actions.
- No all-caps eyebrow labels, decorative badges, emoji icons, or
  marketing copy. Labels short and literal (Vietnamese).
- Buttons plain rectangular; inputs plain 1 px border; forms aligned
  consistently. Dense but readable.

## Rename migration (… → agent-hands, v0.5)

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
- **Connector**: Emi's connector/credential ids are updated in a
  separate step after boss reviews this release; hostname/tunnel are
  unchanged, so the tunnel keeps working across the rename.

Suggested transition order (boss decides each step): review PR +
screenshots → merge → rename GitHub repo → tag/release v0.5.0 →
install over the running app and verify settings/tunnel/Gemini →
update connector. Do not uninstall the old app first; install over
it so migration sources stay intact.

## Release process (CD)

`.github/workflows/release.yml` runs **only** on tags `v*` and manual
dispatch (no CI on push/PR — boss's standing rule; local tests are
recorded instead). Jobs: only the Windows build (check+test removed 2026-12-20; they used
to run check+test on ubuntu in parallel): Windows NSIS build via
tauri-apps/tauri-action publishing a non-draft GitHub Release with the
`.exe` attached. The workflow fails if the tag does not match the
version in `src-tauri/tauri.conf.json`.

To release: bump the version in `src-tauri/tauri.conf.json`,
`crates/agent-hands-core/Cargo.toml`, `src-tauri/Cargo.toml` and
`package.json` (keep them in sync), commit, then tag and push:

```bash
git tag vX.Y.Z && git push origin main vX.Y.Z
```

CD does the rest; the installer appears on the repo's Releases page.

## Real vs stubbed / untested (honest list)

Real and tested on Emi's Linux VM (see test results in the build report):
MCP server + API-key/OAuth auth + rate limiting, all 28 tools, allowed-roots guard,
dangerous classifier, permission modes, approval queue with timeout-deny,
background tasks with JSONL persistence/idempotency/stdin/interrupted marking,
history with redaction, pause switch, tunnel supervisor logic, cloudflared
auto-download (pinned + SHA-256 + sidecar trust + real official download),
UI (mock-state screenshots), Tauri shell compile (Linux).

Not yet verified / not done:

- **Windows runtime: first run was v0.1.1 in GPU-VM-1 (2026-12-19).** It
  surfaced bugs, fixed in v0.1.2/v0.1.3 but not yet retested on Windows:
  (1) the cloudflared download button did nothing — two stacked causes:
  sync Tauri commands called `tokio::spawn` with no runtime and panicked
  (fixed v0.1.2, runtime-safe spawn helper), and the dynamically rendered
  button used an inline `onclick` attribute, which WebView2 silently
  blocks because Tauri's injected CSP script hashes make 'unsafe-inline'
  ignored (fixed v0.1.3: all dynamic actions use data-action + one
  delegated click listener, guarded by a test; click-verified in headless
  Chromium under a Tauri-style CSP); (2) a terminal window
  flashed every few seconds — diagnostics probes (nvidia-smi,
  cloudflared --version) spawned console children without
  CREATE_NO_WINDOW on every 3s UI refresh; every child spawn now sets
  CREATE_NO_WINDOW and diagnostics are cached for 60s; (3) Stop tunnel
  had no Start button and silently rewrote tunnel_mode to
  behind-shared-tunnel — fixed v0.1.4 with a persisted tunnel_enabled
  flag separate from mode, a Start/Stop toggle button, and gateway
  ingress_line corrected to http://localhost:<port> (was LAN IP, where
  nothing listens in gateway mode). If you pressed Stop on <=v0.1.3,
  re-select Gateway in Connection settings once after upgrading. Tray,
  close-to-tray, single-instance, autostart, `cmd /C` and
  `taskkill /T /F` remain unexercised on Windows.
- **Windows Credential Manager secret storage is untested** (keyring crate,
  cfg(windows)); Linux uses the DEV-ONLY 0600 file fallback.
- **cloudflared auto-download** is implemented and real-download-verified
  on Linux (see above), but the Windows download/execute path and the
  supervisor against a real tunnel/token are not yet run on Windows.
  No real token or API key was created or handled.
- Disk-free and RAM diagnostics on Windows use GetDiskFreeSpaceExW /
  GlobalMemoryStatusEx (v0.1.5, compile-verified by CD; not yet
  Windows-retested). GPU: nvidia-smi permission-denied in a
  passthrough VM is distinguished from no-GPU and falls back to the
  registry display-adapter name (VRAM unavailable without admin; the
  agent does not need elevation). Diagnostics and spawned commands
  use a refreshed PATH (registry Machine+User + fnm/nvm/volta/scoop
  locations) because the autostarted device agent's process PATH is a stale
  logon snapshot. On top of that, the device agent harvests the full
  environment from PowerShell WITH profile at startup and on demand
  (Diagnostics → "Làm mới môi trường"), VS Code style, so commands
  and jobs match boss's interactive PowerShell (fnm/nvm/volta vars
  included). Harvesting runs his own profile scripts, exactly like
  opening PowerShell; if it fails, the registry PATH fallback stays
  active and Diagnostics shows which source is in use.
- **Installer/settings (v0.1.5, renamed v0.2):** data dir is
  `%LOCALAPPDATA%\agent-hands-data`, clear of the NSIS
  currentUser install dir, so uninstall/upgrade cannot wipe settings.
  First start migrates from the legacy dirs (see "Rename migration").
  The v0.2 rename migration and chunked upload are tested on Linux;
  the Windows install-over-upgrade path is **not yet run on Windows**. Settings and
  the Credential Manager secrets now survive uninstall/upgrade. The
  Tauri NSIS wizard still shows its reinstall page on upgrade
  (template behaviour, no config to skip it): choose the keep/
  reinstall option, not uninstall-first.
- Public-hostname test-connection uses ureq/rustls; untested against a real
  tunnel.
- **Gemini web OAuth is implemented and integration-tested over
  localhost HTTP** (DCR, authorize, PKCE token, refresh rotation/
  reuse, revoke, tools/list via OAuth), but the real Gemini DCR flow
  through the Cloudflare Tunnel, whether boss's Gemini account can
  add custom connectors, and the production hostname binding are
  **not yet verified** — that is the first live test after install.
- NSIS in-place upgrade, Windows Credential Manager migration,
  autostart/tray/single-instance after the v0.5 rename: not yet run
  on Windows.
- Approval popup is in-app (Dashboard/Permissions tabs + pending list), not a
  Windows toast notification (v0.2 item per spec).
