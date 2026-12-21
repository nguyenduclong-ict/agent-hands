# agent-hands

**Give your AI agent hands on this machine.**

agent-hands is a small desktop app that lets an AI assistant — Gemini, ChatGPT,
Grok, or any MCP client — work inside the folders you choose: read and edit
files, run commands, start long background jobs. You stay in control with
permission modes and one-tap approvals, and it is reachable from the web through
your own Cloudflare Tunnel.

---

## What you get

| Capability | What it does |
|---|---|
| **Files** | Read, search, edit, undo, write — only inside the folders you allow |
| **Commands** | Run commands and long background tasks, follow their output, send input, stop them |
| **Projects** | Register folders, pick a default, trust a project's MCP servers |
| **Big files** | Resumable chunked upload, plus chat-playable links for video |
| **Safety** | Permission modes, approval prompts, hard-blocked system/credential paths, pause switch |
| **History** | Every tool call recorded with redacted arguments and output |

---

## How it works

```
   Gemini / ChatGPT / Grok / any MCP client
                    │
                    │  https://your-hostname/mcp   (OAuth or API key)
                    ▼
        Cloudflare Tunnel  ──►  agent-hands on this machine
                    │
                    ▼
        only the folders you allowed
```

Nothing is exposed directly: the server listens on `127.0.0.1` and only the
tunnel can reach it. Every tool call is checked against your permission mode and
allowed folders before it runs.

---

## Install (Windows)

1. Open the [Releases page](https://github.com/nguyenduclong-ict/agent-hands/releases)
   and download the latest `agent-hands_x.y.z_x64-setup.exe`.
2. Run it. **Install over the existing version** — do not uninstall first, so
   your settings, keys, history and tunnel stay in place.
3. Open the app. It creates an API key and a workspace folder automatically.

On the gateway machine, cloudflared is downloaded and checksum-verified by the
app on first tunnel start (~56 MB) — you do not need to install it yourself.

---

## Connect your AI

In the app: **Connections → AI clients**, copy the MCP URL
(`https://<your-hostname>/mcp`).

| Client | Where | What to enter |
|---|---|---|
| **Gemini** | Add a custom connector | The MCP URL. Leave Client ID / Secret **empty** |
| **ChatGPT** | `chatgpt.com/plugins` → Add custom MCP server | The MCP URL, choose **OAuth**, leave credentials **empty** |
| **Grok** | `grok.com/connectors` → New Connector → Custom | The MCP URL, leave credentials **empty** |
| **Other MCP clients** | Your client's MCP settings | The MCP URL + `Authorization: Bearer <api-key>` (copy-ready JSON is in the same tab) |

Then finish the connection:

1. The app shows a **6-digit pairing code** under *Pending pairings* — type it
   into the page your AI opened. Codes last 5 minutes, work once, and are
   cancelled after 5 wrong tries.
2. Pick a **default project** (Projects page): clients that do not send a working
   folder start there.

**If a client is refused** — its callback address is not recognised — it appears
under *Blocked connection attempts* with an **Allow this origin** button. Allow
it once and retry in the client; no restart or reinstall needed.

> One connector per hostname: Google binds connectors by hostname, so use a
> separate hostname per machine.

---

## The app at a glance

| Screen | What it is for |
|---|---|
| **Dashboard** | Health, activity charts, pending approvals. Pause/Resume the agent, start/stop the tunnel, test the connection |
| **Connections** | Device name, port, hostname, tunnel settings, and everything about AI clients |
| **Projects** | Register folders, set the default, trust a project's MCP config, per-project permissions |
| **Tasks** | Background jobs: status, output, stop a running task |
| **Tool History** | Search every recorded call and open its full detail |
| **Settings** | Launch at sign-in, global permission mode, approvals, file-link key, diagnostics |

Lists refresh themselves — there is no Refresh button to press.

---

## Staying in control

**Permission modes** (Settings → Global Permissions) set the ceiling for
everything:

| Mode | What the agent may do |
|---|---|
| **Read-only** | Read and search only. No writes, no commands |
| **Normal** *(default)* | Ordinary work inside your folders; risky actions wait for your approval |
| **Full** | Everything allowed — file access is still limited to your folders |

Other safeguards, always on:

- **Approvals** — risky operations pause until you approve them in the app.
  They are denied automatically after the timeout (10–900 s, configurable).
- **Allowed folders** — every file path and command working directory must be
  inside a registered folder. `~/.agents` (shared skills, commands, MCP config)
  is always included.
- **Always blocked** — `.ssh`, `.aws`, `.gnupg`, credential stores and the
  Windows system directories, even in Full mode.
- **Pause** — the Dashboard switch stops all tool calls immediately.
- **Secrets** — the API key, file key and Cloudflare token live in Windows
  Credential Manager, never in a config file, and are never written to history.
- **Revoke anytime** — remove an AI client in Connections; rotating the file key
  invalidates every previously shared file link at once.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| Client says the connection failed / a blank window opens | Check *Blocked connection attempts* in Connections → AI clients and allow the origin, then retry |
| `401` right after connecting Gemini | You already have a connector on that hostname — use a different hostname |
| Tunnel shows stopped | Dashboard → **Start tunnel**, then **Test connection** |
| Test connection fails | The result names the failing layer: local server, tunnel, DNS, auth or routing |
| Commands cannot find a tool (ffmpeg, node…) | Restart the app so it re-reads your PowerShell environment; Settings → Diagnostics shows the environment source in use |
| Second machine unreachable | That machine runs in *Behind shared tunnel* mode: bind its LAN IP, add the ingress line shown in Connections, and allow it through Windows Firewall |

---

## Your data

- Settings, history and jobs: `%LOCALAPPDATA%\agent-hands-data`
- Secrets: Windows Credential Manager (service `agent-hands`)
- Upgrading or uninstalling never deletes your settings folder.

---

## Developers

Build, architecture, security model, the 28 tools, OAuth details, tunnel model
and the honest verification list live in
**[docs/ENGINEERING.md](docs/ENGINEERING.md)**.

```powershell
npm ci                        # UI dependencies
npm run build:ui              # build the React UI into ui-build/
cargo test -p agent-hands-core
npm run dev:app               # run the desktop app
npm run build:app             # NSIS installer
```

Releases are built by GitHub Actions from a version tag — see
[the release process](docs/ENGINEERING.md#build-and-release).
