# agent-hands — UI Design Specification

**Version:** 0.2 · Approved information architecture\
**Product baseline:** agent-hands v0.5.3\
**Design direction:** Minimal Graphite Operations Workspace\
**Visual direction:** Minimal graphite surfaces with restrained operations-console information hierarchy\
**Theme:** Dark-first\
**Density:** Balanced\
**Navigation:** Collapsible left sidebar\
**Status:** APPROVED FOR IMPLEMENTATION — approved by product owner

---

## 1. Product design goals

agent-hands is a local-first AI agent operations host. It exposes a device's tools and project context to external AI clients, while the owner remains responsible for connectivity, project trust, permission boundaries, background work and system health.

The UI should feel like a professional developer/operations product, not a Windows settings utility.

### Primary user jobs

1. **Know whether the device is healthy.** See MCP server, tunnel, agent pause state, approvals and active work without navigating multiple pages.
2. **Connect an AI client.** Find the correct endpoint and authentication method, complete OAuth pairing or copy a Bearer configuration.
3. **Control project access.** Register project folders, select the default project, inspect MCP configuration and explicitly trust project-level MCP servers.
4. **Control risk.** Understand permission mode, review pending approvals and rotate credentials with clear consequences.
5. **Investigate work.** Inspect background tasks and tool-call history without conflating live tasks with recorded tool calls.
6. **Maintain the app.** Change global policy, review approvals, manage application preferences and diagnose the host from Settings.

### Design principles

- **Operational clarity over decoration.** Every panel must answer a question or support an action.
- **One source of truth.** A setting or destructive action has one canonical management location.
- **Progressive disclosure.** Advanced OAuth recovery, raw logs and low-level details are available when needed, not permanently expanded.
- **Explicit trust boundaries.** Project registration, project trust, permission mode and approval are visibly different concepts.
- **Real data only.** Never invent CPU, GPU, task, connection or execution metrics. Empty and unavailable states must be explicit.
- **Keep the owner in control.** Critical actions explain their impact before execution.
- **Fast scanning.** Use stable alignment, clear hierarchy, restrained semantic colors and useful table density.

---

## 2. Information architecture

The sidebar has six primary destinations. Security and diagnostics are not separate destinations: global policy and host diagnostics live in Settings, while project-specific permission overrides live in the selected Project detail.

| Primary destination | Purpose | Content |
|---|---|---|
| Dashboard | Operational snapshot and urgent actions | Top-level actions; MCP/tunnel state; tool-call, task and error metrics; activity charts; pending approvals summary |
| Connections | Configure how this device is reached and how AI clients authenticate | Network & Tunnel; AI Clients |
| Projects | Manage workspace roots, project trust and project-specific policy | Registered/discovered projects, default project, MCP declarations, permission override |
| Tasks | Inspect background processes launched by the agent | Running/completed/failed tasks, output and task detail |
| Tool History | Investigate past tool calls | Search, filters, server-side pagination, per-call detail drawer |
| Settings | Configure app-wide behavior and host security | General; Global Permissions (including approvals and file-link key); Diagnostics |

### Navigation hierarchy

- **Dashboard**
- **Connections**
  - Network & Tunnel
  - AI Clients
- **Projects**
  - Project list
  - Selected project detail
  - Default project
  - Project permission override
  - Trust and MCP configuration
  - Global MCP declarations
- **Tasks**
  - Background task list
  - Selected task output/detail
- **Tool History**
  - Search and filters
  - Paginated call list
  - Selected call detail
- **Settings**
  - General
  - Global Permissions
    - Global permission ceiling
    - Pending approvals
    - Approval policy
    - File-link credential
  - Diagnostics
    - Host
    - Runtime and environment
    - Tunnel logs
    - Support report

The sidebar uses six direct destinations rather than grouping Tasks and Tool History under a generic Operations page. Use a collapsible icon rail on desktop and a compact menu on narrow windows.

### Permission policy placement

- **Settings → Global Permissions** owns the global permission ceiling and global allowed-root policy.
- **Projects → selected project → Permissions** owns that project's override.
- A project override may inherit or narrow the global ceiling; it must never elevate the project above the global ceiling.
- The backend computes and enforces the effective permission. A UI-only override is not a security control.

### General settings

Settings → General owns:
- Launch at Windows sign-in.
- Start minimized / close-to-tray behavior, when supported by backend.
- Theme preference (Dark / Light / System).
- About, version and update information (update workflow only when implemented).

Do not duplicate these controls in a separate preferences drawer and a Settings page.

## 3. Global application shell

### 3.1 Desktop layout

Target content canvas: 1440 × 900. The layout must remain usable at 1180 × 820 and the configured Tauri minimum window size.

- Sidebar expanded width: 224 px.
- Sidebar collapsed width: 68 px.
- Top bar height: 64 px.
- Main content max width: 1440 px; wide tables may use the available width.
- Main content padding: 28–32 px at wide desktop; 20–24 px at compact desktop.
- Default content density: balanced. Avoid packing every control above the fold.
- Use a fixed app shell; only the main content region scrolls.
- Use a right-side drawer for contextual details where preserving list context matters.

### 3.2 Top bar

Left:
- Breadcrumb or current section title.
- Optional selected project context when relevant.

Right:
- Device identity / device switch affordance (display-only until multi-device support exists).
- Overall host connection status.
- Search / command palette.
- Theme toggle.
- Settings shortcut.

Do not display several redundant status dots. Top bar should give a compact global status, while page-level panels provide detail.

### 3.3 Sidebar

Use one compact WORKSPACE group with six destinations: Dashboard, Connections, Projects, Tasks, Tool History and Settings. Do not create separate Governance or System groups for destinations that are already contained within Settings.

Bottom utility area:
- App version / build channel.

Active item uses a quiet filled surface and a narrow accent indicator. Icons are consistent outline icons; do not mix emoji and unrelated icon families.

### 3.4 Search / command palette

A global command palette is a design goal, not part of the current backend contract. Initial implementation may support local navigation only:
- Navigate to a page.
- Jump to a section.
- Search projects already loaded in the UI.

Do not imply it can run arbitrary MCP tools or shell commands unless explicitly implemented with permission checks.

---

## 4. Page specifications

## 4.1 Dashboard

### Purpose
Answer “Is this device ready, and does anything need my attention?”

### Layout
1. Page header with device name and last refresh time.
2. Top action bar: Pause / Resume MCP, Start / Stop tunnel (Gateway only), Test connection and Refresh.
3. Four compact KPIs: tool calls, tasks, success rate and error count/rate.
4. Charts: tool calls over time, task outcomes and tool error/denied/timeout rate.
5. Attention panel: pending approvals, tunnel/server errors and changed project MCP config requiring re-trust.
6. Work activity: active background tasks and agent plans from manage_plan, grouped by principal.
7. Recent tool activity: latest calls; clicking a row opens its detail and a link opens full Tool History.
8. Compact system-health summary linking to Settings → Diagnostics.

### Rules
- Pending approvals are summarized here but managed only in Settings → Global Permissions.
- Tunnel start/stop and cloudflared installation are managed only in Connections → Network & Tunnel.
- Dashboard must not duplicate the full Diagnostics view or credential management; link to Settings.
- A paused MCP state must be prominent and use a warning/danger treatment.
- If no client has called the server, say “No tool calls yet”; do not show a fabricated activity chart.
- Charts must use real event timestamps and backend aggregates. The current in-memory history cap is not a trustworthy source for 7-day or 30-day totals; add a durable JSONL aggregation/read path or a persistent event store before showing long-range statistics.

## 4.2 Connections → Network & Tunnel

### Purpose
Configure how the device is exposed and reached.

### Sections
1. Device identity: display name.
2. Listener: local port and bind address.
3. Deployment: Gateway / Behind shared tunnel.
4. Public hostname.
5. Tunnel protocol: HTTP/2 / QUIC / Auto.
6. Cloudflare ingress preview with copy action.
7. Cloudflare token status and secure set/delete controls.
8. cloudflared runtime:
   - Installed version / pinned version.
   - Downloading / ready / error state.
   - Download, retry or update action.
   - Start / Stop tunnel.
   - Last restart / process information if available.
9. Test connection with stage-by-stage result.

### Safety and conditional logic
- Gateway mode: cloudflared controls are enabled; token is relevant.
- Behind shared tunnel: cloudflared controls are disabled with an explanation; show the expected ingress line and bind/firewall guidance.
- Bind address other than 127.0.0.1 must show a clear network exposure warning.
- Saving connection settings must make clear if it restarts the tunnel.
- Never show the raw Cloudflare token after save.

## 4.3 Connectivity → AI Clients

### Purpose
Help the owner connect, inspect and revoke AI clients.

### Sections
1. MCP endpoint and transport.
2. Connection methods:
   - OAuth 2.1 (recommended for supported Gemini web / ChatGPT / Grok clients).
   - Bearer API key (manual MCP clients).
3. Pending OAuth pairing requests:
   - Client name.
   - Six-digit one-time pairing code.
   - Expiry countdown.
   - Cancel action.
4. Connected OAuth clients:
   - Client name and client ID.
   - Approved time and last-used time.
   - Revoke action with confirmation.
5. Manual OAuth client recovery:
   - Collapsed Advanced section.
   - Redirect URI field and create action.
   - Client secret shown once, with explicit copy/dismiss affordances.
6. Link to Projects for the default project setting. The current backend supports one device-wide default project; do not duplicate its selector on this page.
7. Bearer configuration:
   - Masked API key status.
   - Reveal / copy / regenerate.
   - Copy header and copy complete JSON.
8. Tool catalog:
   - Searchable grouped list, or a compact expandable reference.
   - Display canonical tool names and concise descriptions from backend schema where available.

### Rules
- Do not call the API key an “OAuth key”.
- Do not put File key here; it belongs to Settings → Global Permissions because it gates file-link access.
- Current backend supports one shared Bearer API key. A per-client API-key manager is a future backend feature, not a prototype promise.
- A copied JSON config must use the real secret only at copy time; never render the full secret in the page by default.
- Clearly distinguish OAuth clients from Bearer clients. Do not pretend Bearer clients have per-client identity while they share one key.

## 4.4 Projects

### Purpose
Control which workspace folders are registered and which project MCP configurations may run.

### Layout
- Header with Add Project action.
- Default project selector near the top; explain it applies to clients that omit cwd.
- Project list/table:
  - Name and path.
  - Git branch (if available).
  - Registered / discovered.
  - AGENTS.md marker.
  - MCP configuration marker and declared server names.
  - Trust state.
  - Config changed warning.
- Selected project detail drawer:
  - Project path and metadata.
  - **Permissions override:** Inherit global / Read-only / Normal / Full where permitted by the global ceiling. Show the effective permission beside the selected override.
  - Instruction-file markers.
  - MCP servers declared in project config.
  - Trust / revoke trust action.
  - Config hash changed warning and re-trust explanation.
  - Remove project action.
- Global MCP servers section, separate from project-level servers.

### Rules
- Registration grants folder access through the configured project/allowed-root model; removing a project revokes app access but does not delete the disk folder.
- Discovered folders are visible but are not automatically registered or trusted.
- Trust is specifically permission for project-level MCP server configuration to run. It is not equivalent to general filesystem permission.
- The current state snapshot exposes project metadata and MCP server names, not reliable runtime health for every child server. Label these as “Declared servers” until runtime status is exposed.
- If a trusted config changes, show “Configuration changed — trust again required”; do not label the server healthy.
- Default project belongs here, not Connections.
- Project permission override is configured here, not in Settings.
- The global permission ceiling always wins. For example, a project override of Full cannot grant Full when the global ceiling is Normal. The displayed effective permission must reflect the backend-computed result.

## 4.5 Tasks

### Purpose
Inspect background shell tasks started through the agent.

### Requirements
- Background task list with status filter and pagination.
- Running tasks pinned above completed tasks.
- Detail drawer with command, cwd, start time, status, exit code and output/log.
- Kill action only for running tasks.
- Interactive stdin controls only when a task is interactive and the backend reports stdin support.
- Status vocabulary: Running, Completed, Failed, Killed, Interrupted.

### Rules
- A task is a background process, not an individual MCP tool call.
- Do not add a Code Mode / script-execution monitor to the UI. Batch execution is already provided by `batch_call`, with sequential and parallel modes.
- The two `batch_call` modes are selected by the calling AI client; they do not require a separate manual Batch Call screen in the desktop app.

## 4.6 Tool History

### Purpose
Investigate calls received by the MCP server.

### Requirements
- Server-side pagination.
- Search text, tool, status and principal/client filters.
- Table columns: time, tool, client/principal, summary, status, duration.
- Clicking a row loads `history_detail(id)` and opens a right-side detail drawer without losing the current list/filter context.
- Detail drawer includes redacted arguments, detail/error, output, timestamps, duration and principal.
- Copy output / copy sanitized detail.
- Export action only after backend export is implemented.

### Backend gap
The current paginated history summary and Tauri `history_page` command do not return principal on each list row or accept a principal filter. Add principal to HistorySummary and the page query before shipping the client filter.

## 4.7 Settings

Settings is a single primary destination with three local subviews: General, Global Permissions and Diagnostics.

### General
- Launch at Windows sign-in.
- Close-to-tray / start minimized, when supported.
- Theme preference.
- Version/about.
- Future update controls only when update support exists.

### Global Permissions
- Global permission ceiling:
  - Read-only.
  - Normal (default).
  - Full.
  - Concise explanation of what each mode permits.
- Global allowed roots and the existing hard path restrictions.
- One canonical pending-approval queue:
  - Tool, summarized command/arguments, reason, requesting principal, time requested and expiry.
  - Approve / deny actions.
- Approval timeout:
  - Current timeout shown.
  - Editable only after a backend command exists.
- File-link key:
  - Masked by default.
  - Reveal / copy / rotate actions.
  - Explain that rotating invalidates existing file links.
- Security events:
  - Authentication failures, denied operations, approval timeouts and credential rotations.
  - May initially be a filtered view over Tool History if no dedicated security-event endpoint exists.

### Global policy and project overrides
- The global mode is the system-wide maximum permission level.
- Project override choices can inherit or select a stricter mode. A project must not elevate itself above the global maximum.
- Effective permission is computed server-side for each request and each item in a batch. In a batch, resolve the policy using each item's own `cwd`, including parallel mode.
- Allowed roots and system/credential hard blocks remain global and cannot be relaxed by project overrides.
- Changing global policy may change the effective mode of multiple projects; explain the impact before saving.

### Diagnostics
- Host: OS, architecture, CPU, RAM, disk.
- GPU: adapter name and VRAM/usage only when the probe provides them.
- Runtime dependencies: Node, ffmpeg, versions and paths when available.
- Environment: source and last refresh time; refresh environment action.
- Tunnel diagnostics: cloudflared version/path, supervisor state and recent log tail.
- MCP runtime errors when exposed by the backend.
- Secret storage backend.
- Data directory.
- Copy diagnostic report (must exclude secrets).

### Settings rules
- Diagnostics is primarily read-only.
- Do not include Start/Stop tunnel or cloudflared download controls here; those belong to Connections.
- Do not repeat the whole tunnel setup form.
- Clearly distinguish “not installed”, “probe unavailable”, “permission denied” and “not applicable”.
- Dashboard may show urgent error summaries, but Settings → Diagnostics is the canonical investigation view.

## 5. Visual design system

### 5.1 Design language

Minimal Graphite:
- Quiet, compact navigation and typography.
- Neutral graphite surfaces with restrained borders.
- Developer-tool density for logs, tables and detail views.
- Dark-first, balanced density and high contrast.
- Avoid gradients, glow, glossy cards, decorative color blocks and excessive rounded-card nesting.
- Use Lucide outline icons consistently; the React implementation should use `lucide-react`.
- Avoid “AI gradient” decoration, neon glows, excessive glass effects and decorative charts.

### 5.2 Dark theme tokens

| Token | Value | Use |
|---|---|---|
| app-bg | #171717 | Main application background |
| sidebar-bg | #141414 | Sidebar |
| surface-1 | #202020 | Main panels |
| surface-2 | #262626 | Nested panels / hover |
| surface-3 | #2D2D2D | Selected / elevated surface |
| border | #383838 | Dividers and panel borders |
| text-primary | #E5E5E5 | Main text |
| text-secondary | #A3A3A3 | Secondary labels |
| text-muted | #737373 | Hints and metadata |
| accent | #8BA4BD | Primary actions and links |
| success | #79A88B | Healthy / completed |
| warning | #D2AD70 | Attention / pending |
| danger | #CF8585 | Failed / destructive |
| info | #8FAABD | Informational state |

Use semantic color only for status or action meaning. A selected navigation item is not a status badge.

### 5.3 Light theme tokens

Provide a complete light theme even though Dark is the default.

| Token | Value |
|---|---|
| app-bg | #F4F6FA |
| sidebar-bg | #FFFFFF |
| surface-1 | #FFFFFF |
| surface-2 | #F7F9FC |
| surface-3 | #EEF2F8 |
| border | #E0E6EF |
| text-primary | #182230 |
| text-secondary | #536174 |
| text-muted | #718096 |
| accent | #52697D |
| success | #397A58 |
| warning | #936C2E |
| danger | #A94E4E |
| info | #526F82 |

### 5.4 Typography

Preferred font stack:
- Inter, if bundled/licensed for the app.
- Otherwise system UI: Segoe UI, system-ui, sans-serif.

Typography scale:
- Page title: 24–28 px / semibold.
- Section title: 15–17 px / semibold.
- Body: 13–14 px.
- Table body: 12.5–13 px.
- Labels and metadata: 11.5–12 px; avoid going smaller for important information.
- Log/code: Cascadia Code or Consolas, 12–13 px.

### 5.5 Geometry and spacing

- Main content grid: 8 px base.
- Panel radius: 10 px.
- Input/button radius: 7 px.
- Panel padding: 16–20 px.
- Common gaps: 8 / 12 / 16 / 24 px.
- Button height: 34–38 px.
- Avoid deep card nesting. Use section headings and dividers instead.
- Use tabular numerals for IDs, durations, counts and resource figures.

### 5.6 Components

- Sidebar with collapsed state.
- Top bar with device identity, status and app menu.
- Page header with title, description and primary action.
- Summary metric panel (only for decision-useful data).
- Status indicator with text label, not color alone.
- Data table with server-side pagination/filter states.
- Right-side detail drawer.
- Tabs/segmented control for page-local views.
- Confirmation dialog for destructive or privilege-expanding actions.
- Inline warning banner for security/network context.
- Empty/loading/error states.
- Toast for action result; do not rely on toast alone for persistent state.

### 5.7 Iconography

Use one outline icon family (Lucide or equivalent). Standard 16–18 px in navigation, 14–16 px inline and 20 px in page headers. Avoid emoji as primary navigation icons.

---

## 6. Interaction and behavior standards

### Navigation
- Preserve selected page and local subview while opening/closing a detail drawer.
- Sidebar collapse state is persistent as a user preference.
- Browser-like back behavior is not required for v1, but page state should not unexpectedly reset when moving between nearby sections.

### Loading
- Use skeleton rows/panels for initial data load.
- Keep prior data visible during background refresh where safe.
- Show last-updated time for operational snapshots.

### Empty state
Every list needs an explicit empty state with a concise explanation and, where useful, a next action.

### Error state
- State what failed.
- Identify the layer when possible (local server, tunnel, DNS, auth, downstream MCP).
- Provide a recovery action or diagnostic link.
- Preserve technical details in a collapsible panel / copy action.

### Confirmation
Require confirmation for:
- Regenerating API key.
- Rotating file key.
- Deleting Cloudflare token.
- Revoking OAuth client.
- Removing project.
- Killing a running task.
- Switching to Full permission mode.
- Trusting a project MCP config.
- Approving a dangerous command.

Confirmation copy must state the consequence, not just repeat the button label.

### Responsive desktop behavior
- At width ≥ 1200 px: expanded sidebar by default; list + detail drawer can be side-by-side.
- At width 900–1199 px: collapsed sidebar or narrower rail; detail drawers overlay content; tables hide low-priority columns.
- Below 900 px: desktop layout is compact; secondary navigation can become a select. Do not assume phone-first use.
- Minimum supported content width must be validated against Tauri window constraints before implementation.

### Keyboard and accessibility
- All actions keyboard reachable.
- Visible focus ring.
- Dialog focus trap and return focus to trigger.
- Escape closes non-destructive drawers/dialogs.
- Status must include text, not color alone.
- Inputs have programmatic labels.
- Tables have headers and row selection semantics.

---

## 7. Backend capability mapping and gaps

This spec separates existing behavior from the work required to support the approved UI.

| Area | Current support | UI treatment / dependency |
|---|---|---|
| Host/tunnel status | Included in state snapshot | Dashboard and Settings → Diagnostics |
| Start/stop tunnel, cloudflared download | Tauri commands exist | Connections only |
| Test connection | Command exists | Stage-level result in Connections |
| OAuth pairings and clients | Snapshot plus cancel/revoke/manual create commands | Connections → AI Clients; manual client secret is shown once after creation |
| Shared Bearer API key | Reveal/regenerate commands exist | Connections → AI Clients; clearly label as shared and warn before rotation |
| Multiple named API keys | Not implemented | Future backend work |
| File-link key | Reveal/rotate commands exist | Settings → Global Permissions; warn that rotation invalidates old file links |
| Projects/default project/trust | Snapshot and commands exist | Projects; register via folder picker, remove registration without deleting files |
| Declared MCP server names | Included in project metadata | Show declared/configured only |
| MCP server runtime health/errors | Safe configuration/trust warnings are included; Diagnostics has an explicit `tools/list` probe with a 6-second per-server timeout and max four concurrent probes | Default remains "Not probed"; show healthy/error/timeout only after the user runs the probe. Never imply configured means healthy |
| Global permission mode | Read/save command exists | Settings → Global Permissions |
| Project permission override | Implemented in Project config, Tauri command and server-side resolver | Projects detail exposes the persisted override and effective mode; global permission remains the hard ceiling |
| Approval queue | Snapshot + resolve command exist | One canonical queue in Settings → Global Permissions |
| Approval timeout editing | Validated save command and 10–900 second range exist | Editable in Settings → Global Permissions |
| Tasks and logs | Jobs page/detail/kill commands exist | Tasks |
| Tool History | Page/detail commands exist | Tool History; row click opens existing history_detail |
| History principal on list rows | Principal is included in summary rows and filter query | Display and filter by client identity in Tool History |
| Dashboard time-series aggregates | 7/30-day history analytics stream the durable JSONL log; job analytics use persisted latest job state | Render actual daily tool frequency, error rate, task outcomes and top tools; keep charts empty when no records exist |
| Batch Call | `batch_call` already supports sequential and parallel execution (max 20 calls per batch) | No separate UI page; display its recorded tool call(s) in Tool History |
| Code Mode | Core `execute`/poll/cancel implementation exists, but there is no need for a user-facing execution monitor in the approved UI | Remove Code Mode from navigation and prototype. Do not remove backend implementation until clients, dependencies and compatibility are audited |
| Diagnostics/environment refresh | Snapshot and refresh command exist | Settings → Diagnostics |
| Autostart | Get/set commands exist | Settings → General |
| Close to tray | Window close is intercepted and hides the desktop window; tray menu provides Quit | Settings → General reports the fixed desktop behavior (not a toggle) |
| Windows notifications/tray approval badge | Not currently implemented as approval notifications | Future Tauri/tray integration |

### Implemented backend additions · 2026-12-21

1. **Project permissions:** `Project.permission_override` is persisted and backward-compatible with existing config files. `inherit` uses the global mode; project modes are capped by the global ceiling.
2. **Enforcement coverage:** a single resolver selects the deepest matching registered project and is applied to direct tool calls, argument-level `cwd`, MCP proxy calls and each sequential/parallel `batch_call` item. MCP server approval remains scoped to that server/session and cannot inherit a batch-wide approval for another item. Allowed roots and hard path/credential protections remain independent and non-overridable.
3. **Windows path normalization:** project matching and nested instruction discovery canonicalize both sides before prefix matching.
4. **Dashboard analytics:** 7/30-day history analytics stream the durable JSONL log; task outcomes aggregate persisted latest job states. No chart values are fabricated from the 500-row cache.
5. **History:** principal is available in summary rows and filters. Paging scans the full JSONL history while retaining one page in memory; detail lookup falls back to disk for entries older than the cache.
6. **Diagnostics:** host diagnostics are redacted and omit executable paths and the data directory. MCP declarations show only name/scope/transport; configuration and trust warnings are sanitized. The default state is "not probed"; after an explicit bounded probe, the UI shows the returned healthy/error/timeout result.
7. **Approval timeout:** a validated Tauri save command enforces 10–900 seconds and Settings can persist the chosen timeout.

### Explicitly deferred

- **Multiple named API keys:** the backend exposes one shared Bearer key; per-client API-key issuance/revocation would need a separate identity and credential model.
- **Windows approval notifications/tray badge:** the approval queue is visible in Settings and the tray menu can pause/resume/show/quit, but no notification delivery or dynamic approval badge is implemented.

### Compatibility decision on Code Mode

The approved UI removes Code Mode and does not expose an execution monitor. This is a UI/product-scope decision, not authorization to delete the backend `execute` implementation. Before backend removal, audit connected clients, tool catalog consumers, tests, docs and any agent workflow that may already use it.

## 8. Data and security rules

- Secrets never appear in DOM text, logs, screenshots or diagnostic exports unless the owner explicitly chooses Reveal.
- Copy actions may retrieve the actual secret just-in-time, then discard it from UI state where practical.
- All project paths and MCP server names are untrusted display data and must be escaped.
- MCP child-server environment values and headers must never be returned to UI.
- Approval summaries must be redacted before rendering.
- The frontend is not a security boundary. All permission checks remain enforced server-side.
- Full mode still retains hard allowed-root and credential/system path blocks.
- Trust confirmation must show MCP server names, transport and executable basename; never show full paths, arguments, URLs, headers or environment values. A changed MCP config requires explicit re-trust.
- Demo data in the prototype is illustrative only. It must not be interpreted as a live system snapshot.

---

## 9. Prototype review scope

The accompanying prototype is a standalone interactive HTML mock.

### Included
- Six-destination sidebar: Dashboard, Connections, Projects, Tasks, Tool History and Settings.
- Connections: Network & Tunnel and AI Clients.
- Projects list and selected project detail, including a project permission override concept.
- Tasks list and task detail.
- Tool History list and row-driven detail drawer.
- Settings: General, Global Permissions and Diagnostics.
- Dashboard quick-action bar and data-driven activity/statistics layout.
- Sidebar collapse, local navigation, sub-tabs, theme preview, search UI and confirmation interactions.

### Explicitly not implemented
- Tauri IPC / backend integration.
- Real OAuth, key reveal, key rotation or tunnel controls.
- Real task or history loading.
- Real project-level permission persistence/enforcement inside this standalone HTML prototype (implemented separately in the React/Rust application slice).
- Durable dashboard analytics.
- Real MCP server health.
- Persisted settings.

All prototype values are illustrative. Actions only demonstrate UI state transitions.

## 10. Acceptance criteria

- [x] Sidebar contains exactly six primary destinations: Dashboard, Connections, Projects, Tasks, Tool History and Settings.
- [x] No Code Mode, Operations, Security or Diagnostics top-level destination remains.
- [x] Connections contains only network/tunnel and AI-client connection concerns.
- [x] Projects owns registration, default project, trust, MCP declarations and per-project permission override.
- [x] Settings owns general preferences, global permission ceiling, approvals, file-link credential and diagnostics.
- [x] Project permission can never exceed the global permission ceiling.
- [x] Backend enforcement resolves each batch item using its own project/cwd in both sequential and parallel modes.
- [x] Dashboard quick actions sit above operational metrics; charts use durable, real data only.
- [x] Clicking a Tool History row opens its detail without losing list context.
- [x] Tasks and Tool History are separate destinations and concepts.
- [x] Empty, pending, error, paused, stopped and behind-shared states are represented.
- [x] UI uses neutral graphite surfaces and restrained semantic colors, not gradients/glows.
- [x] Icons use a consistent Lucide outline family.
- [x] Backend gaps are visible in the implementation plan, not silently faked in UI.

## 11. Implementation status

- [x] React + TypeScript + Vite foundation, graphite theme tokens, six-destination shell, Lucide icons and Tauri bridge.
- [x] Dashboard, Connections, Projects, Tasks, Tool History and Settings wired to the live Tauri runtime.
- [x] Project override enforcement, durable dashboard analytics, full-history paging/detail fallback, principal filters and approval timeout save.
- [x] Redacted diagnostics and explicit MCP tools/list probe with bounded concurrency and per-server timeout.
- [x] Responsive layout, split chart bundle, Tauri production entrypoint and automated build/test validation.
- [ ] Windows approval notifications/tray badge remain outside this PR.

The standalone HTML prototype remains an illustrative design reference. Production behavior is provided by the React/Rust application, not by the prototype.
