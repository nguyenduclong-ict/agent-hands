# agent-hands UI design review · v0.2

This folder contains the approved v0.2 information architecture and the approved interactive prototype. The first React + TypeScript implementation slice now lives in `ui/`; it is built separately from the production frontend during migration.

## Open the prototype

Open **prototype.html** directly in Edge or Chrome. No npm install, dev server, Tauri or backend connection is required.

Windows path:

`C:\Users\ADMIN\Desktop\Code\agent-hands\design-review\prototype.html`

## Approved primary navigation

The sidebar has six destinations:

1. Dashboard
2. Connections
3. Projects
4. Tasks
5. Tool History
6. Settings

Settings contains **General**, **Global Permissions** and **Diagnostics**. Project-specific permission overrides are managed in the selected project's detail panel in Projects.

## Prototype interactions

- Navigate between the six destinations and collapse/expand the sidebar.
- Switch Dark and Light themes.
- Use Ctrl+K / Cmd+K to open the page-jump palette.
- Switch Connections tabs: Network & Tunnel / AI Clients.
- Switch Settings tabs: General / Global Permissions / Diagnostics.
- Select projects and tasks to inspect details.
- Change a project's permission override and see the illustrative effective permission.
- Click a Tool History row to open its detail drawer.
- Try permission mode, trust, tunnel and confirmation interactions.

All values are illustrative sample data. No action connects to the running agent or changes real configuration.

## Key design decisions

- Code Mode is removed from the user-facing UI. The backend `execute` implementation is not authorized for deletion until existing clients and dependencies are audited.
- Existing `batch_call` remains the multi-tool mechanism, with sequential and parallel modes. No separate Batch Call page is proposed.
- The global permission mode is the maximum allowed policy. A project override may inherit or narrow it, never elevate above it.
- Dashboard charts must use durable, real backend aggregates. The current in-memory history cap is not sufficient for accurate 7-day / 30-day statistics.
- Tool History row selection should call `history_detail(id)` in production and display the returned redacted detail in the drawer.

## Files

- `UI-DESIGN-SPEC.md` — information architecture, page requirements, design tokens, interaction rules, backend capability map and acceptance criteria.
- `prototype.html` — interactive visual prototype.

## Review boundary

The standalone HTML prototype is not wired to Tauri IPC. The separate React frontend in `ui/` now reads live Tauri state and connects several existing actions/pages. Project-level permission overrides and durable dashboard analytics remain backend-dependent. The production frontend in `dist/index.html` is unchanged.
