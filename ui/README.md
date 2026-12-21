# React frontend

The production desktop UI is implemented in React + TypeScript under `ui/`. Tauri uses the isolated `ui-build/` output; the legacy `dist/` tree is no longer the production entrypoint.

## Commands

- `npm run dev:app` — launch the Tauri desktop app with the Vite development server.
- `npm run build:app` — build the production desktop application (runs the React build first).
- `npm run dev:ui` — run the browser-only Vite server at http://127.0.0.1:1420.
- `npm run build:ui` — TypeScript check and production React build.
- `npm run preview:ui` — preview the isolated build at http://127.0.0.1:1421.

Vite writes to `ui-build/`, which is ignored by Git. Tauri runs `npm run build:ui` before packaging and points its `frontendDist` to `../ui-build`.

## Application surface

- Dashboard: live actions, persisted 7/30-day tool-call analytics, error rate, tool frequency and task outcomes.
- Connections: editable listener/tunnel configuration, tunnel-token set/delete, test connection, shared API-key reveal/rotation, pairing cancellation, OAuth client revoke and one-time manual OAuth client secret display.
- Projects: folder-picker registration, registration-only removal, trust/default selection and persisted project permission override. The global permission mode is always the ceiling.
- Tasks: paginated jobs, output detail and kill action.
- Tool History: full-history paging/search, status and principal filters, lazy detail retrieval from disk.
- Settings: autostart, global permissions, pending approvals, validated approval timeout, file-link key reveal/rotation, and redacted host/MCP diagnostics with explicit bounded health probes.
- Window close hides the desktop window; the tray menu provides Show, pause/resume and Quit. This is a fixed shell behavior, not a user-configurable toggle.

## Security and data contracts

- Permission enforcement stays in Rust; UI state is never a security boundary.
- Every direct tool request and each sequential/parallel batch item resolves permission policy against its own effective cwd.
- Project overrides can only narrow the global permission ceiling. Hard allowed-root and credential/system path protections remain non-overridable.
- Project MCP trust requires an explicit confirmation listing server name, transport and executable basename. Changed configurations require re-trust; full paths, arguments, URLs, headers and environment values are not shown in the confirmation.
- MCP proxy approval is scoped to the server/session; a batch approval for another item cannot authorize an MCP call.
- Dashboard history analytics stream the durable JSONL log and do not mistake the 500-entry detail cache for total history.
- History summaries include the calling principal. Older details are read from the history file on demand.
- Diagnostics omit data-directory and executable paths, commands, URLs, environment values and secret contents. MCP declarations start as `not-probed`; the explicit Probe action calls `tools/list` with a six-second per-server timeout and at most four concurrent servers. Results return only status, transport, scope, project label and tool count—not command lines or credentials.

The standalone `design-review/prototype.html` is an illustrative visual prototype only. It does not call Tauri commands.
