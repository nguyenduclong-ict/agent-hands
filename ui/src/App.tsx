import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Cloud,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  FolderKanban,
  History,
  LayoutDashboard,
  ListTodo,
  LoaderCircle,
  LockKeyhole,
  Network,
  Pause,
  Play,
  Plus,
  RotateCcw,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Terminal,
  Trash2,
  TriangleAlert,
  Wifi,
  X,
  Moon,
  type LucideIcon,
} from "lucide-react";
import type {
  ApprovalRecord,
  ConnectionTestResult,
  DashboardAnalytics,
  HistoryRecord,
  JobRecord,
  McpDiagnostic,
  McpDiagnosticWarning,
  McpProbeResult,
  PageResult,
  PermissionMode,
  ProjectRecord,
  RejectedRedirect,
  SandboxMode,
  StateSnapshot,
} from "./types";
import {
  addProject,
  allowOAuthRedirectOrigin,
  cancelPairing,
  clearOAuthRejectedRedirects,
  createManualOAuthClient,
  deleteTunnelToken,
  getAutostart,
  getDashboardAnalytics,
  getHistory,
  getHistoryDetail,
  cleanupHistory,
  getJobOutput,
  getJobs,
  getState,
  isDesktopRuntime,
  killJob,
  pickFolder,
  probeMcpDiagnostics,
  resolveApproval,
  saveApprovalTimeout,
  savePermissions,
  setSandboxMode,
  setAutostart,
  setDefaultProject,
  setPaused,
  setProjectPermission,
  setProjectSandbox,
  setProjectTrust,
  setTunnelToken,
  type ProjectPermissionOverride,
  startTunnel,
  stopTunnel,
  testConnection,
  revealApiKey,
  regenerateApiKey,
  revealFileKey,
  regenerateFileKey,
  removeProject,
  removeOAuthRedirectOrigin,
  revokeOAuthClient,
  saveConnection,
} from "./lib/tauri";
import { confirmAction, registerConfirmHandler, type ConfirmOptions } from "./lib/confirm";
import ConfirmDialog from "./components/ConfirmDialog";

const DashboardCharts = lazy(() => import("./components/DashboardCharts"));
const Pagination = lazy(() => import("./components/Pagination"));
const ToolCallModal = lazy(() => import("./components/ToolCallModal"));
const ConnectionTestModal = lazy(() => import("./components/ConnectionTestModal"));

type Page = "dashboard" | "connections" | "projects" | "tasks" | "history" | "settings";
type SettingsTab = "general" | "permissions" | "diagnostics";
type ConnectionTab = "network" | "clients";

const DEFAULT_PAGE_SIZE = 20;
// Background snapshot poll per page (ms). Connections polls quickly so
// pending OAuth pairings, pairing expiry countdowns and client approvals show
// up as soon as an AI client starts connecting — no manual refresh or app
// restart needed. Settings polls for the approval queue; the Dashboard keeps a
// slow heartbeat.
const POLL_INTERVAL_MS: Partial<Record<Page, number>> = {
  connections: 2_500,
  settings: 5_000,
  dashboard: 30_000,
};

const navigation: { id: Page; label: string; icon: LucideIcon }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "connections", label: "Connections", icon: Network },
  { id: "projects", label: "Projects", icon: FolderKanban },
  { id: "tasks", label: "Tasks", icon: ListTodo },
  { id: "history", label: "Tool History", icon: History },
  { id: "settings", label: "Settings", icon: Settings2 },
];

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function asText(value: unknown, fallback = "—"): string {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return fallback;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function normalizePermission(value: unknown): PermissionMode {
  const normalized = String(value ?? "").toLowerCase().replaceAll("_", "-");
  if (normalized === "read-only" || normalized === "readonly") return "read-only";
  if (normalized === "full") return "full";
  return "normal";
}

function normalizeSandbox(value: unknown): SandboxMode {
  const normalized = String(value ?? "").toLowerCase().replaceAll("_", "-");
  if (normalized === "disabled" || normalized === "off") return "disabled";
  return "managed";
}

function normalizeSandboxOverride(value: unknown): "inherit" | "managed" | "disabled" {
  const normalized = String(value ?? "").toLowerCase().replaceAll("_", "-");
  if (normalized === "disabled" || normalized === "off") return "disabled";
  if (normalized === "inherit" || normalized === "") return "inherit";
  return "managed";
}

function sandboxLabel(mode: SandboxMode): string {
  return mode === "disabled" ? "OFF" : "ON";
}

function formatDuration(value: unknown): string {
  const ms = asNumber(value);
  if (ms === undefined) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

function formatBytes(value: unknown): string {
  const bytes = asNumber(value);
  if (bytes === undefined || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let size = bytes;
  let unit = -1;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  const rendered = size >= 100 ? size.toFixed(0) : size >= 10 ? size.toFixed(1) : size.toFixed(2);
  return `${rendered} ${units[unit]}`;
}

/**
 * The backend stores a pre-rendered UTC string ("2026-12-21 19:40:39 UTC").
 * Printing it verbatim would show UTC to an owner who lives elsewhere, so
 * every timestamp is re-derived from the epoch and rendered in the local
 * timezone of this machine.
 */
function toEpochSeconds(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value > 10_000_000_000 ? Math.floor(value / 1000) : value;
  }
  if (typeof value === "string" && value.trim()) {
    const text = value.trim();
    // A string carrying an explicit timezone is an absolute instant.
    if (/[zZ]$|[+-]\d{2}:?\d{2}$/.test(text)) {
      const parsed = Date.parse(text);
      return Number.isNaN(parsed) ? null : Math.floor(parsed / 1000);
    }
    // "YYYY-MM-DD HH:MM:SS UTC" (or any space-separated stamp) is UTC by
    // contract, even though Date.parse would read it as local time.
    const match = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(text);
    if (match) {
      const [, y, mo, d, h, mi, s] = match.map(Number) as unknown as number[];
      return Math.floor(Date.UTC(y, mo - 1, d, h, mi, s) / 1000);
    }
    const parsed = Date.parse(text);
    return Number.isNaN(parsed) ? null : Math.floor(parsed / 1000);
  }
  return null;
}

const LOCAL_DATE = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});
const LOCAL_TIME = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
const LOCAL_DATE_TIME = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function localTimeZoneName(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "local time";
  } catch {
    return "local time";
  }
}

/** Short form for table cells: "12/21/2026 19:40:39" in local time. */
function formatTimestamp(value: unknown): string {
  const epoch = toEpochSeconds(value);
  if (epoch === null) return "—";
  const date = new Date(epoch * 1000);
  return Number.isNaN(date.getTime()) ? "—" : LOCAL_DATE_TIME.format(date);
}

/** Absolute local instant plus zone, for detail headers. */
function formatTimestampLong(value: unknown): string {
  const epoch = toEpochSeconds(value);
  if (epoch === null) return "—";
  const date = new Date(epoch * 1000);
  if (Number.isNaN(date.getTime())) return "—";
  return `${LOCAL_DATE.format(date)} ${LOCAL_TIME.format(date)} · ${localTimeZoneName()}`;
}

/** Relative "3m ago" copy, with the absolute local time as the title. */
function formatRelative(value: unknown): string {
  const epoch = toEpochSeconds(value);
  if (epoch === null) return "—";
  const delta = Math.floor(Date.now() / 1000) - epoch;
  if (delta < 5) return "just now";
  if (delta < 60) return `${delta}s ago`;
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86_400) return `${Math.floor(delta / 3600)}h ago`;
  if (delta < 2_592_000) return `${Math.floor(delta / 86_400)}d ago`;
  return formatTimestamp(value);
}

function permissionLabel(value: PermissionMode): string {
  return value === "read-only" ? "Read-only" : value === "full" ? "Full" : "Normal";
}

/**
 * Map a status string to a semantic tone. Exact matches win (history uses
 * `ok`, tasks use `done`, history failures use `auth_failure` — all three
 * must be distinguishable from the neutral grey), then a keyword fallback
 * covers compound values like "listening on 127.0.0.1:8765", "not-probed"
 * or "behind-shared-tunnel".
 */
function statusTone(value: unknown): "success" | "warning" | "danger" | "neutral" {
  const status = String(value ?? "").toLowerCase().trim();
  if (!status) return "neutral";
  switch (status) {
    case "ok":
    case "done":
    case "completed":
    case "success":
    case "healthy":
    case "online":
    case "connected":
    case "active":
    case "approved":
      return "success";
    case "error":
    case "failed":
    case "denied":
    case "killed":
    case "offline":
    case "auth_failure":
    case "timeout":
    case "approval_timeout":
      return "danger";
    case "running":
    case "pending":
    case "waiting":
    case "paused":
    case "starting":
    case "interrupted":
      return "warning";
    default:
      break;
  }
  if (/(fail|error|denied|timeout|offline)/.test(status)) return "danger";
  if (/(listen|healthy|online|connect|success)/.test(status)) return "success";
  if (/(running|start|wait|paus|pend|download)/.test(status)) return "warning";
  return "neutral";
}

function statusClass(value: unknown): string {
  return `status-pill ${statusTone(value)}`;
}

/** Shape the `test_connection` payload into the steps the dialog renders. */
function normalizeConnectionTest(value: unknown): ConnectionTestResult {
  const record = asRecord(value);
  const steps = asArray<Record<string, unknown>>(record.steps).map((step) => ({
    step: asText(step.step, "Step"),
    ok: Boolean(step.ok),
    detail: asText(step.detail, ""),
  }));
  if (!steps.length) {
    return {
      ok: Boolean(record.ok),
      steps: [{
        step: "Connection test",
        ok: Boolean(record.ok),
        detail: typeof value === "string" ? value : JSON.stringify(value ?? null),
      }],
    };
  }
  return { ok: Boolean(record.ok), steps };
}

/** Quiet list reload cadence for Tasks and Tool History (ms). */
const LIVE_LIST_POLL_MS = 500;

/**
 * Re-run `reload` on an interval while this page is mounted and visible, and
 * immediately when the window/tab becomes visible again. Callers use a quiet
 * reload so rows update in place without toggling the loading indicator.
 */
function useLiveReload(reload: () => void, intervalMs: number, enabled: boolean) {
  useEffect(() => {
    if (!enabled) return;
    const tick = () => {
      if (document.visibilityState === "visible") reload();
    };
    const timer = window.setInterval(tick, intervalMs);
    window.addEventListener("focus", tick);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", tick);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [enabled, intervalMs, reload]);
}

function PageHeading({ title, description, children }: { title: string; description: string; children?: ReactNode }) {
  return (
    <div className="page-heading">
      <div>
        <h1>{title}</h1>
        <p>{description}</p>
      </div>
      {children ? <div className="heading-actions">{children}</div> : null}
    </div>
  );
}

function MetricCard({
  label,
  value,
  detail,
  icon: Icon,
  tone = "default",
}: {
  label: string;
  value: string;
  detail: string;
  icon: LucideIcon;
  tone?: "default" | "warning" | "danger";
}) {
  return (
    <section className="metric-card">
      <div className="metric-topline">
        <span>{label}</span>
        <Icon size={16} strokeWidth={1.7} className={`metric-icon ${tone}`} />
      </div>
      <div className="metric-value">{value}</div>
      <div className="metric-detail">{detail}</div>
    </section>
  );
}

function EmptyChart({ title, description }: { title: string; description: string }) {
  return (
    <section className="panel chart-panel">
      <div className="panel-heading">
        <div>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        <span className="quiet-tag">Not available yet</span>
      </div>
      <div className="chart-empty">
        <div className="chart-grid">
          <span /><span /><span /><span />
        </div>
        <Activity size={22} strokeWidth={1.5} />
        <strong>Waiting for aggregate data</strong>
        <span>Dashboard analytics need a durable time-series endpoint. No sample numbers are presented as live metrics.</span>
      </div>
    </section>
  );
}

function QuietSelect({ id, label, value, onChange, options, disabled }: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
  disabled?: boolean;
}) {
  return (
    <label className="quiet-select" htmlFor={id}>
      <span>{label}</span>
      <select id={id} className="field-select" value={value} onChange={(event) => onChange(event.target.value)} disabled={disabled}>
        {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
    </label>
  );
}

function Dashboard({
  snapshot,
  desktop,
  busy,
  onPause,
  onTunnel,
  onTest,
  onNavigate,
  lastUpdated,
}: {
  snapshot: StateSnapshot | null;
  desktop: boolean;
  busy: string | null;
  onPause: () => void;
  onTunnel: () => void;
  onTest: () => void;
  onNavigate: (page: Page, tab?: SettingsTab) => void;
  lastUpdated: number | null;
}) {
  const historyTotal = asNumber(snapshot?.history_total);
  const jobsTotal = asNumber(snapshot?.jobs_total);
  const runningCount = asNumber(snapshot?.running_jobs) ?? 0;
  const activeJobs = asArray<JobRecord>(snapshot?.jobs).filter((job) => String(job.status ?? "").toLowerCase() === "running");
  const approvals = asArray<ApprovalRecord>(snapshot?.approvals);
  const paused = Boolean(snapshot?.paused);
  const tunnel = asRecord(snapshot?.tunnel);
  const tunnelStatus = asText(tunnel.status ?? snapshot?.tunnel_enabled, "Unknown");
  const serverStatus = asText(snapshot?.server_status, "Unknown");
  const [days, setDays] = useState<7 | 30>(7);
  const [analytics, setAnalytics] = useState<DashboardAnalytics | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const [analyticsError, setAnalyticsError] = useState<string | null>(null);

  const loadAnalytics = useCallback(async () => {
    if (!desktop) return;
    setAnalyticsLoading(true);
    setAnalyticsError(null);
    try {
      setAnalytics(await getDashboardAnalytics(days));
    } catch (error) {
      setAnalyticsError(String(error));
    } finally {
      setAnalyticsLoading(false);
    }
  }, [desktop, days]);

  useEffect(() => { void loadAnalytics(); }, [loadAnalytics]);

  return (
    <div className="page-stack">
      <PageHeading
        title="Dashboard"
        description={lastUpdated ? `Monitor agent activity and service health · updated ${new Date(lastUpdated).toLocaleTimeString()}` : "Monitor agent activity, service health and actions that need attention."}
      >
        <button className="button" onClick={onPause} disabled={!!busy || !snapshot}>
          {busy === "pause" ? <LoaderCircle className="spin" size={15} /> : paused ? <Play size={15} /> : <Pause size={15} />}
          {paused ? "Resume MCP" : "Pause MCP"}
        </button>
        <button className="button" onClick={onTunnel} disabled={!!busy || !snapshot}>
          {busy === "tunnel" ? <LoaderCircle className="spin" size={15} /> : <Cloud size={15} />}
          {tunnelStatus.toLowerCase().includes("connected") || snapshot?.tunnel_enabled ? "Stop tunnel" : "Start tunnel"}
        </button>
        <button className="button primary" onClick={onTest} disabled={!!busy || !snapshot}>
          {busy === "test" ? <LoaderCircle className="spin" size={15} /> : <Wifi size={15} />}
          Test connection
        </button>
      </PageHeading>

      <div className="metric-grid">
        <MetricCard label="Recorded tool calls" value={historyTotal?.toLocaleString() ?? "—"} detail="Total retained by the MCP history store" icon={Activity} />
        <MetricCard label="Tasks tracked" value={jobsTotal?.toLocaleString() ?? "—"} detail={`${runningCount} currently reported as running`} icon={ListTodo} />
        <MetricCard label="Pending approvals" value={String(approvals.length)} detail="Requests awaiting an owner decision" icon={ShieldCheck} tone={approvals.length ? "warning" : "default"} />
        <MetricCard
          label="Error rate"
          value={analytics ? `${analytics.history.error_rate_percent.toFixed(1)}%` : "—"}
          detail={analytics ? `${analytics.history.error_calls.toLocaleString()} error records in ${days} days` : "Waiting for historical analytics"}
          icon={TriangleAlert}
          tone={analytics && analytics.history.error_calls > 0 ? "danger" : "default"}
        />
      </div>

      {approvals.length > 0 ? (
        <div className="attention-strip">
          <div className="attention-symbol"><AlertCircle size={18} /></div>
          <div className="attention-copy">
            <strong>{approvals.length} approval {approvals.length === 1 ? "request" : "requests"} waiting</strong>
            <span>Review the request details and requesting client before allowing execution.</span>
          </div>
          <button className="text-button" onClick={() => onNavigate("settings", "permissions")}>Review approvals <ArrowRight size={14} /></button>
        </div>
      ) : null}

      <div className="toolbar analytics-toolbar">
        <span className="subtle-copy">Historical analytics</span>
        <span className="toolbar-spacer" />
        <QuietSelect
          id="analytics-range"
          label="Range"
          value={String(days)}
          onChange={(value) => setDays(Number(value) as 7 | 30)}
          options={[{ value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" }]}
          disabled={!desktop || analyticsLoading}
        />
      </div>
      {analyticsError ? <div className="error-banner"><AlertCircle size={15} /><span>{analyticsError}</span></div> : null}
      {desktop ? (
        <Suspense fallback={<div className="empty-inline">Loading chart components…</div>}>
          <DashboardCharts
            days={days}
            toolDaily={analytics?.history.daily ?? []}
            taskDaily={analytics?.tasks.daily ?? []}
            toolFrequency={analytics?.history.tool_frequency ?? []}
            totalTasks={analytics?.tasks.jobs_in_range ?? 0}
            loading={analyticsLoading || !analytics}
          />
        </Suspense>
      ) : (
        <div className="two-column-grid">
          <EmptyChart title="Tool call frequency" description="Live charts load in the desktop application." />
          <EmptyChart title="Task outcomes" description="Live charts load in the desktop application." />
        </div>
      )}

      <div className="two-column-grid lower-grid">
        <section className="panel">
          <div className="panel-heading">
            <div><h2>Service status</h2><p>Current local agent snapshot</p></div>
            <span className={statusClass(serverStatus)}>{serverStatus}</span>
          </div>
          <div className="key-value-list">
            <div><span>Device</span><strong>{asText(snapshot?.device_name)}</strong></div>
            <div><span>MCP port</span><strong>{asText(snapshot?.port)}</strong></div>
            <div><span>Tunnel</span><strong>{tunnelStatus}</strong></div>
            <div><span>Permission ceiling</span><strong>{permissionLabel(normalizePermission(snapshot?.permission_mode))}</strong></div>
            <div><span>Uptime</span><strong>{snapshot?.uptime_secs ? `${Math.floor(snapshot.uptime_secs / 3600)}h ${Math.floor((snapshot.uptime_secs % 3600) / 60)}m` : "—"}</strong></div>
          </div>
        </section>

        <section className="panel">
          <div className="panel-heading">
            <div><h2>Work in progress</h2><p>Active background tasks reported by the host</p></div>
            <button className="text-button" onClick={() => onNavigate("tasks")}>View tasks <ArrowRight size={14} /></button>
          </div>
          {runningCount > 0 ? (
            <div className="simple-list">
              {activeJobs.slice(0, 4).map((job, index) => (
                <div className="simple-list-row" key={String(job.id ?? index)}>
                  <Terminal size={15} />
                  <div><strong>{asText(job.command ?? job.name, "Background task")}</strong><span>{asText(job.cwd, "Working directory unavailable")}</span></div>
                  <span className={statusClass(job.status ?? "running")}>{asText(job.status, "Running")}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="empty-inline"><CheckCircle2 size={18} /><span>No active tasks reported.</span></div>
          )}
        </section>
      </div>
    </div>
  );
}

/** Copies a pending pairing's 6-digit code and confirms for a moment. */
function PairingCodeCopy({ code, onNotify }: { code: string; onNotify: (message: string) => void }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1600);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      onNotify("Pairing code copied.");
    } catch {
      onNotify("Clipboard access is unavailable; select and copy the code.");
    }
  };
  return (
    <button
      type="button"
      className={`button pairing-copy ${copied ? "copied" : ""}`}
      title="Copy pairing code"
      aria-label={`Copy pairing code ${code}`}
      onClick={() => void copy()}
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
      {copied ? "Copied" : "Copy code"}
    </button>
  );
}

function ConnectionsPage({ snapshot, onTunnel, onTest, busy, onRefresh, onError }: {
  snapshot: StateSnapshot | null;
  onTunnel: () => void;
  onTest: () => void;
  onRefresh: () => void;
  onError: (message: string) => void;
  busy: string | null;
}) {
  const [tab, setTab] = useState<ConnectionTab>("network");
  const oauth = asRecord(snapshot?.oauth);
  const clients = asArray<Record<string, unknown>>(oauth.clients);
  const pairings = asArray<Record<string, unknown>>(oauth.pending_pairings);
  const rejectedRedirects = asArray<RejectedRedirect>(oauth.rejected_redirects);
  const allowedOrigins = asArray<string>(oauth.allowed_redirect_origins);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [deviceName, setDeviceName] = useState(asText(snapshot?.device_name));
  const [port, setPort] = useState(String(snapshot?.port ?? 8765));
  const [hostname, setHostname] = useState(asText(snapshot?.hostname));
  const [tunnelMode, setTunnelMode] = useState<"gateway" | "behind-shared-tunnel">(snapshot?.tunnel_mode === "behind-shared-tunnel" ? "behind-shared-tunnel" : "gateway");
  const [tunnelProtocol, setTunnelProtocol] = useState<"http2" | "quic" | "auto">((snapshot?.tunnel_protocol ?? snapshot?.protocol) === "quic" ? "quic" : (snapshot?.tunnel_protocol ?? snapshot?.protocol) === "auto" ? "auto" : "http2");
  const [bindAddress, setBindAddress] = useState(asText(snapshot?.bind_address, "127.0.0.1"));
  const [tunnelToken, setTunnelTokenValue] = useState("");
  const [revealedApiKey, setRevealedApiKey] = useState("");
  const [manualRedirectUri, setManualRedirectUri] = useState("");
  const [manualClient, setManualClient] = useState<Record<string, unknown> | null>(null);
  const [newOrigin, setNewOrigin] = useState("");

  useEffect(() => {
    setDeviceName(asText(snapshot?.device_name));
    setPort(String(snapshot?.port ?? 8765));
    setHostname(asText(snapshot?.hostname));
    setTunnelMode(snapshot?.tunnel_mode === "behind-shared-tunnel" ? "behind-shared-tunnel" : "gateway");
    const protocol = snapshot?.tunnel_protocol ?? snapshot?.protocol;
    setTunnelProtocol(protocol === "quic" ? "quic" : protocol === "auto" ? "auto" : "http2");
    setBindAddress(asText(snapshot?.bind_address, "127.0.0.1"));
  }, [snapshot?.device_name, snapshot?.port, snapshot?.hostname, snapshot?.tunnel_mode, snapshot?.tunnel_protocol, snapshot?.protocol, snapshot?.bind_address]);

  const performConnectionAction = async (id: string, action: () => Promise<unknown>, success: string): Promise<boolean> => {
    setActionBusy(id);
    try {
      await action();
      onRefresh();
      onError(success);
      return true;
    } catch (error) {
      onError(String(error));
      return false;
    } finally {
      setActionBusy(null);
    }
  };

  const saveNetworkSettings = () => {
    const portValue = Number(port);
    if (!Number.isInteger(portValue) || portValue < 1024 || portValue > 65535) {
      onError("Port must be an integer between 1024 and 65535.");
      return;
    }
    void performConnectionAction("save-connection", () => saveConnection({
      deviceName,
      port: portValue,
      hostname,
      tunnelMode,
      tunnelProtocol,
      bindAddress,
    }), "Connection settings saved.");
  };

  const saveTunnelToken = async () => {
    if (!tunnelToken.trim()) {
      onError("Enter a Cloudflare tunnel token first.");
      return;
    }
    const saved = await performConnectionAction("set-token", () => setTunnelToken(tunnelToken.trim()), "Tunnel token saved.");
    if (saved) setTunnelTokenValue("");
  };

  const removeTunnelToken = async () => {
    const ok = await confirmAction({
      title: "Delete tunnel token?",
      message: "Delete the Cloudflare tunnel token? The tunnel will stop and the public endpoint will be unavailable.",
      confirmLabel: "Delete token",
      tone: "danger",
    });
    if (!ok) return;
    void performConnectionAction("delete-token", deleteTunnelToken, "Tunnel token removed.");
  };

  const revealSharedKey = async () => {
    setActionBusy("reveal-api-key");
    try {
      setRevealedApiKey(await revealApiKey());
    } catch (error) {
      onError(String(error));
    } finally {
      setActionBusy(null);
    }
  };

  const rotateSharedKey = async () => {
    const ok = await confirmAction({
      title: "Regenerate the Bearer API key?",
      message: "Regenerate the shared Bearer API key? All clients using the current key will immediately lose access.",
      confirmLabel: "Regenerate key",
      tone: "danger",
    });
    if (!ok) return;
    setActionBusy("rotate-api-key");
    try {
      setRevealedApiKey(await regenerateApiKey());
      onRefresh();
      onError("Shared API key regenerated. Update connected clients.");
    } catch (error) {
      onError(String(error));
    } finally {
      setActionBusy(null);
    }
  };

  // Revoking a connected client is destructive: ask in the in-app dialog
  // first (window.confirm does not block inside Tauri).
  const revokeClient = async (id: string, name: string) => {
    const ok = await confirmAction({
      title: "Revoke OAuth client?",
      message: `Revoke "${name}"?\n\nAll of its authorization codes, access tokens and refresh tokens will stop working immediately. The client will need to connect again.`,
      confirmLabel: "Revoke client",
      tone: "danger",
    });
    if (!ok) return;
    await performConnectionAction(`revoke-${id}`, () => revokeOAuthClient(id), "OAuth client revoked.");
  };

  const copySecret = async (secret: string) => {
    try {
      await navigator.clipboard.writeText(secret);
      onError("Secret copied to clipboard.");
    } catch {
      onError("Clipboard access is unavailable; select and copy the displayed value.");
    }
  };

  const createManualClient = async () => {
    if (!manualRedirectUri.trim()) {
      onError("Enter a redirect URI for the manual OAuth client.");
      return;
    }
    setActionBusy("create-manual-client");
    try {
      const result = asRecord(await createManualOAuthClient(manualRedirectUri.trim()));
      setManualClient(result);
      onRefresh();
      onError("Manual OAuth client created. Copy its secret now; it is returned only once.");
    } catch (error) {
      onError(String(error));
    } finally {
      setActionBusy(null);
    }
  };

  // Approve an origin seen in a blocked registration attempt (or typed in).
  const allowOrigin = async (origin: string) => {
    const value = origin.trim();
    if (!value) return;
    const saved = await performConnectionAction(
      `allow-origin-${value}`,
      () => allowOAuthRedirectOrigin(value),
      `Redirect origin allowed: ${value}. Retry the connection in the client.`,
    );
    if (saved) setNewOrigin("");
  };

  const removeOrigin = async (origin: string) => {
    await performConnectionAction(
      `remove-origin-${origin}`,
      () => removeOAuthRedirectOrigin(origin),
      `Redirect origin removed: ${origin}.`,
    );
  };

  const clearRejected = async () => {
    await performConnectionAction(
      "clear-rejected",
      () => clearOAuthRejectedRedirects(),
      "Blocked connection attempts cleared.",
    );
  };

  /** `host` for a whole-host approval, `host/path` for the exact callback. */
  const originOf = (entry: RejectedRedirect) =>
    [asText(entry.host, ""), asText(entry.path, "")].filter(Boolean).join("");

  return (
    <div className="page-stack">
      <PageHeading title="Connections" description="Configure network exposure and inspect how AI clients authenticate." />
      <div className="tab-bar">
        <button className={tab === "network" ? "active" : ""} onClick={() => setTab("network")}>Network & tunnel</button>
        <button className={tab === "clients" ? "active" : ""} onClick={() => setTab("clients")}>AI clients</button>
      </div>
      {tab === "network" ? (
        <div className="two-column-grid">
          <section className="panel">
            <div className="panel-heading"><div><h2>Device & listener</h2><p>Current server configuration</p></div><span className={statusClass(snapshot?.server_status)}>{asText(snapshot?.server_status, "Unknown")}</span></div>
            <div className="config-form-grid">
              <label><span>Device name</span><input className="field-input" value={deviceName} onChange={(event) => setDeviceName(event.target.value)} disabled={!!busy || !!actionBusy} /></label>
              <label><span>Local port</span><input className="field-input" type="number" min={1024} max={65535} value={port} onChange={(event) => setPort(event.target.value)} disabled={!!busy || !!actionBusy} /></label>
              <label className="span-two"><span>Public hostname</span><input className="field-input" value={hostname} onChange={(event) => setHostname(event.target.value)} placeholder="agent.example.com" disabled={!!busy || !!actionBusy} /></label>
              <label><span>Deployment mode</span>
                <select className="field-select full-width" value={tunnelMode} onChange={(event) => setTunnelMode(event.target.value as "gateway" | "behind-shared-tunnel")} disabled={!!busy || !!actionBusy}>
                  <option value="gateway">Gateway</option><option value="behind-shared-tunnel">Behind shared tunnel</option>
                </select>
              </label>
              <label><span>Tunnel protocol</span>
                <select className="field-select full-width" value={tunnelProtocol} onChange={(event) => setTunnelProtocol(event.target.value as "http2" | "quic" | "auto")} disabled={!!busy || !!actionBusy}>
                  <option value="http2">HTTP/2</option><option value="quic">QUIC</option><option value="auto">Auto</option>
                </select>
              </label>
              <label className="span-two"><span>Bind address</span><input className="field-input" value={bindAddress} onChange={(event) => setBindAddress(event.target.value)} disabled={!!busy || !!actionBusy} /></label>
            </div>
            <div className="panel-actions">
              <button className="button primary" onClick={saveNetworkSettings} disabled={!!busy || !!actionBusy}>
                {actionBusy === "save-connection" ? <LoaderCircle size={14} className="spin" /> : <Check size={14} />} Save connection
              </button>
            </div>
            <p className="muted-note">Changing the port or bind address restarts the local listener. Check the port and tunnel ingress before saving.</p>
          </section>
          <section className="panel">
            <div className="panel-heading"><div><h2>Tunnel runtime</h2><p>Cloudflare tunnel supervisor</p></div><span className={statusClass(asRecord(snapshot?.tunnel).status)}>{asText(asRecord(snapshot?.tunnel).status, "Unknown")}</span></div>
            <div className="key-value-list">
              <div><span>Enabled</span><strong>{snapshot?.tunnel_enabled ? "Yes" : "No"}</strong></div>
              <div><span>Cloudflared</span><strong>{asText(asRecord(snapshot?.cloudflared).status, "Not reported")}</strong></div>
              <div><span>Token</span><strong>{snapshot?.has_token ? "Configured" : "Not configured"}</strong></div>
            </div>
            <label className="field-label" htmlFor="tunnel-token">Cloudflare tunnel token</label>
            <input id="tunnel-token" className="field-input full-width" type="password" autoComplete="new-password" value={tunnelToken} onChange={(event) => setTunnelTokenValue(event.target.value)} placeholder={snapshot?.has_token ? "Enter to replace the saved token" : "Paste tunnel token"} disabled={!!busy || !!actionBusy || tunnelMode === "behind-shared-tunnel"} />
            <div className="panel-actions">
              <button className="button" onClick={() => void saveTunnelToken()} disabled={!!busy || !!actionBusy || !tunnelToken.trim() || tunnelMode === "behind-shared-tunnel"}>
                {actionBusy === "set-token" ? <LoaderCircle size={14} className="spin" /> : <Check size={14} />} Save token
              </button>
              <button className="button" onClick={() => void removeTunnelToken()} disabled={!!busy || !!actionBusy || !snapshot?.has_token || tunnelMode === "behind-shared-tunnel"}>
                <Trash2 size={14} /> Delete token
              </button>
            </div>
            {tunnelMode === "behind-shared-tunnel" ? <p className="muted-note">This device uses a shared gateway tunnel. Do not configure the gateway token on this machine.</p> : null}
            <div className="panel-actions">
              <button className="button" onClick={onTunnel} disabled={!!busy || !!actionBusy}>{snapshot?.tunnel_enabled ? <Pause size={15} /> : <Play size={15} />}{snapshot?.tunnel_enabled ? "Stop tunnel" : "Start tunnel"}</button>
              <button className="button primary" onClick={onTest} disabled={!!busy || !!actionBusy}><Wifi size={15} />Test connection</button>
            </div>
          </section>
        </div>
      ) : (
        <div className="page-stack">
          <div className="two-column-grid">
            <section className="panel">
              <div className="panel-heading"><div><h2>MCP endpoint</h2><p>Streamable HTTP endpoint</p></div></div>
              <div className="endpoint-box">{snapshot?.hostname ? `https://${snapshot.hostname}/mcp` : `http://127.0.0.1:${snapshot?.port ?? "—"}/mcp`}</div>
              <div className="key-value-list">
                <div><span>OAuth clients</span><strong>{clients.length}</strong></div>
                <div><span>Pending pairings</span><strong>{pairings.length}</strong></div>
                <div><span>Shared Bearer key</span><strong>{asText(snapshot?.api_key_masked, "Not exposed")}</strong></div>
              </div>
              <div className="panel-actions">
                {!revealedApiKey ? <button className="button" onClick={() => void revealSharedKey()} disabled={!!actionBusy}>{actionBusy === "reveal-api-key" ? <LoaderCircle size={14} className="spin" /> : <Eye size={14} />} Reveal API key</button> : <button className="button" onClick={() => setRevealedApiKey("")}><EyeOff size={14} /> Hide key</button>}
                <button className="button danger-button" onClick={() => void rotateSharedKey()} disabled={!!actionBusy}>{actionBusy === "rotate-api-key" ? <LoaderCircle size={14} className="spin" /> : <RotateCcw size={14} />} Regenerate key</button>
              </div>
              {revealedApiKey ? <><div className="secret-value">{revealedApiKey}</div><div className="panel-actions"><button className="button" onClick={() => void copySecret(revealedApiKey)}><Copy size={14} /> Copy key</button></div></> : null}
              <p className="muted-note">This Bearer key is shared by API-key clients. Regenerating it immediately invalidates the previous key.</p>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <div><h2>Pending pairings</h2><p>Codes waiting for owner approval in the connected client flow.</p></div>
                <div className="panel-meta">
                  <span className="live-tag" title="Updates automatically while this page is open"><span className="live-dot" />Live</span>
                  <span className="count-pill">{pairings.length}</span>
                </div>
              </div>
              {pairings.length ? pairings.map((pairing, index) => {
                const id = asText(pairing.id, String(index));
                const code = asText(pairing.code, "");
                return <div className="simple-list-row" key={id}>
                  <ShieldCheck size={16} />
                  <div><strong>{asText(pairing.client_name, "AI client")}</strong><span>Code: <strong className="pairing-code">{asText(pairing.code)}</strong> · expires in {asText(pairing.expires_in_secs, "—")}s</span></div>
                  {code ? <PairingCodeCopy code={code} onNotify={onError} /> : null}
                  <button className="icon-button" title="Cancel pairing" aria-label="Cancel pairing" disabled={!!actionBusy} onClick={() => void performConnectionAction(`cancel-${id}`, () => cancelPairing(id), "Pairing cancelled.")}><X size={15} /></button>
                </div>;
              }) : <div className="empty-inline"><CircleHelp size={18} />No pending pairings.</div>}
            </section>
          </div>
          {rejectedRedirects.length ? (
            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h2>Blocked connection attempts</h2>
                  <p>A client tried to register a callback this server does not accept yet. Allow the origin to let it through — the 6-digit pairing code is still required.</p>
                </div>
                <div className="panel-meta">
                  <span className="live-tag" title="Updates automatically while this page is open"><span className="live-dot" />Live</span>
                  <span className="count-pill">{rejectedRedirects.length}</span>
                </div>
              </div>
              {rejectedRedirects.map((entry, index) => {
                const full = originOf(entry);
                const host = asText(entry.host, "");
                const clientName = asText(entry.client_name, "");
                const count = typeof entry.count === "number" ? entry.count : 1;
                return (
                  <div className="simple-list-row" key={`${full}-${index}`}>
                    <ShieldAlert size={16} />
                    <div>
                      <strong>{full || "Unknown redirect"}</strong>
                      <span>
                        {clientName ? `${clientName} · ` : ""}
                        {count > 1 ? `${count} attempts · ` : ""}
                        last seen {formatRelative(entry.last_seen)}
                      </span>
                    </div>
                    <button className="button" disabled={!!actionBusy} onClick={() => void allowOrigin(full)}>Allow this origin</button>
                    {entry.path ? (
                      <button className="button" disabled={!!actionBusy} title="Allow any path on this host (less strict)" onClick={() => void allowOrigin(host)}>Allow whole host</button>
                    ) : null}
                  </div>
                );
              })}
              <div className="panel-actions">
                <button className="button" disabled={!!actionBusy} onClick={() => void clearRejected()}>Clear list</button>
              </div>
              <p className="muted-note">Blocked attempts are kept in memory only (1 h). The durable record stays in Tool History as <code>auth_failure</code>.</p>
            </section>
          ) : null}
          <section className="panel">
            <div className="panel-heading"><div><h2>OAuth redirect origins</h2><p>Where an authorization code may be delivered. Built-in clients are always allowed; add an origin only for a client you trust.</p></div></div>
            <div className="origin-chips">
              {["oauth-redirect.googleusercontent.com", "chatgpt.com", "grok.com"].map((host) => (
                <span className="origin-chip builtin" key={host} title="Built in"><ShieldCheck size={12} />{host}</span>
              ))}
              {allowedOrigins.map((origin) => (
                <span className="origin-chip" key={origin}>
                  {origin}
                  <button className="origin-remove" aria-label={`Remove ${origin}`} title="Remove" disabled={!!actionBusy} onClick={() => void removeOrigin(origin)}><X size={12} /></button>
                </span>
              ))}
              {!allowedOrigins.length ? <span className="muted-note">No owner-added origins yet.</span> : null}
            </div>
            <div className="inline-field origin-add">
              <input
                className="field-input"
                style={{ flex: "1 1 260px" }}
                value={newOrigin}
                onChange={(event) => setNewOrigin(event.target.value)}
                onKeyDown={(event) => { if (event.key === "Enter") void allowOrigin(newOrigin); }}
                placeholder="example.com or example.com/oauth-callback"
                disabled={!!actionBusy}
              />
              <button className="button" onClick={() => void allowOrigin(newOrigin)} disabled={!!actionBusy || !newOrigin.trim()}>Add origin</button>
              <button className="button" title="Allow any path on grok.com" onClick={() => void allowOrigin("grok.com")} disabled={!!actionBusy}>Add Grok</button>
            </div>
            <p className="muted-note">Hosts are matched exactly (no wildcards); <code>example.com/oauth</code> also covers paths under it. Loopback (<code>localhost:3000</code>) is accepted over http for local development only.</p>
          </section>
          <section className="panel">
            <div className="panel-heading"><div><h2>Connected OAuth clients</h2><p>Revoke clients to remove their authorization codes and tokens immediately.</p></div><span className="count-pill">{clients.length}</span></div>
            {clients.length ? clients.map((client, index) => {
              const id = asText(client.client_id, String(index));
              return <div className="simple-list-row" key={id}>
                <ShieldCheck size={16} />
                <div><strong>{asText(client.name ?? client.client_name, "OAuth client")}</strong><span>{id} · {client.manual ? "Manual client" : "Dynamic registration"} · {client.approved ? "Approved" : "Not approved"}</span></div>
                <span className={statusClass(client.approved ? "active" : "pending")}>{client.approved ? "Approved" : "Pending"}</span>
                <button className="button danger-button" onClick={() => void revokeClient(id, asText(client.name ?? client.client_name, "OAuth client"))} disabled={!!actionBusy}><Trash2 size={14} /> Revoke</button>
              </div>;
            }) : <div className="empty-inline"><CircleHelp size={18} />No OAuth clients registered.</div>}
          </section>
          <section className="panel">
            <div className="panel-heading"><div><h2>Manual OAuth client</h2><p>Fallback for clients that cannot complete dynamic registration (Gemini, ChatGPT, Grok). The secret is returned once.</p></div></div>
            <div className="inline-field">
              <input className="field-input" style={{ flex: "1 1 320px" }} value={manualRedirectUri} onChange={(event) => setManualRedirectUri(event.target.value)} placeholder="https://oauth-redirect.googleusercontent.com/r/..." disabled={!!actionBusy} />
              <button className="button primary" onClick={() => void createManualClient()} disabled={!!actionBusy || !manualRedirectUri.trim()}>{actionBusy === "create-manual-client" ? <LoaderCircle size={14} className="spin" /> : <Plus size={14} />} Create client</button>
            </div>
            {manualClient ? (
              <div className="manual-client-secret">
                <div className="panel-heading"><div><h3>Client created — copy these values now</h3><p>The client secret is stored as a hash and cannot be retrieved again.</p></div><button className="text-button" onClick={() => setManualClient(null)}>Hide</button></div>
                <label className="field-label">Client ID</label><div className="secret-value">{asText(manualClient.client_id)}</div>
                <div className="panel-actions"><button className="button" onClick={() => void copySecret(asText(manualClient.client_id))}><Copy size={14} /> Copy client ID</button></div>
                <label className="field-label">Client secret</label><div className="secret-value">{asText(manualClient.client_secret)}</div>
                <div className="panel-actions"><button className="button" onClick={() => void copySecret(asText(manualClient.client_secret))}><Copy size={14} /> Copy client secret</button></div>
                <p className="muted-note">Redirect URI: {asText(manualClient.redirect_uri)}</p>
              </div>
            ) : null}
          </section>
        </div>
      )}
    </div>
  );
}

function ProjectsPage({ snapshot, onRefresh, onTrust, onDefault, onPermission, onSandbox, onRemove, onError, busy }: {
  snapshot: StateSnapshot | null;
  onRefresh: () => Promise<void>;
  onTrust: (project: ProjectRecord, trusted: boolean) => void;
  onDefault: (project: ProjectRecord) => void;
  onPermission: (project: ProjectRecord, mode: ProjectPermissionOverride) => void;
  onSandbox: (project: ProjectRecord, mode: "inherit" | SandboxMode) => void;
  onRemove: (project: ProjectRecord) => void;
  onError: (message: string) => void;
  busy: string | null;
}) {
  const projects = asArray<ProjectRecord>(snapshot?.projects);
  const [selected, setSelected] = useState<string>("");
  const [adding, setAdding] = useState(false);

  const registerProject = async () => {
    setAdding(true);
    try {
      const path = await pickFolder(asText(projects.find((project) => project.id === selected)?.path, "") || null);
      if (!path) return;
      const created = asRecord(await addProject(path));
      await onRefresh();
      if (typeof created.id === "string") setSelected(created.id);
      onError("Project registered.");
    } catch (error) {
      onError(String(error));
    } finally {
      setAdding(false);
    }
  };

  const toggleTrust = async (project: ProjectRecord) => {
    const nextTrust = !project.trusted || Boolean(project.mcp_config_changed);
    const serverDetails = asArray<{ name: string; transport: string; command?: string | null }>(project.mcp_server_details);
    let ok: boolean;
    if (nextTrust) {
      const serverList = serverDetails.length
        ? serverDetails.map((server) => `• ${server.name} · ${server.transport}${server.command ? ` · ${server.command}` : ""}`).join("\n")
        : "No MCP servers are declared in this project configuration.";
      const reason = project.mcp_config_changed
        ? "The trusted MCP configuration changed since the last approval. Re-trusting approves this new configuration."
        : "Trusting this project allows its declared MCP servers to be launched and execute tools when an agent uses them.";
      ok = await confirmAction({
        title: project.mcp_config_changed ? "Re-trust changed MCP configuration?" : "Trust project MCP servers?",
        message: `Trust MCP configuration for "${asText(project.name, project.id)}"?\n\n${reason}\n\nDeclared servers:\n${serverList}\n\nNever trust a project whose MCP configuration you have not reviewed.`,
        confirmLabel: project.mcp_config_changed ? "Re-trust configuration" : "Trust MCP config",
        tone: "danger",
      });
    } else {
      ok = await confirmAction({
        title: "Revoke MCP trust?",
        message: `Revoke MCP trust for "${asText(project.name, project.id)}"? Project-scoped MCP servers will no longer be available to agents.`,
        confirmLabel: "Revoke trust",
        tone: "danger",
      });
    }
    if (!ok) return;
    onTrust(project, nextTrust);
  };

  const removeSelected = async (project: ProjectRecord) => {
    const ok = await confirmAction({
      title: "Remove project?",
      message: `Remove "${asText(project.name, project.id)}" from agent-hands? This removes the registration only; it does not delete project files.`,
      confirmLabel: "Remove project",
      tone: "danger",
    });
    if (ok) onRemove(project);
  };
  useEffect(() => {
    if (selected && projects.some((project) => project.id === selected)) return;
    setSelected(projects[0]?.id ?? "");
  }, [projects, selected]);
  const active = projects.find((project) => project.id === selected) ?? projects[0];
  const globalMode = normalizePermission(snapshot?.permission_mode);
  const effectiveMode = normalizePermission(active?.effective_permission_mode ?? globalMode);
  const globalSandbox = normalizeSandbox(snapshot?.sandbox_mode);
  const effectiveSandbox = normalizeSandbox(active?.effective_sandbox_mode ?? globalSandbox);
  return (
    <div className="page-stack">
      <PageHeading title="Projects" description="Register workspaces, manage trust and set project permission and sandbox overrides.">
        <button className="button primary" onClick={() => void registerProject()} disabled={!!busy || adding}>{adding ? <LoaderCircle size={14} className="spin" /> : <Plus size={14} />} Register project</button>
      </PageHeading>
      <div className="split-view">
        <section className="panel project-list">
          <div className="panel-heading"><div><h2>Workspaces</h2><p>{projects.length === 1 ? "1 registered project" : `${projects.length} registered projects`}</p></div></div>
          {projects.map((project) => (
            <button key={project.id} className={`project-list-item ${active?.id === project.id ? "selected" : ""}`} onClick={() => setSelected(project.id)}>
              <FolderKanban size={17} />
              <span><strong>{asText(project.name, project.id)}</strong><small>{asText(project.path)}</small></span>
              <ChevronRight size={15} />
            </button>
          ))}
          {!projects.length ? <div className="empty-inline">No projects yet. Register a folder to add it here.</div> : null}
        </section>
        <section className="panel">
          <div className="panel-heading"><div><h2>{active ? asText(active.name, active.id) : "Project detail"}</h2><p>Selected workspace</p></div></div>
          {active ? (
            <>
              <div className="key-value-list">
                <div><span>Path</span><strong>{asText(active.path)}</strong></div>
                <div><span>MCP trust</span><strong>{active.mcp_config_changed ? "Config changed · re-trust required" : active.trusted ? "Trusted" : "Not trusted"}</strong></div>
                <div><span>Default project</span><strong>{snapshot?.default_project_id === active.id ? "Yes" : "No"}</strong></div>
              </div>
              <div className="panel-actions">
                <button className="button" onClick={() => void toggleTrust(active)} disabled={!!busy}>
                  <Shield size={15} /> {active.mcp_config_changed ? "Review & re-trust" : active.trusted ? "Revoke trust" : "Trust MCP config"}
                </button>
                <button className="button" onClick={() => onDefault(active)} disabled={!!busy || snapshot?.default_project_id === active.id}>
                  Set as default
                </button>
                <button className="button danger-button" onClick={() => void removeSelected(active)} disabled={!!busy}>
                  <Trash2 size={14} /> Remove
                </button>
              </div>
              {asArray<{ name: string; transport: string; command?: string | null }>(active.mcp_server_details).length ? (
                <div className="project-mcp-list">
                  <span className="field-label">Declared MCP servers</span>
                  {asArray<{ name: string; transport: string; command?: string | null }>(active.mcp_server_details).map((server) => (
                    <span className="server-name" key={server.name}>
                      <Network size={12} />
                      <strong>{server.name}</strong>
                      <small>{server.transport}{server.command ? ` · ${server.command}` : ""}</small>
                    </span>
                  ))}
                  <p className="muted-note">Only executable basename and transport are displayed. Arguments, full paths, URLs, headers and environment values are never included. Review the source MCP configuration before granting trust.</p>
                </div>
              ) : null}
              <div className="project-permission">
                <label className="field-label" htmlFor="project-permission">Project permission override</label>
                <select
                  id="project-permission"
                  className="field-select full-width"
                  value={String(active.permission_override ?? "inherit")}
                  onChange={(event) => onPermission(active, event.target.value as ProjectPermissionOverride)}
                  disabled={!!busy}
                >
                  <option value="inherit">Inherit global</option>
                  <option value="read-only">Read-only</option>
                  <option value="normal">Normal</option>
                  <option value="full">Full</option>
                </select>
                <div className="permission-summary">
                  <span>Effective permission</span>
                  <strong>{permissionLabel(effectiveMode)}</strong>
                  <small>Global default: {permissionLabel(globalMode)}. A project setting overrides it.</small>
                </div>
              </div>
              <div className="project-permission">
                <label className="field-label" htmlFor="project-sandbox">Project sandbox override</label>
                <select
                  id="project-sandbox"
                  className="field-select full-width"
                  value={normalizeSandboxOverride(active.sandbox_override)}
                  onChange={(event) => onSandbox(active, event.target.value as "inherit" | SandboxMode)}
                  disabled={!!busy}
                >
                  <option value="inherit">Inherit global</option>
                  <option value="managed">ON</option>
                  <option value="disabled">OFF ⚠</option>
                </select>
                <div className="permission-summary">
                  <span>Effective sandbox</span>
                  <strong>{sandboxLabel(effectiveSandbox)}</strong>
                  <small>Global default: {sandboxLabel(globalSandbox)}. A project setting overrides it.</small>
                </div>
                {effectiveSandbox === "disabled" ? (
                  <div className="policy-note">
                    <TriangleAlert size={16} />
                    <div><strong>Sandbox disabled</strong><span>Spawned commands run without the agent-hands OS sandbox. Use only for trusted projects.</span></div>
                  </div>
                ) : null}
              </div>
            </>
          ) : null}
        </section>
      </div>
    </div>
  );
}

function TasksPage({ desktop, onError }: { desktop: boolean; onError: (message: string) => void }) {
  const [result, setResult] = useState<PageResult<JobRecord> | null>(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<JobRecord | null>(null);
  const [output, setOutput] = useState<string>("");
  const [filter, setFilter] = useState("");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [busyId, setBusyId] = useState<string | null>(null);
  const selectedRef = useRef<JobRecord | null>(null);
  useEffect(() => { selectedRef.current = selected; }, [selected]);

  const readOutput = useCallback(async (id: string): Promise<string | null> => {
    try {
      const detail = await getJobOutput(id);
      const record = asRecord(detail);
      return asText(record.output ?? record.stdout ?? record.text, JSON.stringify(detail, null, 2));
    } catch {
      return null;
    }
  }, []);

  const load = useCallback(async (options?: { quiet?: boolean }) => {
    if (!desktop) return;
    const quiet = options?.quiet === true;
    if (!quiet) setLoading(true);
    try {
      const next = await getJobs(page, pageSize, filter);
      setResult(next);
      const current = selectedRef.current;
      if (current) {
        const updated = next.items.find((item) => item.id === current.id) ?? null;
        if (!updated) {
          selectedRef.current = null;
          setSelected(null);
        } else if (updated.status !== current.status) {
          // The task moved between states (e.g. running -> done): refresh the
          // selected detail and captured output along with the row.
          selectedRef.current = updated;
          setSelected(updated);
          const nextOutput = await readOutput(updated.id);
          if (nextOutput !== null) setOutput(nextOutput);
        }
      }
    } catch (error) {
      if (!quiet) onError(String(error));
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [desktop, filter, onError, page, pageSize, readOutput]);

  useEffect(() => { void load(); }, [load]);

  // Live list: poll quietly so new tasks and status changes appear in place.
  const reloadQuietly = useCallback(() => { void load({ quiet: true }); }, [load]);
  useLiveReload(reloadQuietly, LIVE_LIST_POLL_MS, desktop);

  const choose = async (job: JobRecord) => {
    selectedRef.current = job;
    setSelected(job);
    setOutput("");
    try {
      const detail = await getJobOutput(job.id);
      const record = asRecord(detail);
      setOutput(asText(record.output ?? record.stdout ?? record.text, JSON.stringify(detail, null, 2)));
    } catch (error) {
      onError(String(error));
    }
  };

  const stop = async () => {
    if (!selected) return;
    setBusyId(selected.id);
    try {
      await killJob(selected.id);
      await load();
      onError("Task termination requested.");
    } catch (error) {
      onError(String(error));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="page-stack">
      <PageHeading title="Tasks" description="Inspect background processes launched through the agent." />
      {!desktop ? <PreviewNotice /> : null}
      <div className="toolbar">
        <select className="field-select" value={filter} onChange={(event) => { setPage(0); setFilter(event.target.value); }}>
          <option value="">All statuses</option><option value="running">Running</option><option value="done">Completed</option><option value="failed">Failed</option><option value="killed">Killed</option>
        </select>
        <span className="toolbar-spacer" />
        {loading ? <span className="inline-loading"><LoaderCircle size={14} className="spin" />Loading</span> : null}
      </div>
      <div className="split-view">
        <section className="panel table-panel">
          <div className="table-scroll tasks-table-scroll">
            <table className="tasks-table">
              <colgroup><col className="tasks-col-command" /><col className="tasks-col-status" /><col className="tasks-col-exit" /><col className="tasks-col-started" /></colgroup>
              <thead><tr><th>Task</th><th>Status</th><th>Exit code</th><th>Started</th></tr></thead>
              <tbody>
                {result?.items.map((job) => (
                  <tr key={job.id} className={selected?.id === job.id ? "row-selected" : ""} onClick={() => void choose(job)}>
                    <td className="task-command-cell"><strong title={asText(job.command, job.id)}>{asText(job.command, job.id)}</strong><small title={asText(job.cwd)}>{asText(job.cwd)}</small></td>
                    <td><span className={statusClass(job.status)}>{asText(job.status)}</span></td>
                    <td>{job.exit_code ?? "—"}</td>
                    <td className="cell-time" title={formatTimestampLong(job.started_at ?? job.started_time)}>{formatRelative(job.started_at ?? job.started_time)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!result?.items.length ? <div className="empty-inline">{loading ? "Loading tasks…" : "No tasks for this filter."}</div> : null}
          </div>
          <Suspense fallback={null}>
            <Pagination
              page={page}
              pageSize={pageSize}
              total={result?.total ?? 0}
              onPageChange={setPage}
              onPageSizeChange={(size) => { setPageSize(size); setPage(0); }}
              disabled={loading}
            />
          </Suspense>
        </section>
        <section className="panel detail-panel">
          <div className="panel-heading"><div><h2>{selected ? asText(selected.command, selected.id) : "Task details"}</h2><p>{selected ? selected.id : "Choose a task from the list"}</p></div>
            {selected && String(selected.status).toLowerCase() === "running" ? <button className="button danger-button" onClick={() => void stop()} disabled={busyId === selected.id}>{busyId === selected.id ? "Stopping…" : "Kill task"}</button> : null}
          </div>
          {selected ? <div className="log-view">{output || "Loading task output…"}</div> : <div className="empty-inline tall">Select a task to inspect its details and captured output.</div>}
        </section>
      </div>
    </div>
  );
}

function HistoryPage({ desktop, onError }: { desktop: boolean; onError: (message: string) => void }) {
  const [result, setResult] = useState<PageResult<HistoryRecord> | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [principal, setPrincipal] = useState("");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [selected, setSelected] = useState<HistoryRecord | null>(null);
  const [detail, setDetail] = useState<Record<string, unknown> | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const detailRequest = useRef(0);

  const load = useCallback(async (options?: { quiet?: boolean }) => {
    if (!desktop) return;
    const quiet = options?.quiet === true;
    if (!quiet) setLoading(true);
    try {
      const next = await getHistory(page, pageSize, query, status, "", principal);
      setResult(next);
    } catch (error) {
      if (!quiet) onError(String(error));
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [desktop, onError, page, pageSize, principal, query, status]);

  useEffect(() => { void load(); }, [load]);

  // Live list: poll quietly so newly recorded tool calls appear without a
  // manual search, and refresh the moment the window regains focus.
  const reloadQuietly = useCallback(() => { void load({ quiet: true }); }, [load]);
  useLiveReload(reloadQuietly, LIVE_LIST_POLL_MS, desktop);

  const choose = async (item: HistoryRecord) => {
    const requestId = ++detailRequest.current;
    setSelected(item);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    try {
      const next = await getHistoryDetail(item.id);
      if (requestId !== detailRequest.current) return;
      setDetail(asRecord(next));
    } catch (error) {
      if (requestId !== detailRequest.current) return;
      setDetailError(String(error));
    } finally {
      if (requestId === detailRequest.current) setDetailLoading(false);
    }
  };

  const closeDetail = useCallback(() => {
    detailRequest.current += 1;
    setSelected(null);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(false);
  }, []);

  return (
    <div className="page-stack">
      <PageHeading title="Tool History" description="Search recorded MCP calls and inspect their redacted arguments, outputs and errors." />
      {!desktop ? <PreviewNotice /> : null}
      <div className="toolbar">
        <div className="search-field"><Search size={15} /><input value={query} onChange={(event) => { setPage(0); setQuery(event.target.value); }} onKeyDown={(event) => { if (event.key === "Enter") void load(); }} placeholder="Search tool, arguments, path or output" /></div>
        <select className="field-select" value={status} onChange={(event) => { setPage(0); setStatus(event.target.value); }}>
          <option value="">All statuses</option><option value="running">Running</option><option value="ok">Success</option><option value="error">Error</option><option value="denied">Denied</option><option value="paused">Paused</option><option value="auth_failure">Auth failure</option><option value="approval_timeout">Approval timeout</option><option value="cancelled">Cancelled</option>
        </select>
        <input className="field-input principal-filter" value={principal} onChange={(event) => { setPage(0); setPrincipal(event.target.value); }} onKeyDown={(event) => { if (event.key === "Enter") void load(); }} placeholder="Filter principal" />
        <button className="button" onClick={() => void load()} disabled={loading || !desktop}>Search</button>
        <span className="toolbar-spacer" />
        {loading ? <span className="inline-loading"><LoaderCircle size={14} className="spin" />Loading</span> : null}
      </div>
      <section className="panel table-panel">
        <div className="table-scroll">
          <table>
            <thead><tr><th>Time</th><th>Started at</th><th>Tool</th><th>Summary</th><th className="history-status-column">Status</th><th>Duration</th></tr></thead>
            <tbody>
              {result?.items.map((item) => (
                <tr key={item.id} className={selected?.id === item.id ? "row-selected" : ""} onClick={() => void choose(item)}>
                  <td className="cell-time" title={formatTimestampLong(item.ts ?? item.time)}>{formatTimestamp(item.ts ?? item.time)}</td>
                  <td className="cell-time" title={formatTimestampLong(item.started_at)}>{formatRelative(item.started_at)}</td>
                  <td><code>{asText(item.tool)}</code></td>
                  <td>{asText(item.summary)}</td>
                  <td className="history-status-column"><span className={statusClass(item.status)}>{asText(item.status)}</span></td>
                  <td>{item.status === "running" ? "-" : formatDuration(item.duration_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!result?.items.length ? <div className="empty-inline">{loading ? "Loading history…" : "No history records match this filter."}</div> : null}
        </div>
        <Suspense fallback={null}>
          <Pagination
            page={page}
            pageSize={pageSize}
            total={result?.total ?? 0}
            onPageChange={setPage}
            onPageSizeChange={(size) => { setPageSize(size); setPage(0); }}
            disabled={loading}
          />
        </Suspense>
      </section>
      {selected ? (
        <Suspense fallback={null}>
          <ToolCallModal
            record={selected}
            detail={detail}
            loading={detailLoading}
            error={detailError}
            onClose={closeDetail}
            formatAbsolute={formatTimestampLong}
            formatRelative={formatRelative}
          />
        </Suspense>
      ) : null}
    </div>
  );
}

function SettingsPage({ snapshot, desktop, onSnapshot, onError, initialTab }: {
  snapshot: StateSnapshot | null;
  desktop: boolean;
  onSnapshot: (next: StateSnapshot) => void;
  onError: (message: string) => void;
  initialTab: SettingsTab;
}) {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  useEffect(() => setTab(initialTab), [initialTab]);
  const [mode, setMode] = useState<PermissionMode>(normalizePermission(snapshot?.permission_mode));
  const [sandboxMode, setSandboxModeValue] = useState<SandboxMode>(normalizeSandbox(snapshot?.sandbox_mode));
  const [roots, setRoots] = useState<string[]>(asArray<string>(snapshot?.allowed_roots));
  const [approvalTimeout, setApprovalTimeout] = useState<number>(snapshot?.approval_timeout_secs ?? 120);
  const [autostart, setAutostartValue] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savingSandbox, setSavingSandbox] = useState(false);
  const [savingTimeout, setSavingTimeout] = useState(false);
  const [revealedFileKey, setRevealedFileKey] = useState("");
  const [fileKeyBusy, setFileKeyBusy] = useState(false);
  const [mcpProbe, setMcpProbe] = useState<McpProbeResult | null>(null);
  const [probingMcp, setProbingMcp] = useState(false);
  const [cleanupBusy, setCleanupBusy] = useState<string | null>(null);

  useEffect(() => {
    setMode(normalizePermission(snapshot?.permission_mode));
    setSandboxModeValue(normalizeSandbox(snapshot?.sandbox_mode));
    setRoots(asArray<string>(snapshot?.allowed_roots));
    setApprovalTimeout(snapshot?.approval_timeout_secs ?? 120);
  }, [snapshot?.permission_mode, snapshot?.sandbox_mode, snapshot?.allowed_roots, snapshot?.approval_timeout_secs]);

  useEffect(() => {
    if (!desktop) return;
    void getAutostart().then(setAutostartValue).catch((error) => onError(String(error)));
  }, [desktop, onError]);

  const save = async () => {
    setSaving(true);
    try {
      await savePermissions(mode, roots);
      const next = await getState();
      onSnapshot(next);
      onError("Global permission policy saved.");
    } catch (error) {
      onError(String(error));
    } finally {
      setSaving(false);
    }
  };

  const saveSandbox = async () => {
    if (sandboxMode === "disabled") {
      const ok = await confirmAction({
        title: "Disable sandbox?",
        message: "Commands executed by the agent will no longer be restricted by the agent-hands OS sandbox. The agent may access files and run processes outside the sandbox boundary.",
        confirmLabel: "Disable Sandbox",
        tone: "danger",
      });
      if (!ok) return;
    }
    setSavingSandbox(true);
    try {
      await setSandboxMode(sandboxMode);
      const next = await getState();
      onSnapshot(next);
      onError(sandboxMode === "disabled" ? "Sandbox disabled. Commands now run without the OS sandbox." : "Global sandbox policy saved.");
    } catch (error) {
      onError(String(error));
    } finally {
      setSavingSandbox(false);
    }
  };

  const saveTimeout = async () => {
    setSavingTimeout(true);
    try {
      await saveApprovalTimeout(approvalTimeout);
      const next = await getState();
      onSnapshot(next);
      onError("Approval timeout saved.");
    } catch (error) {
      onError(String(error));
    } finally {
      setSavingTimeout(false);
    }
  };

  const showFileKey = async () => {
    setFileKeyBusy(true);
    try {
      setRevealedFileKey(await revealFileKey());
    } catch (error) {
      onError(String(error));
    } finally {
      setFileKeyBusy(false);
    }
  };

  const rotateFileKey = async () => {
    const ok = await confirmAction({
      title: "Regenerate the file-link key?",
      message: "Regenerate the file-link key? Existing file-link URLs and integrations using the previous key will stop working.",
      confirmLabel: "Regenerate key",
      tone: "danger",
    });
    if (!ok) return;
    setFileKeyBusy(true);
    try {
      setRevealedFileKey(await regenerateFileKey());
      const next = await getState();
      onSnapshot(next);
      onError("File-link key regenerated. Update links and integrations.");
    } catch (error) {
      onError(String(error));
    } finally {
      setFileKeyBusy(false);
    }
  };

  const copyFileKey = async () => {
    try {
      await navigator.clipboard.writeText(revealedFileKey);
      onError("File-link key copied to clipboard.");
    } catch {
      onError("Clipboard access is unavailable; select and copy the displayed key.");
    }
  };

  const runCleanup = async (scope: "tool" | "task" | "all", title: string) => {
    const ok = await confirmAction({
      title,
      message: scope === "all"
        ? "This permanently deletes Tool History and terminal Task History. Currently running tasks are preserved."
        : scope === "tool"
          ? "This permanently deletes all Tool History records."
          : "This permanently deletes terminal Task History and captured logs. Currently running tasks are preserved.",
      confirmLabel: "Clear history",
      tone: "danger",
    });
    if (!ok) return;

    setCleanupBusy(scope);
    try {
      const result = await cleanupHistory(scope);
      const deleted = Number(result.deleted ?? 0);
      const runningPreserved = asRecord(result.task_history).running_preserved;
      const runningText = runningPreserved !== undefined
        ? ` ${String(runningPreserved)} running task(s) preserved.`
        : "";
      const next = await getState();
      onSnapshot(next);
      onError(`History cleanup completed: ${deleted.toLocaleString()} item(s) removed, ${formatBytes(result.bytes_freed)} freed.${runningText}`);
    } catch (error) {
      onError(String(error));
    } finally {
      setCleanupBusy(null);
    }
  };

  const runMcpProbe = async () => {
    setProbingMcp(true);
    try {
      const result = await probeMcpDiagnostics();
      setMcpProbe(result);
      onError(`MCP probe completed: ${result.servers.length} server(s) checked.`);
    } catch (error) {
      onError(String(error));
    } finally {
      setProbingMcp(false);
    }
  };

  const toggleAutostart = async () => {
    const next = !autostart;
    try {
      await setAutostart(next);
      setAutostartValue(next);
      onError(`Launch at sign-in ${next ? "enabled" : "disabled"}.`);
    } catch (error) {
      onError(String(error));
    }
  };

  const approvals = asArray<ApprovalRecord>(snapshot?.approvals);

  const approve = async (approval: ApprovalRecord, decision: boolean) => {
    try {
      await resolveApproval(approval.id, decision);
      const next = await getState();
      onSnapshot(next);
      onError(decision ? "Approval granted." : "Request denied.");
    } catch (error) {
      onError(String(error));
    }
  };

  return (
    <div className="page-stack">
      <PageHeading title="Settings" description="Manage application preferences, global permission policy and diagnostics." />
      <div className="tab-bar">
        {(["general", "permissions", "diagnostics"] as SettingsTab[]).map((item) => (
          <button key={item} className={tab === item ? "active" : ""} onClick={() => setTab(item)}>
            {item === "general" ? "General" : item === "permissions" ? "Global Policy" : "Diagnostics"}
          </button>
        ))}
      </div>

      {tab === "general" ? (
        <div className="page-stack">
          <div className="two-column-grid">
          <section className="panel">
            <div className="panel-heading"><div><h2>Appearance</h2><p>Choose the dashboard theme</p></div></div>
            <p className="muted-note">The dashboard supports both dark and light themes. Use the theme control in the top bar to switch appearance.</p>
          </section>
          <section className="panel">
            <div className="panel-heading"><div><h2>Startup</h2><p>Desktop application behavior</p></div></div>
            <div className="setting-row"><div><strong>Launch at Windows sign-in</strong><span>Start agent-hands automatically when you sign in.</span></div><button className={`toggle-switch ${autostart ? "on" : ""}`} onClick={() => void toggleAutostart()} disabled={!desktop} aria-label="Toggle autostart" /></div>
            <div className="setting-row"><div><strong>Close to tray</strong><span>Closing the window hides the app. Use Quit from the tray menu to exit.</span></div><span className="status-pill success">Enabled</span></div>
          </section>
        </div>

        <section className="panel">
          <div className="panel-heading">
            <div><h2>System cleanup</h2><p>Remove durable local history and reclaim disk space.</p></div>
            <Trash2 size={17} />
          </div>
          <div className="key-value-list">
            <div><span>Tool History</span><strong>{snapshot?.history_total?.toLocaleString() ?? "—"} records</strong></div>
            <div><span>Task History</span><strong>{snapshot?.jobs_total?.toLocaleString() ?? "—"} tasks</strong></div>
            <div><span>Running tasks</span><strong>{snapshot?.running_jobs?.toLocaleString() ?? "0"} preserved</strong></div>
          </div>
          <div className="panel-actions">
            <button className="button danger-button" onClick={() => void runCleanup("tool", "Clear Tool History?")} disabled={!desktop || cleanupBusy !== null}>
              {cleanupBusy === "tool" ? <LoaderCircle size={14} className="spin" /> : <Trash2 size={14} />} Clear Tool History
            </button>
            <button className="button danger-button" onClick={() => void runCleanup("task", "Clear Task History?")} disabled={!desktop || cleanupBusy !== null}>
              {cleanupBusy === "task" ? <LoaderCircle size={14} className="spin" /> : <ListTodo size={14} />} Clear Task History
            </button>
            <button className="button danger-button" onClick={() => void runCleanup("all", "Clear All History?")} disabled={!desktop || cleanupBusy !== null}>
              {cleanupBusy === "all" ? <LoaderCircle size={14} className="spin" /> : <ShieldAlert size={14} />} Clear All History
            </button>
          </div>
          <p className="muted-note">Tool History is fully deleted. Task cleanup removes terminal tasks and their log files; currently running tasks and their logs are kept.</p>
        </section>
      </div>
      ) : null}

      {tab === "permissions" ? (
        <div className="page-stack">
          <div className="two-column-grid">
            <section className="panel">
              <div className="panel-heading"><div><h2>Global permission policy</h2><p>Default capability for projects unless a project override is set.</p></div><LockKeyhole size={17} /></div>
              <label className="field-label" htmlFor="global-mode">Global permission mode</label>
              <select id="global-mode" className="field-select full-width" value={mode} onChange={(event) => setMode(event.target.value as PermissionMode)} disabled={!desktop}>
                <option value="read-only">Read-only</option>
                <option value="normal">Normal</option>
                <option value="full">Full</option>
              </select>
              <div className="policy-note">
                <Shield size={16} />
                <div><strong>Hard path protections remain active</strong><span>Full mode does not remove allowed-root, system-path or credential-path protections.</span></div>
              </div>
              <div className="field-label">Allowed roots</div>
              <div className="root-list">{roots.length ? roots.map((root) => <code key={root}>{root}</code>) : <span className="muted-note">No explicit roots reported.</span>}</div>
              <div className="panel-actions"><button className="button primary" onClick={() => void save()} disabled={!desktop || saving}>{saving ? <LoaderCircle size={15} className="spin" /> : <Check size={15} />} Save global policy</button></div>
              <div className="project-permission">
                <label className="field-label" htmlFor="global-sandbox">Sandbox</label>
                <select
                  id="global-sandbox"
                  className="field-select full-width"
                  value={sandboxMode}
                  onChange={(event) => setSandboxModeValue(event.target.value as SandboxMode)}
                  disabled={!desktop || savingSandbox}
                >
                  <option value="managed">ON</option>
                  <option value="disabled">OFF ⚠</option>
                </select>
                <div className="permission-summary">
                  <span>Sandbox</span>
                  <strong>{sandboxLabel(sandboxMode)}</strong>
                  <small>{sandboxMode === "disabled" ? "Commands run without the agent-hands OS sandbox." : "agent-hands applies an OS sandbox using the configured allowed roots."}</small>
                </div>
                {sandboxMode === "disabled" ? (
                  <div className="policy-note">
                    <TriangleAlert size={16} />
                    <div><strong>Danger: sandbox disabled</strong><span>Only use this for trusted workloads. Disabling sandbox does not disable the separate permission/approval policy for agent-hands file APIs.</span></div>
                  </div>
                ) : null}
                <div className="panel-actions">
                  <button className="button primary" onClick={() => void saveSandbox()} disabled={!desktop || savingSandbox || sandboxMode === normalizeSandbox(snapshot?.sandbox_mode)}>
                    {savingSandbox ? <LoaderCircle size={15} className="spin" /> : <Check size={15} />} Save sandbox policy
                  </button>
                </div>
              </div>
              <div className="file-key-control">
                <div className="panel-heading"><div><h3>File-link key</h3><p>Shared credential used to authorize generated file links.</p></div><LockKeyhole size={16} /></div>
                <div className="key-value-list"><div><span>Stored key</span><strong>{asText(snapshot?.file_key_masked, "Not configured")}</strong></div></div>
                <div className="panel-actions">
                  {!revealedFileKey ? (
                    <button className="button" onClick={() => void showFileKey()} disabled={!desktop || fileKeyBusy}>
                      {fileKeyBusy ? <LoaderCircle size={14} className="spin" /> : <Eye size={14} />} Reveal file-link key
                    </button>
                  ) : (
                    <button className="button" onClick={() => setRevealedFileKey("")}><EyeOff size={14} /> Hide key</button>
                  )}
                  <button className="button danger-button" onClick={() => void rotateFileKey()} disabled={!desktop || fileKeyBusy}>
                    {fileKeyBusy ? <LoaderCircle size={14} className="spin" /> : <RotateCcw size={14} />} Regenerate key
                  </button>
                </div>
                {revealedFileKey ? (
                  <>
                    <div className="secret-value">{revealedFileKey}</div>
                    <div className="panel-actions"><button className="button" onClick={() => void copyFileKey()}><Copy size={14} /> Copy file-link key</button></div>
                  </>
                ) : null}
                <p className="muted-note">Regenerating this key invalidates previously issued file-link URLs. Update integrations that rely on existing links.</p>
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading"><div><h2>Pending approvals</h2><p>Single source of truth for owner decisions.</p></div><span className="count-pill">{approvals.length}</span></div>
              {approvals.map((approval) => (
                <div className="approval-card" key={approval.id}>
                  <div className="approval-header"><strong>{asText(approval.tool, "Requested action")}</strong><span className="status-pill warning">Needs review</span></div>
                  <p>{asText(approval.summary ?? approval.reason)}</p>
                  <span className="muted-note">Requested by {asText(approval.principal, "Unknown client")}</span>
                  <div className="panel-actions">
                    <button className="button primary" onClick={() => void approve(approval, true)}>Approve</button>
                    <button className="button danger-button" onClick={() => void approve(approval, false)}>Deny</button>
                  </div>
                </div>
              ))}
              {!approvals.length ? <div className="empty-inline"><CheckCircle2 size={18} />No pending approvals.</div> : null}
              <div className="approval-timeout-control">
                <label className="field-label" htmlFor="approval-timeout">Approval timeout</label>
                <div className="inline-field">
                  <input
                    id="approval-timeout"
                    className="field-input timeout-input"
                    type="number"
                    min={10}
                    max={900}
                    step={5}
                    value={approvalTimeout}
                    onChange={(event) => setApprovalTimeout(Math.min(900, Math.max(10, Number(event.target.value) || 10)))}
                    disabled={!desktop || savingTimeout}
                  />
                  <span className="subtle-copy">seconds</span>
                  <button className="button" onClick={() => void saveTimeout()} disabled={!desktop || savingTimeout || approvalTimeout === snapshot?.approval_timeout_secs}>
                    {savingTimeout ? <LoaderCircle size={14} className="spin" /> : <Check size={14} />} Save timeout
                  </button>
                </div>
                <p className="muted-note">Valid range: 10–900 seconds. Expired approvals are denied automatically.</p>
              </div>
            </section>
          </div>
        </div>
      ) : null}

      {tab === "diagnostics" ? (
        <div className="page-stack">
          <div className="two-column-grid">
            <section className="panel">
              <div className="panel-heading"><div><h2>Host diagnostics</h2><p>Safe machine capability snapshot. File paths and secret values are omitted.</p></div><Cpu size={17} /></div>
              <div className="key-value-list">
                <div><span>Operating system</span><strong>{asText(snapshot?.diagnostics?.os)}</strong></div>
                <div><span>Architecture</span><strong>{asText(snapshot?.diagnostics?.arch)}</strong></div>
                <div><span>CPU cores</span><strong>{asText(snapshot?.diagnostics?.cpu_cores)}</strong></div>
                <div><span>Total RAM</span><strong>{snapshot?.diagnostics?.ram_total_mb ? `${Number(snapshot.diagnostics.ram_total_mb).toLocaleString()} MB` : "—"}</strong></div>
                <div><span>Available RAM</span><strong>{snapshot?.diagnostics?.ram_available_mb ? `${Number(snapshot.diagnostics.ram_available_mb).toLocaleString()} MB` : "—"}</strong></div>
                <div><span>Free disk</span><strong>{snapshot?.diagnostics?.disk_free_mb ? `${Number(snapshot.diagnostics.disk_free_mb).toLocaleString()} MB` : "—"}</strong></div>
                <div><span>GPU</span><strong>{asText(snapshot?.diagnostics?.gpu, "Not detected")}</strong></div>
                <div><span>cloudflared</span><strong>{snapshot?.diagnostics?.cloudflared_available ? asText(snapshot.diagnostics.cloudflared_version, "Available") : "Not available"}</strong></div>
                <div><span>Node.js</span><strong>{snapshot?.diagnostics?.node_present ? "Available" : "Not detected"}</strong></div>
                <div><span>FFmpeg</span><strong>{snapshot?.diagnostics?.ffmpeg_present ? "Available" : "Not detected"}</strong></div>
                <div><span>Environment source</span><strong>{asText(snapshot?.diagnostics?.env_source)}</strong></div>
                <div><span>Environment refreshed</span><strong>{formatTimestamp(snapshot?.diagnostics?.env_harvested_at)}</strong></div>
                <div><span>Secret backend</span><strong>{asText(snapshot?.secret_backend)}</strong></div>
                <div><span>Data storage</span><strong>{asText(snapshot?.data_storage, "Local")}</strong></div>
                <div><span>Agent version</span><strong>{asText(snapshot?.version)}</strong></div>
              </div>
            </section>
            <section className="panel">
              <div className="panel-heading">
                <div><h2>MCP server diagnostics</h2><p>Configured servers are not assumed healthy. Probe runs tools/list with a bounded timeout.</p></div>
                <button className="button" onClick={() => void runMcpProbe()} disabled={!desktop || probingMcp}>
                  {probingMcp ? <LoaderCircle size={14} className="spin" /> : <RotateCcw size={14} />}
                  {probingMcp ? "Probing…" : "Probe servers"}
                </button>
              </div>
              {(mcpProbe?.servers ?? asArray<McpDiagnostic>(snapshot?.mcp_diagnostics?.servers)).map((server) => (
                <div className="simple-list-row" key={`${server.scope}:${server.project ?? ""}:${server.name}`}>
                  <Network size={15} />
                  <div>
                    <strong>{server.name}</strong>
                    <span>{asText(server.scope)}{server.project ? ` · ${server.project}` : ""} · {asText(server.transport)}{"tool_count" in server && typeof server.tool_count === "number" ? ` · ${server.tool_count} tools` : ""}</span>
                    {"message" in server && typeof server.message === "string" ? <span>{server.message}</span> : null}
                  </div>
                  <span className={statusClass(server.health)}>{asText(server.health, "Not probed")}</span>
                </div>
              ))}
              {!(mcpProbe?.servers ?? asArray<McpDiagnostic>(snapshot?.mcp_diagnostics?.servers)).length ? <div className="empty-inline">No configured MCP servers found.</div> : null}
              <p className="muted-note">Probe state: {asText(mcpProbe?.health_probe ?? snapshot?.mcp_diagnostics?.health_probe, "not-probed")}. Only server name, scope, transport, status and tool count are returned. Commands, URLs, arguments, headers and environment values are omitted.</p>
            </section>
          </div>
          <section className="panel">
            <div className="panel-heading"><div><h2>Configuration warnings</h2><p>Redacted status messages. Sensitive configuration content is never shown here.</p></div><span className="count-pill">{(mcpProbe?.warnings ?? asArray<McpDiagnosticWarning>(snapshot?.mcp_diagnostics?.warnings)).length}</span></div>
            {(mcpProbe?.warnings ?? asArray<McpDiagnosticWarning>(snapshot?.mcp_diagnostics?.warnings)).map((warning, index) => (
              <div className="simple-list-row" key={`${warning.code}-${warning.project ?? "global"}-${index}`}>
                <TriangleAlert size={15} />
                <div><strong>{asText(warning.code, "Configuration warning")}</strong><span>{asText(warning.message)}</span></div>
                <span className="status-pill warning">{asText(warning.scope)}</span>
              </div>
            ))}
            {!(mcpProbe?.warnings ?? asArray<McpDiagnosticWarning>(snapshot?.mcp_diagnostics?.warnings)).length ? <div className="empty-inline"><CheckCircle2 size={18} />No MCP configuration warnings.</div> : null}
          </section>
        </div>
      ) : null}
    </div>
  );
}

function PreviewNotice() {
  return <div className="preview-notice"><CircleHelp size={15} />This page needs the desktop Tauri runtime to load live data. Run the app through Tauri to enable backend actions.</div>;
}

export default function App() {
  const [page, setPage] = useState<Page>("dashboard");
  const [snapshot, setSnapshot] = useState<StateSnapshot | null>(null);
  const [desktop, setDesktop] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("general");
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const [testOpen, setTestOpen] = useState(false);
  const [testResult, setTestResult] = useState<ConnectionTestResult | null>(null);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmOptions | null>(null);
  const confirmResolve = useRef<((ok: boolean) => void) | null>(null);

  // window.confirm() does not block inside the Tauri WebView (it resolves
  // immediately), so every destructive action asks through this dialog.
  useEffect(() => {
    registerConfirmHandler((options) => new Promise<boolean>((resolve) => {
      confirmResolve.current?.(false);
      confirmResolve.current = resolve;
      setConfirmRequest(options);
    }));
    return () => registerConfirmHandler(null);
  }, []);

  const answerConfirm = useCallback((ok: boolean) => {
    const resolve = confirmResolve.current;
    confirmResolve.current = null;
    setConfirmRequest(null);
    resolve?.(ok);
  }, []);
  const cancelConfirm = useCallback(() => answerConfirm(false), [answerConfirm]);
  const acceptConfirm = useCallback(() => answerConfirm(true), [answerConfirm]);

  const notify = useCallback((message: string) => {
    setToast(message);
    window.setTimeout(() => setToast(null), 3200);
  }, []);

  const refresh = useCallback(async (options?: { quiet?: boolean }) => {
    if (!isDesktopRuntime()) return;
    const quiet = options?.quiet === true;
    if (!quiet) setBusy("refresh");
    try {
      const next = await getState();
      setSnapshot(next);
      setError(null);
      setLastUpdated(Date.now());
    } catch (cause) {
      if (!quiet) setError(String(cause));
    } finally {
      if (!quiet) setBusy(null);
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const runtime = isDesktopRuntime();
    setDesktop(runtime);
    const savedTheme = window.localStorage.getItem("agent-hands-theme");
    if (savedTheme === "light" || savedTheme === "dark") setTheme(savedTheme);
    if (!runtime) {
      setLoading(false);
      return;
    }
    void refresh();
  }, [refresh]);

  // Keep the snapshot fresh without an explicit Refresh control: reload whenever
  // the window regains focus/visibility and on a per-page poll while mounted.
  useEffect(() => {
    if (!desktop) return;
    const reloadQuietly = () => {
      if (document.visibilityState === "hidden") return;
      void refresh({ quiet: true });
    };
    window.addEventListener("focus", reloadQuietly);
    document.addEventListener("visibilitychange", reloadQuietly);
    return () => {
      window.removeEventListener("focus", reloadQuietly);
      document.removeEventListener("visibilitychange", reloadQuietly);
    };
  }, [desktop, refresh]);

  useEffect(() => {
    if (!desktop) return;
    const interval = POLL_INTERVAL_MS[page];
    if (!interval) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void refresh({ quiet: true });
    }, interval);
    return () => window.clearInterval(timer);
  }, [desktop, page, refresh]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    window.localStorage.setItem("agent-hands-theme", theme);
  }, [theme]);

  const runAction = async (name: string, action: () => Promise<unknown>, success: string) => {
    if (!desktop || busy) return;
    setBusy(name);
    setError(null);
    try {
      await action();
      const next = await getState();
      setSnapshot(next);
      notify(success);
    } catch (cause) {
      setError(String(cause));
    } finally {
      setBusy(null);
    }
  };

  const togglePause = () => runAction("pause", () => setPaused(!snapshot?.paused), snapshot?.paused ? "MCP resumed." : "MCP paused.");
  const toggleTunnel = () => runAction("tunnel", () => snapshot?.tunnel_enabled ? stopTunnel() : startTunnel(), snapshot?.tunnel_enabled ? "Tunnel stopped." : "Tunnel started.");
  // Opens the result dialog immediately (spinner), then fills it with the
  // per-step outcome: local server, auth, tunnel and public hostname.
  const runTest = async () => {
    if (!desktop || busy) return;
    setTestOpen(true);
    setTestResult(null);
    setBusy("test");
    setError(null);
    try {
      setTestResult(normalizeConnectionTest(await testConnection()));
    } catch (cause) {
      setTestResult({ ok: false, steps: [{ step: "Connection test", ok: false, detail: String(cause) }] });
    } finally {
      setBusy(null);
    }
  };
  const closeTest = useCallback(() => setTestOpen(false), []);

  const navigate = (next: Page, tab?: SettingsTab) => {
    setPage(next);
    if (tab) setSettingsTab(tab);
  };

  const handleError = useCallback((message: string) => {
    if (/saved|granted|denied|enabled|disabled|requested|registered|removed|revoked|cancelled|canceled|copied|created|regenerated|completed|resumed|paused|trusted|cleanup|cleared/i.test(message)) notify(message);
    else setError(message);
  }, [notify]);

  const pageTitle = useMemo(() => navigation.find((item) => item.id === page)?.label ?? "Dashboard", [page]);
  const serverStatusText = asText(snapshot?.server_status, "").toLowerCase();
  const online = Boolean(snapshot && ["running", "online", "listening", "healthy"].some((value) => serverStatusText.includes(value)));

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-mark"><Network size={17} strokeWidth={1.8} /></div>
          <div className="brand-copy"><strong>agent-hands</strong><span>LOCAL AGENT HOST</span></div>
          <span className="version-tag">v0.6.6</span>
        </div>
        <div className="nav-caption">WORKSPACE</div>
        <nav className="primary-nav" aria-label="Primary navigation">
          {navigation.map((item) => {
            const Icon = item.icon;
            return (
              <button key={item.id} className={`nav-button ${page === item.id ? "active" : ""}`} onClick={() => navigate(item.id)}>
                <Icon size={17} strokeWidth={1.75} />
                <span>{item.label}</span>
                {item.id === "settings" && asArray(snapshot?.approvals).length > 0 ? <i className="nav-counter">{asArray(snapshot?.approvals).length}</i> : null}
              </button>
            );
          })}
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-status">
          <span className={`status-dot ${online ? "online" : ""}`} />
          <div><strong>{desktop ? online ? "Agent online" : "Agent status unknown" : "Browser preview"}</strong><small>{desktop ? asText(snapshot?.device_name, "Local device") : "Tauri runtime required"}</small></div>
        </div>
        <div className="sidebar-footer">
          <span>agent-hands</span><span>{asText(snapshot?.version, "0.6.6-dev")}</span>
        </div>
      </aside>

      <div className="main-shell">
        <header className="topbar">
          <div className="breadcrumb"><span>agent-hands</span><ChevronRight size={13} /><strong>{pageTitle}</strong></div>
          <div className="topbar-spacer" />
          <span className={`connection-label ${online ? "connected" : ""}`}><span className="status-dot" />{desktop ? online ? "Connected" : "Local runtime" : "Preview"}</span>
          <button className="icon-button" onClick={() => setTheme(theme === "dark" ? "light" : "dark")} title="Toggle theme" aria-label="Toggle theme">
            {theme === "dark" ? <Moon size={16} /> : <Sun size={16} />}
          </button>
        </header>

        <main className="content-area">
          {!desktop ? <PreviewNotice /> : null}
          {error ? <div className="error-banner"><AlertCircle size={16} /><span>{error}</span><button className="icon-button" onClick={() => setError(null)} aria-label="Dismiss error"><X size={15} /></button></div> : null}
          {loading && desktop ? <div className="loading-state"><LoaderCircle size={20} className="spin" /> Loading local agent state…</div> : null}
          {page === "dashboard" ? <Dashboard snapshot={snapshot} desktop={desktop} busy={busy} onPause={() => void togglePause()} onTunnel={() => void toggleTunnel()} onTest={() => void runTest()} onNavigate={navigate} lastUpdated={lastUpdated} /> : null}
          {page === "connections" ? <ConnectionsPage snapshot={snapshot} onTunnel={() => void toggleTunnel()} onTest={() => void runTest()} onRefresh={() => void refresh()} onError={handleError} busy={busy} /> : null}
          {page === "projects" ? <ProjectsPage snapshot={snapshot} onRefresh={refresh} onTrust={(project, trusted) => void runAction("project-trust", () => setProjectTrust(project.id, trusted), trusted ? "Project MCP configuration trusted." : "Project trust revoked.")} onDefault={(project) => void runAction("default", () => setDefaultProject(project.id), "Default project updated.")} onPermission={(project, mode) => void runAction("project-permission", () => setProjectPermission(project.id, mode), "Project permission saved.")} onSandbox={async (project, mode) => {
            if (mode === "disabled") {
              const ok = await confirmAction({
                title: "Disable sandbox for this project?",
                message: "Commands executed by the agent will no longer be restricted by the agent-hands OS sandbox. This can allow access outside the configured sandbox boundary.",
                confirmLabel: "Disable Sandbox",
                tone: "danger",
              });
              if (!ok) return;
            }
            await runAction("project-sandbox", () => setProjectSandbox(project.id, mode), "Project sandbox saved.");
          }} onRemove={(project) => void runAction("remove-project", () => removeProject(project.id), "Project removed from agent-hands.")} onError={handleError} busy={busy} /> : null}
          {page === "tasks" ? <TasksPage desktop={desktop} onError={handleError} /> : null}
          {page === "history" ? <HistoryPage desktop={desktop} onError={handleError} /> : null}
          {page === "settings" ? <SettingsPage snapshot={snapshot} desktop={desktop} onSnapshot={setSnapshot} onError={handleError} initialTab={settingsTab} /> : null}
        </main>
      </div>
      {testOpen ? (
        <Suspense fallback={null}>
          <ConnectionTestModal
            result={testResult}
            running={busy === "test"}
            onRetry={() => void runTest()}
            onClose={closeTest}
          />
        </Suspense>
      ) : null}
      {confirmRequest ? (
        <ConfirmDialog request={confirmRequest} onCancel={cancelConfirm} onConfirm={acceptConfirm} />
      ) : null}
      {toast ? <div className="toast-message"><CheckCircle2 size={15} />{toast}</div> : null}
    </div>
  );
}
