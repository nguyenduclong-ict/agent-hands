export type PermissionMode = "read-only" | "normal" | "full";
export type SandboxMode = "managed" | "external" | "disabled";

export interface ProjectRecord {
  id: string;
  name?: string;
  path?: string;
  registered?: boolean;
  trusted?: boolean;
  is_default?: boolean;
  default?: boolean;
  permission_override?: "inherit" | PermissionMode | string;
  effective_permission_mode?: PermissionMode | string;
  sandbox_override?: "inherit" | SandboxMode | string;
  effective_sandbox_mode?: SandboxMode | string;
  mcp_servers?: string[];
  mcp_server_details?: Array<{ name: string; transport: string; command?: string | null }>;
  mcp_config_changed?: boolean;
  [key: string]: unknown;
}

export interface JobRecord {
  id: string;
  command?: string;
  cwd?: string;
  status?: string;
  exit_code?: number | null;
  started_time?: string;
  started_at?: number;
  finished_at?: number | null;
  detail?: string;
  [key: string]: unknown;
}

export interface HistoryRecord {
  id: string;
  /** Pre-rendered UTC string from the backend; prefer `ts` for display. */
  time?: string;
  /** Epoch seconds — render this in the machine's local timezone. */
  ts?: number;
  tool?: string;
  principal?: string;
  summary?: string;
  status?: string;
  duration_ms?: number;
  [key: string]: unknown;
}

export interface ApprovalRecord {
  id: string;
  tool?: string;
  summary?: string;
  reason?: string;
  principal?: string;
  timeout_secs?: number;
  requested_at?: string;
  expires_at?: string;
  [key: string]: unknown;
}

export interface StateSnapshot {
  version?: string;
  device_name?: string;
  port?: number;
  hostname?: string;
  tunnel_mode?: string;
  tunnel_enabled?: boolean;
  protocol?: string;
  bind_address?: string;
  ingress_line?: string;
  permission_mode?: PermissionMode | string;
  sandbox_mode?: SandboxMode | string;
  allowed_roots?: string[];
  projects?: ProjectRecord[];
  default_project_id?: string | null;
  oauth?: OAuthSnapshot;
  global_mcp_servers?: unknown[];
  approval_timeout_secs?: number;
  has_token?: boolean;
  api_key_masked?: string;
  file_key_masked?: string;
  paused?: boolean;
  server_status?: string | Record<string, unknown>;
  tunnel?: Record<string, unknown> | string;
  cloudflared?: Record<string, unknown>;
  uptime_secs?: number;
  last_call_time?: string | null;
  running_jobs?: number;
  tools?: string[];
  history_total?: number;
  jobs?: JobRecord[];
  jobs_total?: number;
  approvals?: ApprovalRecord[];
  diagnostics?: Record<string, unknown>;
  mcp_diagnostics?: {
    servers?: McpDiagnostic[];
    warnings?: McpDiagnosticWarning[];
    health_probe?: string;
  };
  secret_backend?: string;
  data_storage?: string;
  [key: string]: unknown;
}

export interface McpDiagnostic {
  name: string;
  scope?: string;
  project?: string;
  transport?: string;
  health?: string;
}

export interface McpDiagnosticWarning {
  scope?: string;
  code?: string;
  project?: string;
  message?: string;
}

export interface McpProbeResult {
  generated_at: number;
  servers: Array<McpDiagnostic & {
    tool_count?: number;
    message?: string;
  }>;
  warnings?: McpDiagnosticWarning[];
  health_probe: string;
}

/** A redirect URI blocked by the OAuth allowlist, awaiting owner approval. */
export interface RejectedRedirect {
  host: string;
  path?: string;
  client_name?: string;
  count?: number;
  last_seen?: number;
}

export interface OAuthSnapshot {
  mcp_url?: string;
  pending_pairings?: Record<string, unknown>[];
  clients?: Record<string, unknown>[];
  rejected_redirects?: RejectedRedirect[];
  allowed_redirect_origins?: string[];
  [key: string]: unknown;
}

export interface DailyToolMetric {
  ts: number;
  calls: number;
  errors: number;
  failed: number;
}

export interface DailyTaskMetric {
  ts: number;
  jobs: number;
  done: number;
  failed: number;
  killed: number;
  interrupted: number;
  running: number;
}

export interface DashboardAnalytics {
  generated_at: number;
  history: {
    days: number;
    total_calls: number;
    error_calls: number;
    failed_calls: number;
    error_rate_percent: number;
    failure_rate_percent: number;
    daily: DailyToolMetric[];
    tool_frequency: { tool: string; calls: number }[];
    by_status: Record<string, number>;
  };
  tasks: {
    days: number;
    total_jobs: number;
    jobs_in_range: number;
    running: number;
    daily: DailyTaskMetric[];
    by_status: Record<string, number>;
  };
}

export interface PageResult<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

/** One step of the "Test connection" run (local server, auth, public host). */
export interface ConnectionTestStep {
  step: string;
  ok: boolean;
  detail?: string;
}

export interface ConnectionTestResult {
  ok: boolean;
  steps: ConnectionTestStep[];
}
