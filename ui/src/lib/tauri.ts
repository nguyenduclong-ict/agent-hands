import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  DashboardAnalytics,
  HistoryRecord,
  JobRecord,
  McpProbeResult,
  PageResult,
  PermissionMode,
  SandboxMode,
  StateSnapshot,
} from "../types";

export const isDesktopRuntime = (): boolean => isTauri();

export async function getState(): Promise<StateSnapshot> {
  return invoke<StateSnapshot>("get_state");
}

export async function setPaused(paused: boolean): Promise<void> {
  return invoke<void>("set_paused", { paused });
}

export async function startTunnel(): Promise<void> {
  return invoke<void>("start_tunnel");
}

export async function stopTunnel(): Promise<void> {
  return invoke<void>("stop_tunnel");
}

export async function testConnection(): Promise<unknown> {
  return invoke<unknown>("test_connection");
}

export interface ConnectionSettings {
  deviceName: string;
  port: number;
  hostname: string;
  tunnelMode: "gateway" | "behind-shared-tunnel";
  tunnelProtocol: "http2" | "quic" | "auto";
  bindAddress: string;
}

export async function saveConnection(settings: ConnectionSettings): Promise<void> {
  return invoke<void>("save_connection", { ...settings });
}

export async function setTunnelToken(token: string): Promise<void> {
  return invoke<void>("set_token", { token });
}

export async function deleteTunnelToken(): Promise<void> {
  return invoke<void>("delete_token");
}

export async function revealApiKey(): Promise<string> {
  return invoke<string>("reveal_api_key");
}

export async function regenerateApiKey(): Promise<string> {
  return invoke<string>("regenerate_api_key");
}

export async function revealFileKey(): Promise<string> {
  return invoke<string>("reveal_file_key");
}

export async function regenerateFileKey(): Promise<string> {
  return invoke<string>("regenerate_file_key");
}

export async function pickFolder(current: string | null = null): Promise<string | null> {
  return invoke<string | null>("pick_folder", { current });
}

export async function addProject(path: string, name: string | null = null): Promise<unknown> {
  return invoke<unknown>("add_project", { path, name });
}

export async function removeProject(id: string): Promise<void> {
  return invoke<void>("remove_project", { id });
}

export async function cancelPairing(id: string): Promise<void> {
  return invoke<void>("cancel_pairing", { id });
}

export async function revokeOAuthClient(clientId: string): Promise<void> {
  return invoke<void>("revoke_oauth_client", { clientId });
}

export async function createManualOAuthClient(redirectUri: string): Promise<unknown> {
  return invoke<unknown>("create_manual_oauth_client", { redirectUri });
}

export async function allowOAuthRedirectOrigin(origin: string): Promise<void> {
  return invoke<void>("allow_oauth_redirect_origin", { origin });
}

export async function removeOAuthRedirectOrigin(origin: string): Promise<void> {
  return invoke<void>("remove_oauth_redirect_origin", { origin });
}

export async function clearOAuthRejectedRedirects(): Promise<void> {
  return invoke<void>("clear_oauth_rejected_redirects");
}

export async function savePermissions(
  mode: PermissionMode,
  allowedRoots: string[],
): Promise<void> {
  return invoke<void>("save_permissions", { mode, allowedRoots });
}

export async function setSandboxMode(mode: SandboxMode): Promise<void> {
  return invoke<void>("set_sandbox_mode", { mode });
}

export async function getJobs(
  page = 0,
  pageSize = 50,
  status = "",
): Promise<PageResult<JobRecord>> {
  return invoke<PageResult<JobRecord>>("jobs_page", {
    page,
    pageSize,
    status,
  });
}

export async function getJobOutput(id: string): Promise<unknown> {
  return invoke<unknown>("get_job_output", { id });
}

export async function killJob(id: string): Promise<unknown> {
  return invoke<unknown>("kill_job", { id });
}

export async function getHistory(
  page = 0,
  pageSize = 50,
  query = "",
  status = "",
  tool = "",
  principal = "",
): Promise<PageResult<HistoryRecord>> {
  return invoke<PageResult<HistoryRecord>>("history_page", {
    page,
    pageSize,
    query,
    status,
    tool,
    principal,
  });
}

export async function getDashboardAnalytics(days = 7): Promise<DashboardAnalytics> {
  return invoke<DashboardAnalytics>("dashboard_analytics", { days });
}

export async function saveApprovalTimeout(timeoutSecs: number): Promise<void> {
  return invoke<void>("save_approval_timeout", { timeoutSecs });
}

export async function probeMcpDiagnostics(): Promise<McpProbeResult> {
  return invoke<McpProbeResult>("probe_mcp_diagnostics");
}

export async function getHistoryDetail(id: string): Promise<unknown> {
  return invoke<unknown>("history_detail", { id });
}

export type CleanupScope = "tool" | "task" | "all";

export async function cleanupHistory(scope: CleanupScope): Promise<Record<string, unknown>> {
  return invoke<Record<string, unknown>>("cleanup_history", { scope });
}

export async function resolveApproval(
  id: string,
  approve: boolean,
): Promise<void> {
  return invoke<void>("resolve_approval", { id, approve });
}

export async function setProjectTrust(
  id: string,
  trusted: boolean,
): Promise<void> {
  return invoke<void>("set_project_trust", { id, trusted });
}

export async function setDefaultProject(id: string | null): Promise<void> {
  return invoke<void>("set_default_project", { id });
}

export type ProjectPermissionOverride = "inherit" | PermissionMode;

export async function setProjectPermission(
  id: string,
  mode: ProjectPermissionOverride,
): Promise<void> {
  return invoke<void>("set_project_permission", { id, mode });
}

export type ProjectSandboxOverride = "inherit" | SandboxMode;

export async function setProjectSandbox(
  id: string,
  mode: ProjectSandboxOverride,
): Promise<void> {
  return invoke<void>("set_project_sandbox", { id, mode });
}

export async function getAutostart(): Promise<boolean> {
  return invoke<boolean>("get_autostart");
}

export async function setAutostart(enabled: boolean): Promise<void> {
  return invoke<void>("set_autostart", { enabled });
}
