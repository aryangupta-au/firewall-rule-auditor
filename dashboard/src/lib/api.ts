import type {
  ChangeRequest,
  DashboardData,
  Finding,
  FirewallRule,
  RemediationItem,
} from "./types";

async function request<T>(token: string, path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
      ...(init?.headers ?? {}),
    },
  });
  if (!response.ok) {
    const payload = (await response.json().catch(() => ({}))) as { error?: string };
    throw new Error(payload.error ?? `request failed: ${response.status}`);
  }
  return (await response.json()) as T;
}

export const api = {
  dashboard: (token: string) => request<DashboardData>(token, "/api/dashboard"),
  rules: (token: string) =>
    request<{ rules: FirewallRule[] }>(token, "/api/rules").then((d) => d.rules),
  findings: (token: string) =>
    request<{ findings: Finding[] }>(token, "/api/findings").then((d) => d.findings),
  remediation: (token: string) =>
    request<{ plan: RemediationItem[] }>(token, "/api/remediation").then((d) => d.plan),
  changes: (token: string) =>
    request<{ changes: ChangeRequest[] }>(token, "/api/changes").then((d) => d.changes),
  runAudit: (token: string) =>
    request<{ summary: DashboardData["summary"] }>(token, "/api/audit/run", {
      method: "POST",
      body: "{}",
    }),
  decideChange: (
    token: string,
    changeId: number,
    decision: "approve" | "reject",
    decidedBy: string,
  ) =>
    request<ChangeRequest>(token, `/api/changes/${changeId}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, decided_by: decidedBy }),
    }),
};
