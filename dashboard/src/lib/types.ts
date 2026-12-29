export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface FirewallRule {
  id: number;
  name: string;
  position: number;
  direction: "inbound" | "outbound";
  action: "allow" | "deny";
  protocol: "tcp" | "udp" | "icmp" | "any";
  source_cidr: string;
  dest_cidr: string;
  ports: string;
  logging: boolean;
  enabled: boolean;
  owner: string;
  justification: string;
  expiry_date: string | null;
  hit_count: number;
  last_hit_days_ago: number | null;
}

export interface Finding {
  id: number;
  rule_id: number | null;
  rule_name: string;
  related_rule_name: string;
  category: string;
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
  risk_score: number;
}

export interface AuditSummary {
  total_findings: number;
  by_severity: Record<Severity, number>;
  by_category: Record<string, number>;
  posture_score: number;
  posture_grade: string;
  highest_risk_score: number;
}

export interface DashboardData {
  rule_count: number;
  enabled_rule_count: number;
  allow_rule_count: number;
  deny_rule_count: number;
  summary: AuditSummary;
  top_findings: Finding[];
  open_change_requests: number;
  quarantined_rows: number;
}

export interface RemediationItem {
  priority: number;
  rule_name: string;
  category: string;
  severity: Severity;
  risk_score: number;
  action: string;
  effort: string;
  due_within_days: number;
}

export interface ChangeRequest {
  id: number;
  title: string;
  change_type: "remove" | "modify" | "add";
  description: string;
  target_rule_id: number | null;
  proposed_by: string;
  status: "proposed" | "approved" | "rejected" | "applied";
  decided_by: string;
  decision_reason: string;
}
