import { useCallback, useEffect, useState } from "react";
import { api } from "../lib/api";
import type {
  ChangeRequest,
  DashboardData,
  Finding,
  FirewallRule,
  RemediationItem,
} from "../lib/types";
import { ChangeRequests } from "../components/ChangeRequests";
import { FindingsTable } from "../components/FindingsTable";
import { RemediationList } from "../components/RemediationList";
import { RulesTable } from "../components/RulesTable";
import { StatCard } from "../components/StatCard";

type Tab = "findings" | "rules" | "remediation" | "changes";

export function DashboardPage() {
  const [token, setToken] = useState("");
  const [reviewer, setReviewer] = useState("");
  const [tab, setTab] = useState<Tab>("findings");
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [rules, setRules] = useState<FirewallRule[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [plan, setPlan] = useState<RemediationItem[]>([]);
  const [changes, setChanges] = useState<ChangeRequest[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError("");
    try {
      const [dash, ruleRows, findingRows, planRows, changeRows] = await Promise.all([
        api.dashboard(token),
        api.rules(token),
        api.findings(token),
        api.remediation(token),
        api.changes(token),
      ]);
      setDashboard(dash);
      setRules(ruleRows);
      setFindings(findingRows);
      setPlan(planRows);
      setChanges(changeRows);
    } catch (err) {
      setError(err instanceof Error ? err.message : "failed to load dashboard");
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  const runAudit = async () => {
    setError("");
    try {
      await api.runAudit(token);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "audit run failed");
    }
  };

  const decide = async (changeId: number, decision: "approve" | "reject") => {
    setError("");
    try {
      await api.decideChange(token, changeId, decision, reviewer);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "decision failed");
    }
  };

  return (
    <main className="page">
      <header className="page-header">
        <div>
          <h1>Firewall Rule Auditor</h1>
          <p>Risky, shadowed and stale rules — prioritised for remediation.</p>
          <p className="synthetic-note">Synthetic sample data for demonstration.</p>
        </div>
        <div className="header-controls">
          <label>
            API token
            <input
              type="password"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              placeholder="Bearer token"
            />
          </label>
          <label>
            Reviewer name
            <input
              value={reviewer}
              onChange={(event) => setReviewer(event.target.value)}
              placeholder="e.g. reviewer"
            />
          </label>
          <button type="button" onClick={() => void runAudit()} disabled={!token || loading}>
            Run audit
          </button>
        </div>
      </header>

      {error ? <p className="error-banner">{error}</p> : null}
      {!token ? <p className="empty">Enter the API token to load the dashboard.</p> : null}

      {dashboard ? (
        <section className="stat-grid">
          <StatCard
            label="Posture score"
            value={`${dashboard.summary.posture_score}/100`}
            hint={`grade ${dashboard.summary.posture_grade}`}
          />
          <StatCard label="Rules" value={dashboard.rule_count} hint={`${dashboard.enabled_rule_count} enabled`} />
          <StatCard label="Findings" value={dashboard.summary.total_findings} hint={`highest risk ${dashboard.summary.highest_risk_score}`} />
          <StatCard label="Critical" value={dashboard.summary.by_severity.critical} />
          <StatCard label="High" value={dashboard.summary.by_severity.high} />
          <StatCard label="Open changes" value={dashboard.open_change_requests} hint={`${dashboard.quarantined_rows} quarantined import rows`} />
        </section>
      ) : null}

      <nav className="tabs">
        {(["findings", "rules", "remediation", "changes"] as Tab[]).map((name) => (
          <button
            key={name}
            type="button"
            className={tab === name ? "tab tab-active" : "tab"}
            onClick={() => setTab(name)}
          >
            {name}
          </button>
        ))}
      </nav>

      {tab === "findings" ? <FindingsTable findings={findings} /> : null}
      {tab === "rules" ? <RulesTable rules={rules} /> : null}
      {tab === "remediation" ? <RemediationList plan={plan} /> : null}
      {tab === "changes" ? (
        <ChangeRequests changes={changes} reviewer={reviewer} onDecide={(id, d) => void decide(id, d)} />
      ) : null}
    </main>
  );
}
