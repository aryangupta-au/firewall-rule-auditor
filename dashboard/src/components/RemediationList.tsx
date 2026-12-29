import type { RemediationItem } from "../lib/types";

export function RemediationList({ plan }: { plan: RemediationItem[] }) {
  if (plan.length === 0) {
    return <p className="empty">Nothing to remediate.</p>;
  }
  return (
    <ol className="remediation-list">
      {plan.map((item) => (
        <li key={item.priority}>
          <div>
            <strong>{item.action}</strong>
            <span className="cell-detail">
              {item.rule_name || "(rule set)"} · {item.category}
            </span>
          </div>
          <div className="remediation-meta">
            <span className={`badge badge-${item.severity}`}>{item.severity}</span>
            <span>risk {item.risk_score}</span>
            <span>effort {item.effort}</span>
            <span>due within {item.due_within_days} days</span>
          </div>
        </li>
      ))}
    </ol>
  );
}
