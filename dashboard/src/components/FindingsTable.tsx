import type { Finding } from "../lib/types";

export function FindingsTable({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return <p className="empty">No findings. Run an audit to populate this view.</p>;
  }
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>Risk</th>
          <th>Severity</th>
          <th>Category</th>
          <th>Rule</th>
          <th>Finding</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((finding) => (
          <tr key={finding.id}>
            <td>{finding.risk_score}</td>
            <td>
              <span className={`badge badge-${finding.severity}`}>{finding.severity}</span>
            </td>
            <td>{finding.category}</td>
            <td>{finding.rule_name || "(rule set)"}</td>
            <td>
              <strong>{finding.title}</strong>
              <span className="cell-detail">{finding.recommendation}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
