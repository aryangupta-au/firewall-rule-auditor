import type { FirewallRule } from "../lib/types";

export function RulesTable({ rules }: { rules: FirewallRule[] }) {
  if (rules.length === 0) {
    return <p className="empty">No rules yet. Seed the demo or import a rule export.</p>;
  }
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th>#</th>
          <th>Rule</th>
          <th>Direction</th>
          <th>Action</th>
          <th>Source</th>
          <th>Destination</th>
          <th>Ports</th>
          <th>Owner</th>
          <th>Expiry</th>
        </tr>
      </thead>
      <tbody>
        {rules.map((rule) => (
          <tr key={rule.id} className={rule.enabled ? "" : "row-disabled"}>
            <td>{rule.position}</td>
            <td>{rule.name}</td>
            <td>{rule.direction}</td>
            <td>
              <span className={`badge badge-${rule.action}`}>{rule.action}</span>
            </td>
            <td>{rule.source_cidr}</td>
            <td>{rule.dest_cidr}</td>
            <td>
              {rule.protocol}/{rule.ports}
            </td>
            <td>{rule.owner || "—"}</td>
            <td>{rule.expiry_date ?? "—"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
