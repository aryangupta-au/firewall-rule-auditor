import type { ChangeRequest } from "../lib/types";

interface ChangeRequestsProps {
  changes: ChangeRequest[];
  reviewer: string;
  onDecide: (changeId: number, decision: "approve" | "reject") => void;
}

export function ChangeRequests({ changes, reviewer, onDecide }: ChangeRequestsProps) {
  if (changes.length === 0) {
    return <p className="empty">No change requests yet.</p>;
  }
  return (
    <ul className="change-list">
      {changes.map((change) => (
        <li key={change.id}>
          <div>
            <strong>{change.title}</strong>
            <span className="cell-detail">
              {change.change_type} · proposed by {change.proposed_by} ·{" "}
              <span className={`badge badge-status-${change.status}`}>{change.status}</span>
              {change.decided_by ? ` · decided by ${change.decided_by}` : ""}
            </span>
            {change.description ? <p>{change.description}</p> : null}
          </div>
          {change.status === "proposed" ? (
            <div className="change-actions">
              <button
                type="button"
                disabled={!reviewer || reviewer === change.proposed_by}
                onClick={() => onDecide(change.id, "approve")}
              >
                Approve
              </button>
              <button
                type="button"
                disabled={!reviewer || reviewer === change.proposed_by}
                onClick={() => onDecide(change.id, "reject")}
              >
                Reject
              </button>
            </div>
          ) : null}
        </li>
      ))}
    </ul>
  );
}
