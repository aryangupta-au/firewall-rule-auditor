-- Analyst queries for the PostgreSQL schema in schema.sql.
-- Replace the run id / dates as needed. Sample data is synthetic.

-- 1. Highest-risk findings from the latest audit run.
SELECT f.risk_score, f.severity, f.category, f.rule_name, f.title
FROM findings f
WHERE f.run_id = (SELECT MAX(id) FROM audit_runs)
ORDER BY f.risk_score DESC
LIMIT 20;

-- 2. Findings by severity for the latest run (dashboard header).
SELECT severity, COUNT(*) AS finding_count
FROM findings
WHERE run_id = (SELECT MAX(id) FROM audit_runs)
GROUP BY severity
ORDER BY CASE severity
    WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
    WHEN 'low' THEN 3 ELSE 4 END;

-- 3. Rules expiring in the next 30 days, soonest first.
SELECT name, owner, expiry_date
FROM firewall_rules
WHERE enabled AND expiry_date BETWEEN CURRENT_DATE AND CURRENT_DATE + INTERVAL '30 days'
ORDER BY expiry_date;

-- 4. Expired but still enabled rules.
SELECT name, owner, expiry_date, CURRENT_DATE - expiry_date AS days_overdue
FROM firewall_rules
WHERE enabled AND expiry_date < CURRENT_DATE
ORDER BY days_overdue DESC;

-- 5. Allow rules with governance gaps (no owner or no justification).
SELECT name, position, owner, justification
FROM firewall_rules
WHERE enabled AND action = 'allow' AND (owner = '' OR justification = '')
ORDER BY position;

-- 6. Unused rules (no hit in 90+ days).
SELECT name, owner, hit_count, last_hit_days_ago
FROM firewall_rules
WHERE enabled AND last_hit_days_ago > 90
ORDER BY last_hit_days_ago DESC;

-- 7. Open change requests awaiting a decision, oldest first.
SELECT id, title, change_type, proposed_by, created_at
FROM change_requests
WHERE status = 'proposed'
ORDER BY created_at;

-- 8. Posture trend across audit runs.
SELECT run_at, rule_count, finding_count, posture_score
FROM audit_runs
ORDER BY run_at;

-- 9. Shadowed / redundant / conflicting rules from the latest run.
SELECT category, rule_name, related_rule_name, severity
FROM findings
WHERE run_id = (SELECT MAX(id) FROM audit_runs)
  AND category IN ('shadowed_rule', 'redundant_rule', 'conflicting_rules')
ORDER BY risk_score DESC;

-- 10. Quarantined import rows grouped by reason.
SELECT reason, COUNT(*) AS row_count
FROM quarantine
GROUP BY reason
ORDER BY row_count DESC;
