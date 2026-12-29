# REST API

Base URL in local development: `http://127.0.0.1:8000`.
Every route except `GET /health` requires `Authorization: Bearer <token>`.
Send `X-Actor: <name>` to record who performed a mutating action in the
audit log (defaults to `api`). Errors return `{"error": "..."}` with a
400 (validation), 401 (auth) or 404 (not found) status.

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Liveness check, no auth |
| GET | `/api/dashboard` | Posture summary, counts, top findings |
| GET | `/api/rules` | Rules in evaluation order |
| POST | `/api/rules` | Create one rule (JSON body, aliases accepted) |
| GET | `/api/rules/{id}` | One rule |
| DELETE | `/api/rules/{id}` | Delete a rule |
| POST | `/api/audit/run` | Run an audit and persist findings |
| GET | `/api/findings` | Findings from the latest audit run |
| GET | `/api/remediation` | Prioritised remediation plan |
| GET | `/api/compliance` | Illustrative compliance mapping |
| POST | `/api/import` | Import rules: `{"format": "csv"|"json", "content": "..."}` |
| GET | `/api/changes` | Change requests |
| POST | `/api/changes` | Propose a change (`remove`/`modify`/`add`) |
| POST | `/api/changes/{id}/decide` | `{"decision": "approve"|"reject", "decided_by": "...", "reason": "..."}` |
| POST | `/api/changes/{id}/apply` | Apply an approved change |
| GET | `/api/report?format=json|html` | Compliance-style audit report |
| GET | `/api/audit-log` | Recent audit-log entries |

## Examples

```bash
export TOKEN=dev-token

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/api/dashboard

curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Allow partner SFTP","action":"allow","source":"203.0.113.20/32",
       "destination":"10.0.8.10/32","port":22,"owner":"Integrations",
       "justification":"Partner file transfer","expiry_date":"2027-06-30"}' \
  http://127.0.0.1:8000/api/rules

curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"title":"Remove temporary any-any rule","change_type":"remove",
       "proposed_by":"aryan","target_rule_id":20}' \
  http://127.0.0.1:8000/api/changes
```

Notes:

- The proposer of a change cannot decide it (separation of duties); the API
  returns 400 in that case.
- Import never fails wholesale: the response reports `imported` and
  `quarantined` rows with reasons.
- All sample data is synthetic. See the README for the honest-limits note.
