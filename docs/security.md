# Security notes

This is a defensive, offline analysis tool. It never connects to a firewall,
scans a network or sends traffic. Its own security surface is the REST API
and the import path.

## What is implemented

- **Token auth.** Every API route except `GET /health` requires a bearer
  token. Only a SHA-256 hash of the expected token is held in memory and
  comparison is constant-time (`hmac.compare_digest`). The server refuses
  to start without a token (`FIREWALL_AUDITOR_TOKEN` or `--token`).
- **Separation of duties.** A change-request proposer cannot approve or
  reject their own change, enforced in the service layer and mirrored by a
  PostgreSQL check constraint.
- **Audit log.** Every mutating action (rule create/delete, import, audit
  run, change propose/decide/apply) records actor, action and detail.
- **Import hardening.** Row-count cap (5,000), request-body cap (2 MB),
  per-row validation with quarantine, and no code execution from imported
  content — rows are parsed as data only.
- **Output escaping.** The HTML report escapes every interpolated value;
  a test verifies a `<script>` rule name cannot break out.
- **No secrets in the repository.** Tokens come from the environment;
  sample data is synthetic and uses RFC 5737 documentation addresses.

## Known demo limitations

- A single shared bearer token is not production identity. A real
  deployment would sit behind an identity provider with per-user accounts,
  roles (viewer / proposer / approver) and TLS termination.
- SQLite is a single-writer demo store; `sql/schema.sql` shows the
  PostgreSQL shape for a multi-user deployment.
- The API binds to `127.0.0.1` by default. Do not expose it directly to the
  internet without a reverse proxy, TLS and real authentication.
