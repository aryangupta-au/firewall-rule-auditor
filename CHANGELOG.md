# Changelog

## 1.0.0 — 2026-12-26

- Initial release: CSV/JSON rule import with quarantine and vendor-alias
  normalisation.
- Audit engine: any-any, any-protocol, all-ports, broad CIDR, dangerous and
  management port exposure, missing logging/owner/justification, expired,
  expiring, unused and disabled rules.
- First-match pairwise analysis: shadowed, redundant and conflicting rules,
  plus missing deny-all and duplicate-name checks.
- Risk scoring, posture grade, prioritised remediation plan and an
  illustrative Essential Eight / NIST CSF mapping.
- Change-request workflow with separation of duties and an audit log.
- Token-authenticated REST API, CLI, React/TypeScript dashboard source,
  SQLite demo storage, PostgreSQL schema and analyst queries.
- Synthetic 22-rule demo set and 122 standard-library unit tests.
