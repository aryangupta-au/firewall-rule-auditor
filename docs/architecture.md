# Architecture

The project is layered so the security logic can be tested without a server,
a database file or a browser.

```
dashboard/ (React + TypeScript)
    |
    v
api/ (stdlib http.server REST, bearer-token auth)
cli/ (argparse)
    |
    v
services/ (platform, parser, importer, reporting, seed)
    |--> analysis/ (checks, engine, remediation)
    |--> domain/   (models, networks, ports, scoring, compliance)
    `--> infra/    (SQLite, repository, token auth, audit log)
sql/  PostgreSQL schema + analyst queries mirroring the SQLite demo schema
```

## Design decisions

- **Standard-library core.** Python 3.11+ only: `ipaddress` for CIDR maths,
  `sqlite3` for storage, `http.server` for the API, `argparse` for the CLI.
  Anyone can clone the repository and run the tests with zero installs,
  which matters for a portfolio project a reviewer opens cold.
- **Pure checks.** Every audit check is a pure function from a normalised
  rule (plus the audit date) to findings. The engine composes single-rule
  checks with pairwise rule-set analysis (shadowing, redundancy, conflicts)
  and rule-set checks (missing deny-all, duplicate names).
- **First-match semantics.** Pairwise analysis models how real firewalls
  evaluate rules: in position order, first match wins. An earlier rule that
  fully covers a later one makes the later rule unreachable.
- **Normalise on import.** Vendor column aliases and value spellings
  (permit/drop, src/dst, bare IPs, port lists) are normalised once at the
  boundary, so the analysis code only ever sees canonical rules.
- **Quarantine, do not fail.** Import validates row by row; bad rows are
  stored with their reason instead of aborting the whole import.
- **Separation of duties.** A change request cannot be decided by its
  proposer, and only approved changes can be applied. Every mutation writes
  an audit-log entry.
- **Honest scoring.** Risk scores are a transparent severity-plus-exposure
  model for prioritisation practice, documented as such everywhere they
  appear. They are not a vendor rating.

## Data flow

1. Rules arrive via seed, CSV/JSON import, the API or an applied change
   request, and are stored normalised in SQLite.
2. `run_audit` analyses the stored rule set and persists findings against
   an audit run, so posture can be tracked over time.
3. The dashboard, remediation plan, compliance mapping and HTML/JSON
   reports are all derived views over the same analysis.
4. Remediation happens through change requests: propose, approve/reject,
   apply — then re-audit to confirm the finding is gone.
