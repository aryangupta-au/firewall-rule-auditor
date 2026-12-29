# Firewall Rule Auditor

![Firewall Rule Auditor banner](assets/banner.svg)

A defensive network-security portfolio project by **Aryan Gupta**
([github.com/aryangupta-au](https://github.com/aryangupta-au)): import a
firewall rule set (CSV/JSON), detect risky, shadowed and stale rules with
real CIDR and port-overlap maths, score and prioritise remediation, and run
fixes through a change-request workflow with separation of duties — behind a
token-authenticated REST API, a CLI and a React/TypeScript dashboard.

> **Synthetic data note:** every rule in the demo set and sample files is
> fictional. Public addresses use the RFC 5737 documentation ranges
> (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and internal addresses use
> RFC 1918 space. This tool never connects to a firewall, scans a network or
> sends traffic; it analyses rule exports offline.

![Architecture](assets/architecture.svg)

![Dashboard preview](assets/dashboard-mockup.svg)

## Features

- **Rule import with quarantine** — CSV/JSON exports are normalised (vendor
  column aliases like `src`/`dst`, permit/drop spellings, bare IPs, port
  lists) and validated row by row. Good rows import; bad rows (invalid CIDR,
  unknown action, duplicate name) are quarantined with a reason instead of
  failing the whole import.
- **Exposure checks** — any-to-any allow rules, any-protocol and all-ports
  rules, overly broad source CIDRs, sensitive service ports (SMB, MySQL,
  PostgreSQL, Redis, FTP/Telnet and more) and management ports (SSH, RDP,
  VNC) reachable from untrusted networks, and rules with logging disabled.
  Internal-only exposure is deliberately not flagged: an app server reaching
  its database is normal design.
- **First-match rule-set analysis** — shadowed rules (an earlier rule makes
  a later one unreachable; critical when an allow hides a deny), redundant
  rules, partially overlapping conflicting rules, missing deny-all and
  duplicate rule names. A narrow exception in front of a broad rule is
  correctly treated as good design, not a conflict.
- **Governance and lifecycle checks** — missing owner, missing business
  justification, expired rules, rules expiring within 30 days, allow rules
  with no review date, unused rules (no hit in 90+ days) and disabled
  leftovers.
- **Risk scoring and posture** — a transparent severity-plus-exposure model
  (0-100 per finding), an overall posture score and grade, and a prioritised
  remediation plan with effort and suggested due windows by severity.
- **Change-request workflow** — propose a remove/modify/add change, a
  different person approves or rejects it (separation of duties is
  enforced), then apply it and re-audit to confirm the finding is gone.
  Every mutation writes an audit-log entry.
- **Reporting** — compliance-style JSON and self-contained HTML reports
  (all values escaped), plus an illustrative mapping of finding themes to
  ACSC Essential Eight strategies and NIST CSF 2.0 functions.
- **Auth** — bearer-token API auth with hashed, constant-time comparison;
  the server refuses to start without a token.

The seeded demo loads **22 synthetic rules** that produce **27 findings**
(7 critical, 5 high, 7 medium, 7 low, 1 info) at the time of writing,
including a temporary any-any rule that shadows the deny-all — the classic
real-world failure this tool exists to catch.

## Architecture

Layered, with the security logic kept pure and unit-testable:

```
dashboard/ (React + TypeScript) ──► api/ (stdlib http.server REST)
cli/ ─────────────────────────────► services/ (platform, parser, importer, reporting, seed)
                                      ├─► analysis/ (checks, engine, remediation)
                                      ├─► domain/ (models, networks, ports, scoring, compliance)
                                      └─► infra/ (SQLite, repository, token auth, audit log)
sql/  PostgreSQL schema + analyst queries mirroring the SQLite demo schema
```

The Python core uses **only the standard library** (Python 3.11+):
`ipaddress`, `sqlite3`, `http.server`, `argparse`, `hashlib`/`hmac`,
`csv`/`json`. No pip installs are needed to run the API, CLI or tests.
See [docs/architecture.md](docs/architecture.md) for the design decisions.

## Tech stack

| Layer | Technology |
|---|---|
| Core / API / CLI | Python 3.11+ standard library, SQLite |
| Dashboard | React 18, TypeScript, Vite (source in `dashboard/`) |
| Data | SQLite demo schema + PostgreSQL `sql/schema.sql`, `sql/queries.sql`, `sql/seed.sql` |
| Packaging | Docker + docker-compose |
| CI | GitHub Actions (`.github/workflows/ci.yml`) — Python tests on 3.11/3.12 + dashboard typecheck |

## Setup

```bash
git clone https://github.com/aryangupta-au/firewall-rule-auditor.git
cd firewall-rule-auditor

# Seed the synthetic demo rule set and inspect it (no installs required)
PYTHONPATH=src python3 -m firewall_auditor --db demo.db seed-demo
PYTHONPATH=src python3 -m firewall_auditor --db demo.db dashboard
PYTHONPATH=src python3 -m firewall_auditor --db demo.db audit
PYTHONPATH=src python3 -m firewall_auditor --db demo.db remediation
```

### Import your own (synthetic) export

```bash
PYTHONPATH=src python3 -m firewall_auditor --db demo.db import sample-data/synthetic-rules.csv
PYTHONPATH=src python3 -m firewall_auditor --db demo.db import sample-data/synthetic-rules.json
PYTHONPATH=src python3 -m firewall_auditor --db demo.db report --format html > report.html
```

### Change-request workflow

```bash
PYTHONPATH=src python3 -m firewall_auditor --db demo.db propose-change \
  --title "Remove temporary any-any rule" --type remove \
  --proposed-by aryan --target-rule-id 20
PYTHONPATH=src python3 -m firewall_auditor --db demo.db decide-change 1 \
  --decision approve --decided-by reviewer --reason "Troubleshooting finished"
PYTHONPATH=src python3 -m firewall_auditor --db demo.db apply-change 1
PYTHONPATH=src python3 -m firewall_auditor --db demo.db audit   # finding gone
```

### REST API and dashboard

```bash
FIREWALL_AUDITOR_TOKEN=dev-token PYTHONPATH=src python3 -m firewall_auditor --db demo.db serve
curl -H "Authorization: Bearer dev-token" http://127.0.0.1:8000/api/dashboard

cd dashboard && npm install && npm run dev   # http://localhost:5173
```

### Docker

```bash
docker compose run --rm api python3 -m firewall_auditor --db /data/firewall-auditor.db seed-demo
docker compose up --build
```

## Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

**122 tests**, standard library only, covering CIDR/port maths, every audit
check, first-match shadowing/redundancy/conflict analysis, scoring and
remediation, import quarantine, the change workflow with separation of
duties, the live HTTP API (ephemeral port) and the CLI. Date-sensitive tests
use a fixed audit date so results are deterministic. See
[docs/testing.md](docs/testing.md).

## Documentation

- [docs/architecture.md](docs/architecture.md) — layers and design decisions
- [docs/rule-checks.md](docs/rule-checks.md) — the full check catalogue
- [docs/api.md](docs/api.md) — REST API reference with examples
- [docs/security.md](docs/security.md) — auth, audit log and demo limits
- [docs/compliance-mapping.md](docs/compliance-mapping.md) — illustrative framework mapping
- [docs/testing.md](docs/testing.md) — test coverage and determinism

## Honest limits

- **Synthetic data only.** The demo rules, sample exports and SQL seed are
  fictional teaching data. Nothing here was captured from a real firewall.
- **Simplified scoring.** Risk scores are a transparent
  severity-plus-exposure model for prioritisation practice, not a vendor
  risk rating, and the posture grade is a simple weighted penalty.
- **Not a vendor product.** Rules are modelled as direction/action/protocol/
  source/destination/ports plus governance metadata. NAT, zones,
  application-ID, user identity and vendor objects are out of scope, and the
  dangerous-port catalogue is small and opinionated rather than a threat
  feed.
- **Offline analysis.** Hit counts and last-hit data come from the import;
  the tool does not connect to devices, push policy or verify live traffic.
- **Demo auth and storage.** A single shared bearer token and SQLite suit a
  local demo. A production deployment needs an identity provider, per-user
  roles, TLS and the PostgreSQL schema in `sql/`.
- **Compliance mapping is illustrative.** It links finding themes to
  Essential Eight / NIST CSF at a high level for learning; it is not an
  audit or certification.

## What I learned

- Modelling first-match semantics properly is the heart of rule auditing:
  containment checks across direction, protocol, source, destination and
  ports decide whether a later rule can ever match — and the dangerous case
  is an allow silently shadowing a deny.
- CIDR blocks only nest or are disjoint, so genuine partial overlaps come
  from port ranges and source/destination mixes. Encoding that insight kept
  the conflict check from flagging correct exception-rule design.
- Exposure classification needs care: Python's `ipaddress` private/global
  flags treat documentation ranges as non-global, so the auditor classifies
  RFC 1918 space explicitly and treats the sample documentation ranges as
  the public examples they are meant to be.
- Quarantine-on-import and separation-of-duties change approval are small
  features that make a security tool feel like the real internal platforms
  used in network operations teams.
- Keeping the core standard-library-only made the project trivially runnable
  and testable anywhere, at the cost of hand-writing the HTTP layer — a
  trade-off worth it for a portfolio piece a reviewer opens cold.

## Licence

MIT — see [LICENSE](LICENSE).
