# Testing

The Python test suite uses only the standard library (`unittest`) and runs
with no installs:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Coverage by file

| File | What it covers |
|---|---|
| `tests/test_networks.py` | CIDR parsing/normalisation, containment, overlap, exposure classification, breadth buckets, port-spec parsing |
| `tests/test_checks.py` | Every single-rule check: any-any, broad source, dangerous/management ports, logging, owner/justification, expiry, unused, disabled |
| `tests/test_engine.py` | First-match pairwise analysis: shadowed, redundant and conflicting rules, the narrow-exception non-conflict case, missing deny-all, duplicate names, prioritisation |
| `tests/test_scoring_remediation.py` | Risk-score clamping, posture score/grades, remediation plan and due windows, compliance mapping |
| `tests/test_parser_importer.py` | Column aliases, value normalisation, port-list expansion, CSV/JSON parsing, quarantine behaviour |
| `tests/test_platform_changes.py` | Seeding, dashboard, audit persistence, reports (including HTML escaping), the full change-request workflow and separation of duties |
| `tests/test_api_cli.py` | Token auth, live HTTP API on an ephemeral port, CLI seed/audit/import/report/change flows |

## Determinism

Tests that depend on dates pass a fixed audit date (`tests/helpers.py`
`TODAY`) and the seed data is generated relative to that date, so results do
not drift as the calendar moves. The API tests bind port 0 (an ephemeral
port) and shut the server down afterwards.

## Dashboard

The React/TypeScript dashboard is type-checked in CI
(`npm run typecheck`). It has no unit tests; the API contract it consumes is
covered by the Python API tests.
