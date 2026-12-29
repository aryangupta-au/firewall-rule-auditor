"""Command-line interface.

Examples:
    PYTHONPATH=src python3 -m firewall_auditor --db demo.db seed-demo
    PYTHONPATH=src python3 -m firewall_auditor --db demo.db dashboard
    PYTHONPATH=src python3 -m firewall_auditor --db demo.db audit
    PYTHONPATH=src python3 -m firewall_auditor --db demo.db import rules.csv
    PYTHONPATH=src python3 -m firewall_auditor --db demo.db report --format html > report.html
    FIREWALL_AUDITOR_TOKEN=secret PYTHONPATH=src python3 -m firewall_auditor --db demo.db serve
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from firewall_auditor.api import server as api_server
from firewall_auditor.services.platform import AuditPlatform


def _print_json(payload: object) -> None:
    print(json.dumps(payload, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firewall-auditor",
        description="Audit firewall rule sets for risky, shadowed and stale rules.",
    )
    parser.add_argument("--db", default="firewall-auditor.db", help="SQLite database path")
    parser.add_argument("--actor", default="cli", help="actor name recorded in the audit log")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("seed-demo", help="seed the synthetic demo rule set")
    sub.add_parser("dashboard", help="show posture summary and top findings")
    sub.add_parser("rules", help="list rules in evaluation order")
    sub.add_parser("audit", help="run an audit and persist findings")
    sub.add_parser("findings", help="show findings from the latest audit run")
    sub.add_parser("remediation", help="show the prioritised remediation plan")
    sub.add_parser("compliance", help="show the illustrative compliance mapping")
    sub.add_parser("changes", help="list change requests")
    sub.add_parser("audit-log", help="show recent audit-log entries")

    import_cmd = sub.add_parser("import", help="import a CSV or JSON rule export")
    import_cmd.add_argument("file", help="path to the .csv or .json export")
    import_cmd.add_argument("--format", choices=["csv", "json"], default=None)

    report_cmd = sub.add_parser("report", help="print a JSON or HTML audit report")
    report_cmd.add_argument("--format", choices=["json", "html"], default="json")

    propose = sub.add_parser("propose-change", help="propose a rule change")
    propose.add_argument("--title", required=True)
    propose.add_argument("--type", required=True, choices=["remove", "modify", "add"])
    propose.add_argument("--proposed-by", required=True)
    propose.add_argument("--description", default="")
    propose.add_argument("--target-rule-id", type=int, default=None)
    propose.add_argument("--payload", default="{}", help="JSON payload for modify/add")

    decide = sub.add_parser("decide-change", help="approve or reject a change request")
    decide.add_argument("change_id", type=int)
    decide.add_argument("--decision", required=True, choices=["approve", "reject"])
    decide.add_argument("--decided-by", required=True)
    decide.add_argument("--reason", default="")

    apply_cmd = sub.add_parser("apply-change", help="apply an approved change request")
    apply_cmd.add_argument("change_id", type=int)

    serve = sub.add_parser("serve", help="serve the REST API (needs a token)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument(
        "--token",
        default=None,
        help="API token (or set FIREWALL_AUDITOR_TOKEN)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "serve":
            token = args.token or os.environ.get("FIREWALL_AUDITOR_TOKEN", "")
            if not token:
                print(
                    "error: set FIREWALL_AUDITOR_TOKEN or pass --token to serve the API",
                    file=sys.stderr,
                )
                return 2
            api_server.serve(args.db, token, host=args.host, port=args.port)
            return 0

        platform = AuditPlatform(args.db)
        actor = args.actor
        if args.command == "seed-demo":
            count = platform.seed_demo(actor=actor)
            _print_json({"seeded_rules": count, "note": "synthetic sample data"})
        elif args.command == "dashboard":
            _print_json(platform.dashboard())
        elif args.command == "rules":
            _print_json({"rules": [rule.to_dict() for rule in platform.list_rules()]})
        elif args.command == "audit":
            _print_json(platform.run_audit(actor=actor))
        elif args.command == "findings":
            _print_json({"findings": platform.latest_findings()})
        elif args.command == "remediation":
            _print_json(platform.remediation_plan())
        elif args.command == "compliance":
            _print_json(platform.compliance())
        elif args.command == "changes":
            _print_json({"changes": [c.to_dict() for c in platform.list_changes()]})
        elif args.command == "audit-log":
            _print_json({"audit_log": platform.repo.list_audit()})
        elif args.command == "import":
            path = Path(args.file)
            source_format = args.format or path.suffix.lstrip(".").lower()
            result = platform.import_text(
                path.read_text(encoding="utf-8"), source_format, actor=actor
            )
            _print_json(result.to_dict())
        elif args.command == "report":
            print(platform.report(args.format))
        elif args.command == "propose-change":
            try:
                payload = json.loads(args.payload)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid --payload JSON: {exc.msg}") from exc
            change = platform.propose_change(
                title=args.title,
                change_type=args.type,
                proposed_by=args.proposed_by,
                description=args.description,
                target_rule_id=args.target_rule_id,
                payload=payload,
                actor=actor,
            )
            _print_json(change.to_dict())
        elif args.command == "decide-change":
            change = platform.decide_change(
                args.change_id,
                decision=args.decision,
                decided_by=args.decided_by,
                reason=args.reason,
            )
            _print_json(change.to_dict())
        elif args.command == "apply-change":
            _print_json(platform.apply_change(args.change_id, actor=actor).to_dict())
        else:  # pragma: no cover - argparse restricts commands
            print(f"unknown command: {args.command}", file=sys.stderr)
            return 2
    except (ValueError, KeyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
