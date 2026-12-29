import io
import json
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from firewall_auditor.api.server import create_server
from firewall_auditor.cli.main import main
from firewall_auditor.infra.auth import TokenAuth
from firewall_auditor.services.platform import AuditPlatform
from tests.helpers import TODAY

TOKEN = "test-token-123"


class AuthTests(unittest.TestCase):
    def test_verify_bearer_token(self):
        auth = TokenAuth(TOKEN)
        self.assertTrue(auth.verify(f"Bearer {TOKEN}"))
        self.assertFalse(auth.verify("Bearer wrong"))
        self.assertFalse(auth.verify(TOKEN))
        self.assertFalse(auth.verify(None))
        self.assertFalse(auth.verify(""))

    def test_empty_token_rejected(self):
        with self.assertRaises(ValueError):
            TokenAuth("   ")


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.platform = AuditPlatform(":memory:")
        cls.platform.seed_demo(today=TODAY)
        cls.server = create_server(cls.platform, TOKEN, host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, method, path, body=None, token=TOKEN):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        if data:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def test_health_needs_no_auth(self):
        status, body = self.request("GET", "/health", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    def test_dashboard_requires_auth(self):
        status, _ = self.request("GET", "/api/dashboard", token=None)
        self.assertEqual(status, 401)
        status, _ = self.request("GET", "/api/dashboard", token="wrong")
        self.assertEqual(status, 401)

    def test_dashboard_and_rules(self):
        status, body = self.request("GET", "/api/dashboard")
        self.assertEqual(status, 200)
        self.assertGreater(json.loads(body)["rule_count"], 20)
        status, body = self.request("GET", "/api/rules")
        rules = json.loads(body)["rules"]
        self.assertEqual(rules[0]["position"], 10)

    def test_audit_run_and_findings(self):
        status, body = self.request("POST", "/api/audit/run", body={})
        self.assertEqual(status, 200)
        self.assertGreater(json.loads(body)["summary"]["total_findings"], 0)
        status, body = self.request("GET", "/api/findings")
        self.assertEqual(json.loads(body)["findings"][0]["category"], "any_any_allow")

    def test_create_and_delete_rule(self):
        status, body = self.request(
            "POST", "/api/rules",
            body={"name": "API created rule", "action": "allow",
                  "source": "10.0.0.0/24", "destination": "10.0.1.10/32",
                  "port": 8443, "owner": "App team",
                  "justification": "API test", "expiry_date": "2027-12-31"},
        )
        self.assertEqual(status, 201)
        rule_id = json.loads(body)["id"]
        status, _ = self.request("DELETE", f"/api/rules/{rule_id}")
        self.assertEqual(status, 200)
        status, _ = self.request("GET", f"/api/rules/{rule_id}")
        self.assertEqual(status, 404)

    def test_import_endpoint_quarantines(self):
        csv_text = (
            "name,action,source,destination,port\n"
            "Imported rule,allow,10.0.0.0/24,10.0.1.10,443\n"
            "Broken rule,allow,bad-cidr,10.0.1.10,443\n"
        )
        status, body = self.request(
            "POST", "/api/import", body={"format": "csv", "content": csv_text}
        )
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["imported"], 1)
        self.assertEqual(payload["quarantined_count"], 1)

    def test_change_workflow_endpoints(self):
        status, body = self.request(
            "POST", "/api/changes",
            body={"title": "Remove temp rule", "change_type": "remove",
                  "proposed_by": "aryan", "target_rule_id": 20},
        )
        self.assertEqual(status, 201)
        change_id = json.loads(body)["id"]
        # Proposer cannot approve their own change.
        status, _ = self.request(
            "POST", f"/api/changes/{change_id}/decide",
            body={"decision": "approve", "decided_by": "aryan"},
        )
        self.assertEqual(status, 400)
        status, body = self.request(
            "POST", f"/api/changes/{change_id}/decide",
            body={"decision": "reject", "decided_by": "reviewer",
                  "reason": "Keep for the API test"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "rejected")

    def test_report_endpoints(self):
        status, body = self.request("GET", "/api/report?format=json")
        self.assertEqual(status, 200)
        self.assertIn("summary", json.loads(body))
        status, body = self.request("GET", "/api/report?format=html")
        self.assertEqual(status, 200)
        self.assertIn("Firewall Rule Audit Report", body)

    def test_unknown_route_404(self):
        status, _ = self.request("GET", "/api/nope")
        self.assertEqual(status, 404)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_seed_dashboard_audit_flow(self):
        with TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.db")
            code, out, _ = self.run_cli("--db", db, "seed-demo")
            self.assertEqual(code, 0)
            self.assertGreaterEqual(json.loads(out)["seeded_rules"], 20)
            code, out, _ = self.run_cli("--db", db, "dashboard")
            self.assertEqual(code, 0)
            self.assertIn("posture_score", out)
            code, out, _ = self.run_cli("--db", db, "audit")
            self.assertEqual(code, 0)
            self.assertGreater(json.loads(out)["summary"]["total_findings"], 0)
            code, out, _ = self.run_cli("--db", db, "remediation")
            self.assertEqual(code, 0)
            self.assertIn("plan", json.loads(out))

    def test_import_and_report_via_cli(self):
        with TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.db")
            csv_path = Path(tmp) / "rules.csv"
            csv_path.write_text(
                "name,action,source,destination,port,owner,justification,expiry\n"
                "Allow HTTPS,allow,any,10.0.1.10,443,Web team,Site,2027-12-31\n",
                encoding="utf-8",
            )
            code, out, _ = self.run_cli("--db", db, "import", str(csv_path))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["imported"], 1)
            code, out, _ = self.run_cli("--db", db, "report", "--format", "html")
            self.assertEqual(code, 0)
            self.assertIn("Firewall Rule Audit Report", out)

    def test_change_workflow_via_cli(self):
        with TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.db")
            self.run_cli("--db", db, "seed-demo")
            code, out, _ = self.run_cli(
                "--db", db, "propose-change", "--title", "Remove temp rule",
                "--type", "remove", "--proposed-by", "aryan",
                "--target-rule-id", "20",
            )
            self.assertEqual(code, 0)
            change_id = json.loads(out)["id"]
            code, out, _ = self.run_cli(
                "--db", db, "decide-change", str(change_id),
                "--decision", "approve", "--decided-by", "reviewer",
            )
            self.assertEqual(code, 0)
            code, out, _ = self.run_cli("--db", db, "apply-change", str(change_id))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["status"], "applied")

    def test_serve_without_token_fails(self):
        import os
        old = os.environ.pop("FIREWALL_AUDITOR_TOKEN", None)
        try:
            code, _, err = self.run_cli("--db", ":memory:", "serve")
            self.assertEqual(code, 2)
            self.assertIn("FIREWALL_AUDITOR_TOKEN", err)
        finally:
            if old is not None:
                os.environ["FIREWALL_AUDITOR_TOKEN"] = old

    def test_seed_twice_via_cli_errors(self):
        with TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "demo.db")
            self.run_cli("--db", db, "seed-demo")
            code, _, err = self.run_cli("--db", db, "seed-demo")
            self.assertEqual(code, 1)
            self.assertIn("already contains rules", err)


if __name__ == "__main__":
    unittest.main()
