"""Token-authenticated REST API on the standard-library HTTP server.

Routes (all except ``GET /health`` require ``Authorization: Bearer <token>``):

- ``GET    /health``
- ``GET    /api/dashboard``
- ``GET    /api/rules``            ``POST /api/rules``
- ``GET    /api/rules/{id}``       ``DELETE /api/rules/{id}``
- ``POST   /api/audit/run``        ``GET  /api/findings``
- ``GET    /api/remediation``      ``GET  /api/compliance``
- ``POST   /api/import``           body: {"format": "csv"|"json", "content": "..."}
- ``GET    /api/changes``          ``POST /api/changes``
- ``POST   /api/changes/{id}/decide``   ``POST /api/changes/{id}/apply``
- ``GET    /api/report?format=json|html``
- ``GET    /api/audit-log``
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from firewall_auditor.infra.auth import TokenAuth
from firewall_auditor.services.platform import AuditPlatform

MAX_BODY_BYTES = 2_000_000


def make_handler(platform: AuditPlatform, auth: TokenAuth) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "FirewallAuditor/1.0"

        # -- plumbing -------------------------------------------------------
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass  # keep test and demo output clean

        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: object) -> None:
            self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

        def _error(self, status: int, message: str) -> None:
            self._send_json(status, {"error": message})

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                raise ValueError("request body too large")
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("request body must be valid JSON") from exc
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            return payload

        def _actor(self) -> str:
            return self.headers.get("X-Actor", "api").strip() or "api"

        def _authorised(self) -> bool:
            if auth.verify(self.headers.get("Authorization")):
                return True
            self._error(401, "missing or invalid bearer token")
            return False

        # -- routing ----------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802 - http.server naming
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            try:
                if path == "/health":
                    self._send_json(200, {"status": "ok", "service": "firewall-rule-auditor"})
                    return
                if not self._authorised():
                    return
                if path == "/api/dashboard":
                    self._send_json(200, platform.dashboard())
                elif path == "/api/rules":
                    self._send_json(
                        200, {"rules": [rule.to_dict() for rule in platform.list_rules()]}
                    )
                elif match := re.fullmatch(r"/api/rules/(\d+)", path):
                    self._send_json(200, platform.get_rule(int(match.group(1))).to_dict())
                elif path == "/api/findings":
                    self._send_json(200, {"findings": platform.latest_findings()})
                elif path == "/api/remediation":
                    self._send_json(200, platform.remediation_plan())
                elif path == "/api/compliance":
                    self._send_json(200, platform.compliance())
                elif path == "/api/changes":
                    self._send_json(
                        200,
                        {"changes": [c.to_dict() for c in platform.list_changes()]},
                    )
                elif path == "/api/report":
                    report_format = parse_qs(parsed.query).get("format", ["json"])[0]
                    body = platform.report(report_format)
                    content_type = (
                        "text/html; charset=utf-8"
                        if report_format.lower() == "html"
                        else "application/json"
                    )
                    self._send(200, body.encode("utf-8"), content_type)
                elif path == "/api/audit-log":
                    self._send_json(200, {"audit_log": platform.repo.list_audit()})
                else:
                    self._error(404, f"route not found: GET {path}")
            except KeyError as exc:
                self._error(404, str(exc).strip("'"))
            except ValueError as exc:
                self._error(400, str(exc))

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            try:
                if not self._authorised():
                    return
                body = self._read_json()
                if path == "/api/rules":
                    rule = platform.create_rule(body, actor=self._actor())
                    self._send_json(201, rule.to_dict())
                elif path == "/api/audit/run":
                    self._send_json(200, platform.run_audit(actor=self._actor()))
                elif path == "/api/import":
                    content = body.get("content")
                    if not isinstance(content, str):
                        raise ValueError("import body needs a string 'content' field")
                    result = platform.import_text(
                        content, str(body.get("format", "csv")), actor=self._actor()
                    )
                    self._send_json(200, result.to_dict())
                elif path == "/api/changes":
                    change = platform.propose_change(
                        title=str(body.get("title", "")),
                        change_type=str(body.get("change_type", "")),
                        proposed_by=str(body.get("proposed_by", "")),
                        description=str(body.get("description", "")),
                        target_rule_id=body.get("target_rule_id"),
                        payload=body.get("payload") or {},
                        actor=self._actor(),
                    )
                    self._send_json(201, change.to_dict())
                elif match := re.fullmatch(r"/api/changes/(\d+)/decide", path):
                    change = platform.decide_change(
                        int(match.group(1)),
                        decision=str(body.get("decision", "")),
                        decided_by=str(body.get("decided_by", "")),
                        reason=str(body.get("reason", "")),
                    )
                    self._send_json(200, change.to_dict())
                elif match := re.fullmatch(r"/api/changes/(\d+)/apply", path):
                    change = platform.apply_change(
                        int(match.group(1)), actor=self._actor()
                    )
                    self._send_json(200, change.to_dict())
                else:
                    self._error(404, f"route not found: POST {path}")
            except KeyError as exc:
                self._error(404, str(exc).strip("'"))
            except ValueError as exc:
                self._error(400, str(exc))

        def do_DELETE(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            try:
                if not self._authorised():
                    return
                if match := re.fullmatch(r"/api/rules/(\d+)", path):
                    platform.delete_rule(int(match.group(1)), actor=self._actor())
                    self._send_json(200, {"deleted": int(match.group(1))})
                else:
                    self._error(404, f"route not found: DELETE {path}")
            except KeyError as exc:
                self._error(404, str(exc).strip("'"))
            except ValueError as exc:
                self._error(400, str(exc))

    return Handler


def create_server(
    platform: AuditPlatform, token: str, host: str = "127.0.0.1", port: int = 8000
) -> ThreadingHTTPServer:
    """Create (but do not start) the API server. Refuses an empty token."""
    auth = TokenAuth(token)
    return ThreadingHTTPServer((host, port), make_handler(platform, auth))


def serve(db_path: str, token: str, host: str = "127.0.0.1", port: int = 8000) -> None:
    platform = AuditPlatform(db_path)
    server = create_server(platform, token, host=host, port=port)
    print(f"Firewall Rule Auditor API listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover - interactive use
        pass
    finally:
        server.server_close()
