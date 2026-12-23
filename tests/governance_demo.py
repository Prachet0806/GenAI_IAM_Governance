"""The real API on demo data, for the browser tests in frontend/e2e/governance.spec.ts. Not for deployment.

Run from the repository root: python -m tests.governance_demo [port]. It listens on loopback only, keeps its
data in a temporary SQLite file, and replaces token validation with "subject|groups|account".
"""

import os
import sys
import tempfile
from pathlib import Path

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
FOLDER = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
ISSUER = "https://login.example"
os.environ.update({
    "DB_URL": f"sqlite:///{Path(FOLDER.name, 'demo.db').as_posix()}", "APP_ENV": "development", "MOCK_IAM": "false",
    "LOCAL_ONLY": "true", "ENABLE_GENAI": "false", "ENABLE_UNIFIED_GOVERNANCE": "true", "OIDC_ISSUER": ISSUER,
    "OIDC_ACCOUNT_SCOPE_CLAIM": "accounts", "OIDC_ALLOW_UNVERIFIED_REVIEWER_ASSIGNMENTS": "true",
    "AGENT_CREDENTIAL_SIGNING_KEY": "demo-only-" * 5,
    "MCP_GATEWAY_UPSTREAM_TOKENS": '{"111111111111": {"https://files": "demo-upstream"}}',
    "REVIEWER_GROUP": "reviewers", "CAMPAIGN_ADMIN_GROUP": "campaign-admins", "AUDITOR_GROUP": "auditors",
    "AGENT_ADMIN_GROUP": "agent-admins", "GOVERNANCE_ANALYST_GROUP": "analysts",
    "AGENT_REVIEWER_GROUP": "agent-reviewers"})

import uvicorn  # noqa: E402

from api import review_service  # noqa: E402
from common import auth, config  # noqa: E402
from common.agent_identity import delegation as delegations  # noqa: E402
from common.agent_runtime import gateway  # noqa: E402
from common.db import db  # noqa: E402
from common.governance import certification  # noqa: E402
from common.governance.adapters import read_snapshot  # noqa: E402
from lambdas.identity_center_discovery import handler as identity_center  # noqa: E402
from scripts import migrate  # noqa: E402
from tests.test_agent_runtime import _call, _soon, _tool_ids, _world  # noqa: E402
from tests.test_ai_assets import ACCOUNT  # noqa: E402
from tests.test_governance_paths import (  # noqa: E402
    ADMIN, READ, _arn, _declare, _document, _refresh_inventory, _role, _scan)
from tests.test_identity_links import _Center, _collect, _iam_user, _link, _trust, _trusting  # noqa: E402


def _seed():
    """Every path form: E1, E1 with trust, and T2 through IAM, a direct assignment and a group."""
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        _refresh_inventory(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p), _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
    deploy = _trusting("deploy", "AROA9", _trust({"AWS": _arn()}))
    _scan(_role([_document(READ), _document(ADMIN)]), deploy)
    _declare(p)

    center = _Center()
    identity_center._clients = lambda: (center, center, center)
    config.iam_source_mode = lambda: "AWS"
    _collect()
    _link(_iam_user(), "IAM_USER", person="carol")
    _link("u-carol", person="carol")
    _link("u-dave", person="alice")  # a disabled account, reached through a group
    _link("u-erin", person="erin", confirm=False)

    gateway.mcp.http_rpc = lambda *_, **__: lambda method, params=None, notify=False: (
        {"content": [{"type": "text", "text": "ok"}], "isError": False} if method == "tools/call" else {})
    _, headers = gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    _call(token, headers["Mcp-Session-Id"], 2, "read_file", {"path": "/srv/share/a"})
    _call(token, headers["Mcp-Session-Id"], 3, "read_file", {"path": "/etc/passwd"})

    with read_snapshot() as reader:
        planned, _ = certification.plan_batch(reader, ACCOUNT)
    with db.get_connection() as conn:
        certification.create_batch(conn, ACCOUNT, "Q4 agents", "rita", _soon(7), "cara", planned)


if __name__ == "__main__":
    migrate.apply_sqlite()
    _seed()
    auth.verify_access_token = lambda token: dict(zip(
        ("sub", "groups", "accounts"), (lambda s, g, a: (s, g.split(","), [a]))(*token.split("|"))))
    uvicorn.run(review_service.app, host="127.0.0.1", port=PORT, log_level="warning")
