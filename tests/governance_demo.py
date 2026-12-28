"""The real app on demo data, with a test sign-in. Not for deployment.

    python -m tests.governance_demo         the app on http://localhost:3200, to try by hand
    python -m tests.governance_demo PORT    the API only, for frontend/e2e/governance.spec.ts

Run it from the repository root. It listens on loopback only and keeps its data in a temporary SQLite file, so
every start is a fresh one. The app signs in through its normal OIDC code; the provider is the small one below,
which lets you pick a person instead of asking for a password. Its access tokens are "subject|groups|accounts".
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

WEB_PORT = None if len(sys.argv) > 1 else 3200
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 3201
FOLDER = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
ISSUER = "https://login.example"
os.environ.update({
    "DB_URL": f"sqlite:///{Path(FOLDER.name, 'demo.db').as_posix()}", "APP_ENV": "development", "LIVE_AWS": "false",
    "LOCAL_ONLY": "true", "ENABLE_GENAI": "false", "ENABLE_UNIFIED_GOVERNANCE": "true", "OIDC_ISSUER": ISSUER,
    "OIDC_ACCOUNT_SCOPE_CLAIM": "accounts", "OIDC_ALLOW_UNVERIFIED_REVIEWER_ASSIGNMENTS": "true",
    "AGENT_CREDENTIAL_SIGNING_KEY": "demo-only-" * 5,
    "MCP_GATEWAY_UPSTREAM_TOKENS": json.dumps({
        "111111111111": {"https://files": "demo-upstream"},
        "222222222222": {"https://billing": "demo-shared", "https://notes": "demo-shared"}}),
    "GOVERNANCE_CREDENTIAL_REF_KEY": "demo-only-" * 5, "GOVERNANCE_CREDENTIAL_REF_KEY_ID": "demo",
    "REVIEWER_GROUP": "reviewers", "CAMPAIGN_ADMIN_GROUP": "campaign-admins", "AUDITOR_GROUP": "auditors",
    "AGENT_ADMIN_GROUP": "agent-admins", "GOVERNANCE_ANALYST_GROUP": "analysts",
    "AGENT_REVIEWER_GROUP": "agent-reviewers"})

import jwt  # noqa: E402
import uvicorn  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from fastapi import HTTPException, Request  # noqa: E402
from fastapi.responses import HTMLResponse, RedirectResponse  # noqa: E402

from api import review_service  # noqa: E402
from common import auth, config, evidence, source_scanner  # noqa: E402
from common.agent_identity import delegation as delegations  # noqa: E402
from common.agent_identity import registry as agents  # noqa: E402
from common.agent_runtime import gateway  # noqa: E402
from common.ai_assets import mcp  # noqa: E402
from common.ai_assets import registry as inventory  # noqa: E402
from common.blueprints import registry as blueprints  # noqa: E402
from common.db import db  # noqa: E402
from common.governance import certification, gateway_config, runtime_identity  # noqa: E402
from common.governance.adapters import read_snapshot  # noqa: E402
from lambdas.identity_center_discovery import handler as identity_center  # noqa: E402
from scripts import migrate  # noqa: E402
from tests.test_agent_runtime import _call, _soon, _tool_ids, _world  # noqa: E402
from tests.test_ai_assets import ACCOUNT, OTHER  # noqa: E402
from tests.test_governance_paths import (  # noqa: E402
    ADMIN, EDGE, READ, _arn, _declare, _document, _refresh_inventory, _role, _scan)
from tests.test_identity_links import (  # noqa: E402
    _act, _Center, _collect, _iam_user, _link, _trust, _trusting)

# --- sign-in ---

PEOPLE = {
    "bea": ("analysts", "Governance analyst: traces paths and findings, confirms identity links"),
    "ann": ("analysts", "Second analyst: proposed the links that bea confirms"),
    "adam": ("agent-admins", "Agent admin: registers agents and declares server identities"),
    "cara": ("campaign-admins", "Campaign admin: creates certification batches"),
    "rita": ("agent-reviewers", "Agent reviewer: decides the items assigned to rita"),
    "aud": ("auditors", "Auditor: reads everything, changes nothing"),
    "alice": ("staff", "Owns ops-agent and has no other role"),
    "erin": ("staff", "Has no role; an analyst proposed a link to erin"),
}
PROVIDER = f"http://127.0.0.1:{PORT}/demo-sign-in"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _discovery():
    return {"issuer": PROVIDER, "authorization_endpoint": f"{PROVIDER}/authorize", "token_endpoint": f"{PROVIDER}/token",
            "userinfo_endpoint": f"{PROVIDER}/userinfo",  # Auth.js requires it to be named, and never calls it
            "response_types_supported": ["code"], "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"]}


def _authorize(redirect_uri: str, state: str = ""):
    if urlsplit(redirect_uri).hostname not in ("127.0.0.1", "localhost"):
        raise HTTPException(status_code=400, detail="Only this computer can sign in here")
    links = "".join(
        f'<li><a href="{escape(redirect_uri)}?{escape(urlencode({"code": sub, "state": state}))}">{sub}</a> {escape(about)}</li>'
        for sub, (_, about) in PEOPLE.items())
    return HTMLResponse(f"""<!doctype html><html lang="en"><title>Demo sign-in</title>
        <style>body{{font:16px/1.6 system-ui;max-width:42rem;margin:4rem auto;padding:0 1rem}}</style>
        <h1>Demo sign-in</h1><p>Pick who to be. Nobody here is real, and there is no password.</p><ul>{links}</ul></html>""")


async def _token(request: Request):
    sub = parse_qs((await request.body()).decode()).get("code", [""])[0]
    if sub not in PEOPLE:
        raise HTTPException(status_code=400, detail="Unknown person")
    now, hours = int(time.time()), 8 * 3600
    identity = {"iss": PROVIDER, "aud": "demo", "sub": sub, "name": sub, "iat": now, "exp": now + hours}
    return {"token_type": "Bearer", "expires_in": hours, "id_token": jwt.encode(identity, _KEY, algorithm="RS256"),
            "access_token": f"{sub}|{PEOPLE[sub][0]}|{ACCOUNT},{OTHER}"}


# --- data ---

def _seed():
    """In the first account, every path form: E1, E1 with trust, and T2 through IAM, an assignment and a group."""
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
    return center


def _observe(owner_of_notes="iris"):
    """The second account's agents and MCP servers; returns the current pins by name."""
    now = datetime.now(timezone.utc).isoformat()
    owners = {"billing-agent": "gina", "export-agent": "hugo", "notes-agent": owner_of_notes}
    servers = {"billing-mcp": ("https://billing", ("list_invoices", "read_exports")),
               "notes-mcp": ("https://notes", ("search_notes",))}
    with db.get_connection() as conn:
        manual = inventory.register_source(conn, OTHER, "MANUAL", "platform", "admin")
        inventory.record_observation(conn, OTHER, manual, now, [
            *({"kind": "AGENT", "external_id": name, "name": name, "owners": [{"type": "USER", "ref": owner}]}
              for name, owner in owners.items()),
            {"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"}], [])
        for name, (url, tools) in servers.items():
            found = inventory.register_source(conn, OTHER, "MCP", name, "admin")
            inventory.record_observation(conn, OTHER, found, now, *mcp.observation_assets(name, url, {
                "protocol_version": "v", "server_info": {"version": "1"},
                "tools": [{"name": tool, "inputSchema": {"type": "object"}} for tool in tools]}))
        return {asset["external_id"]: {key: asset[key] for key in ("asset_id", "content_sha256")}
                for asset in inventory.current_assets(conn, OTHER)}


def _seed_findings(center):
    """In the second account, one finding of every type (docs/unified-governance.md, 10)."""
    external = _trusting("partner", "AROB2", _trust({"AWS": "arn:aws:iam::333333333333:root"}), account=OTHER)
    _scan(_role([_document(READ)], name="billing-mcp", unique_id="AROB1", account=OTHER), account=OTHER)
    pins = _observe()
    invoices, exports = pins["billing-mcp/list_invoices"], pins["billing-mcp/read_exports"]
    with db.get_connection() as conn:
        for tool in (invoices, exports):  # search_notes is left without one
            blueprints.attest_tool(conn, OTHER, tool["asset_id"], "READ", "Read the server source", "dana")
        runtime_identity.declare(conn, OTHER, pins["billing-mcp"]["asset_id"], EDGE, "IAM_ROLE",
                                 _arn("billing-mcp", OTHER), "adam", "Deployment manifest")  # none for notes-mcp
        for agent, owner, tool in (("billing-agent", "gina", invoices), ("export-agent", "hugo", exports),
                                   ("notes-agent", "iris", invoices)):
            blueprint = blueprints.create_blueprint(conn, OTHER, agent, owner, "bob", {
                "agent": pins[agent], "models": [pins["gpt"]], "mcp_servers": [pins["billing-mcp"]], "resources": [],
                "tools": [{**tool, "mode": "ALLOW"}]})
            blueprints.submit(conn, OTHER, blueprint, 1, "bob")
            blueprints.approve(conn, OTHER, blueprint, 1, "dana")
            principal = agents.register(conn, OTHER, pins[agent]["asset_id"], owner, "adam")
            agents.accept_ownership(conn, OTHER, principal, owner)
            delegations.grant(conn, OTHER, principal, blueprint, [tool["asset_id"]], _soon(3), owner)
    with read_snapshot() as reader:  # rita approved billing-agent, and then its role gained more access
        planned = [item for item in certification.plan_batch(reader, OTHER)[0] if not item["delegation_id"]
                   and agents.load(reader.conn, OTHER, item["principal_id"])["owner_sub"] == "gina"]
    with db.get_connection() as conn:
        certification.create_batch(conn, OTHER, "Q3 agents", "rita", _soon(7), "cara", planned)
    with read_snapshot() as reader:
        [item] = certification.export_items(reader.conn, [OTHER])
    with db.get_connection() as conn:
        certification.decide(conn, item["item_id"], "rita", [OTHER], "APPROVED", "", None, True, True)
    _scan(_role([_document(ADMIN), None], name="billing-mcp", unique_id="AROB1", account=OTHER), external, account=OTHER)
    with db.get_connection() as conn:
        blueprints.attest_tool(conn, OTHER, exports["asset_id"], "READ", "Looked again", "dana", disputed=True,
                               override_reason="It also writes")
    # gina has no link, hugo's was revoked, and iris has a disabled account and has been replaced in the inventory.
    center.assignments[OTHER] = [("USER", "u-hugo"), ("USER", "u-iris")]
    center.users |= {"u-hugo": {"UserName": "hugo", "UserStatus": "ENABLED"},
                     "u-iris": {"UserName": "iris", "UserStatus": "DISABLED"}}
    _collect(OTHER)
    _act(_link("u-hugo", person="hugo", account=OTHER), "REVOKED", "bea")
    _link("u-iris", person="iris", account=OTHER)
    _observe(owner_of_notes="jack")

    def throttled():
        raise RuntimeError("throttled")
        yield
    _iam_user("mallory", "AIDB1", OTHER)
    source_scanner.publish_source(OTHER, evidence.IAM_USER_POLICY_SCOPE, throttled(), covered=[], unassessed=[])
    gateway_config.record(*gateway_config.settings())  # two servers, one credential


# --- run ---

def _start_web():
    """The frontend, signing in through the provider above."""
    frontend, node = Path(__file__).parent.parent / "frontend", shutil.which("node")
    if not node or not (frontend / "node_modules" / "next").exists():
        sys.exit("The demo needs Node.js and the frontend packages: run `pnpm install` in frontend/ first.")
    origin = f"http://localhost:{WEB_PORT}"  # Next.js turns 127.0.0.1 into this, and the sign-in cookies must match
    web = subprocess.Popen(
        [node, "node_modules/next/dist/bin/next", "dev", "--hostname", "localhost", "--port", str(WEB_PORT)], cwd=frontend,
        env={**os.environ, "AUTH_SECRET": "demo-only-" * 5, "AUTH_OIDC_ISSUER": PROVIDER, "AUTH_CLIENT_ID": "demo",
             "AUTH_CLIENT_SECRET": "demo", "AUTH_URL": origin, "FRONTEND_ORIGIN": origin,
             "IAM_API_BASE_URL": f"http://127.0.0.1:{PORT}"})
    print(f"\nDemo: {origin}  (Ctrl+C stops it)\n", flush=True)
    return web


if __name__ == "__main__":
    with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):  # one of the scans fails on purpose, and logs it
        migrate.apply_sqlite()
        _seed_findings(_seed())
    auth.verify_access_token = lambda token: dict(zip(
        ("sub", "groups", "accounts"), (lambda s, g, a: (s, g.split(","), a.split(",")))(*token.split("|"))))
    for path, handler, method in (("/.well-known/openid-configuration", _discovery, "GET"),
                                  ("/authorize", _authorize, "GET"), ("/token", _token, "POST")):
        review_service.app.add_api_route(f"/demo-sign-in{path}", handler, methods=[method], include_in_schema=False)
    web = _start_web() if WEB_PORT else None
    try:
        uvicorn.run(review_service.app, host="127.0.0.1", port=PORT, log_level="warning")
    finally:
        if web:
            web.terminate()
