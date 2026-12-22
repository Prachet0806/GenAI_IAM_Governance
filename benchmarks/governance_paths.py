"""D13 benchmark: server-side time of GET /governance/paths on Postgres (docs/unified-governance.md, gate G1).

Creates and drops its own schema in POSTGRES_TEST_URL. Sequential requests, one client, no cache:
    python -m benchmarks.governance_paths --requests 1000 --warmup 50
Requests run in-process, so the time covers routing, scope checks, queries and JSON, but not
network transfer or OIDC signature checks.
"""

import argparse
import contextlib
import io
import json
import os
import platform
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import psycopg2

from common import auth, evidence, source_scanner
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets import registry as inventory
from common.blueprints import registry as blueprints
from common.db import db
from common.governance import runtime_identity
from lambdas.risk_evaluation.handler import evaluate_risk
from scripts import migrate
from scripts.summarize_ai_telemetry import percentile

ACCOUNT = "111111111111"
AGENTS, SERVERS, TOOLS, GRANTS, DIRECTORY_USERS = 200, 50, 20, 10_000, 500
HEAVY = 5  # servers whose role holds 200 grants; the other roles hold 5
READ = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::reports/q1.csv"}]}


def _principal(unique_id, arn, kind, grant_type, grants):
    return {"UserId": unique_id, "UserName": unique_id, "Arn": arn, "PrincipalKind": kind,
            "CreateDate": datetime.now(timezone.utc), "Policies": [
                {"GrantType": grant_type, "PolicyArn": f"{unique_id}-p{i}", "AttachmentId": f"{unique_id}-p{i}",
                 "PolicyName": f"p{i}", "Document": READ} for i in range(grants)]}


def _seed_iam():
    roles = [_principal(f"AROA{n}", f"arn:aws:iam::{ACCOUNT}:role/r{n}", "IAM_ROLE", "ROLE_INLINE",
                        200 if n < HEAVY else 5) for n in range(SERVERS)]
    people = [_principal(f"idc-{n}", f"arn:aws:identitystore:::user/{n}", "IDENTITY_CENTER_USER",
                         "IDENTITY_CENTER_ASSIGNMENT", 1) for n in range(DIRECTORY_USERS)]
    for scope, principals in ((evidence.IAM_ROLE_POLICY_SCOPE, roles), (evidence.IDENTITY_CENTER_SCOPE, people)):
        assert source_scanner.publish_source(
            ACCOUNT, scope, iter(principals), covered=[], unassessed=[])["status"] == "COMPLETE"
    evaluate_risk(None, None)
    # The remaining grants belong to roles no server uses. Copying one assessed grant is much faster
    # than publishing each, and gives the queries the same tables and row sizes to search.
    filler = GRANTS - sum(len(p["Policies"]) for p in roles + people)
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("""SELECT gp.grant_id,go.observation_id,gra.assessment_id FROM grant_paths gp
            JOIN grant_observations go USING (grant_id) JOIN grant_risk_assessments gra USING (observation_id)
            WHERE gp.principal_id=%s LIMIT 1""", (f"AROA{SERVERS - 1}",))
        ids = cur.fetchone()
        for table, key, replace in (
                ("users", "user_id", {"arn": "'arn:filler:' || n"}),
                ("grant_paths", "grant_id", {"principal_id": "'filler-' || (n %% 1000)", "attachment_id": "'filler-' || n"}),
                ("grant_observations", "observation_id", {"grant_id": "'filler-' || n",
                                                          "principal_arn": "'arn:filler:' || (n %% 1000)"}),
                ("grant_risk_assessments", "assessment_id", {"observation_id": "'filler-' || n"})):
            cur.execute("""SELECT column_name FROM information_schema.columns
                WHERE table_schema=current_schema() AND table_name=%s ORDER BY ordinal_position""", (table,))
            columns = [row[0] for row in cur.fetchall()]
            values = {key: "'filler-' || n", **replace}
            source_key = {"users": f"AROA{SERVERS - 1}", "grant_paths": ids[0], "grant_observations": ids[1],
                          "grant_risk_assessments": ids[2]}[table]
            cur.execute(f"""INSERT INTO {table} ({','.join(columns)})
                SELECT {','.join(values.get(c, 't.' + c) for c in columns)}
                FROM {table} t, generate_series(0,%s) n WHERE t.{key}=%s""",
                (999 if table == "users" else filler - 1, source_key))
        cur.execute("SELECT COUNT(*) FROM grant_observations")
        assert cur.fetchone()[0] == GRANTS


def _seed_agents() -> list[str]:
    now = datetime.now(timezone.utc).isoformat()
    with db.get_connection() as conn:
        manual = inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
        inventory.record_observation(conn, ACCOUNT, manual, now, [
            {"kind": "AGENT", "external_id": f"agent-{n}", "name": f"agent-{n}",
             "owners": [{"type": "USER", "ref": "alice"}]} for n in range(AGENTS)]
            + [{"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"}], [])

    def server(n):
        name = f"mcp-{n}"
        with db.get_connection() as conn:
            source = inventory.register_source(conn, ACCOUNT, "MCP", name, "admin")
            tools = [f"{name}/tool_{i}" for i in range(TOOLS)]
            inventory.record_observation(conn, ACCOUNT, source, now, [
                {"kind": "MCP_SERVER", "external_id": name, "name": name, "attributes": {"url": f"https://{name}"}},
                *({"kind": "TOOL", "external_id": tool, "name": tool.split("/")[1],
                   "attributes": {"input_schema": {"type": "object"}}} for tool in tools)],
                [{"from": ["MCP_SERVER", name], "relation": "PROVIDES_TOOL", "to": ["TOOL", tool]} for tool in tools])
        with db.get_connection() as conn:
            server_id = next(a["asset_id"] for a in inventory.current_assets(conn, ACCOUNT) if a["external_id"] == name)
            runtime_identity.declare(conn, ACCOUNT, server_id, "CONFIGURED_TO_AUTHENTICATE_AS", "IAM_ROLE",
                                     f"arn:aws:iam::{ACCOUNT}:role/r{n}", "admin", "benchmark")

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(server, range(SERVERS)))
    with db.get_connection() as conn:
        pins = {a["external_id"]: {"asset_id": a["asset_id"], "content_sha256": a["content_sha256"]}
                for a in inventory.current_assets(conn, ACCOUNT)}

    def agent(n):
        # Five tools from each of four servers. One agent in ten also uses a server with a 200-grant role.
        light = [HEAVY + (n * 4 + i) % (SERVERS - HEAVY) for i in range(4)]
        servers = [n // 10 % HEAVY, *light[1:]] if n % 10 == 0 else light
        tools = [f"mcp-{s}/tool_{(n + i) % TOOLS}" for s in servers for i in range(5)]
        content = {"agent": pins[f"agent-{n}"], "models": [pins["gpt"]], "resources": [],
                   "mcp_servers": [pins[f"mcp-{s}"] for s in servers],
                   "tools": [{**pins[tool], "mode": "REQUIRE_APPROVAL"} for tool in tools]}
        with db.get_connection() as conn:
            blueprint = blueprints.create_blueprint(conn, ACCOUNT, f"bp-{n}", "alice", "bob", content)
            blueprints.submit(conn, ACCOUNT, blueprint, 1, "bob")
            blueprints.approve(conn, ACCOUNT, blueprint, 1, "dana")
            principal = agents.register(conn, ACCOUNT, pins[f"agent-{n}"]["asset_id"], "alice", "admin")
            agents.accept_ownership(conn, ACCOUNT, principal, "alice")
            expires = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            delegations.grant(conn, ACCOUNT, principal, blueprint, [pins[t]["asset_id"] for t in tools], expires, "alice")
        return principal

    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(agent, range(AGENTS)))


def measure(principals: list[str], requests: int, warmup: int) -> dict:
    from fastapi.testclient import TestClient

    from api import review_service

    os.environ.update(ENABLE_UNIFIED_GOVERNANCE="true", GOVERNANCE_ANALYST_GROUP="analysts", APP_ENV="development",
                      OIDC_ACCOUNT_SCOPE_CLAIM="accounts")
    auth.verify_access_token = lambda token: {"sub": "bench", "groups": ["analysts"], "accounts": [ACCOUNT]}
    client = TestClient(review_service.app, headers={"Authorization": "Bearer bench"})
    times, truncated, paths, size = [], 0, 0, 0
    for index in range(warmup + requests):
        started = time.perf_counter()
        response = client.get("/governance/paths", params={
            "template": "E1", "subject": principals[index % len(principals)]})
        elapsed = (time.perf_counter() - started) * 1000
        assert response.status_code == 200, response.text
        if index >= warmup:
            body = response.json()
            assert body["paths"] and all(path["status"] == "CURRENT" for path in body["paths"])
            times.append(elapsed)
            truncated += body["truncated"]
            paths += len(body["paths"])
            size = max(size, len(response.content))
    return {**{f"p{int(q * 100)}_ms": round(percentile(times, q), 1) for q in (.5, .95, .99)},
            "max_ms": round(max(times), 1), "requests": requests, "warmup": warmup,
            "capped_share": truncated / requests, "mean_paths": paths / requests, "largest_response_bytes": size}


def full_scans(principal: str) -> dict:
    """Statements of one evaluation, and the tables over 1,000 rows that any of them reads in full."""
    from common.governance import adapters, paths

    statements, execute = {}, db.execute
    count = 0

    def record(cur, sql, params=()):
        nonlocal count
        count += 1
        statements.setdefault(sql, params)
        return execute(cur, sql, params)

    db.execute = record
    try:
        with adapters.read_snapshot() as reader:
            paths.agent_exposure(reader, ACCOUNT, principal, [ACCOUNT])
    finally:
        db.execute = execute
    scanned = set()
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT relname FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND reltuples>1000")
        large = {row[0] for row in cur.fetchall()}
        for sql, params in statements.items():
            execute(cur, "EXPLAIN " + sql, params)
            plan = [row[0] for row in cur.fetchall()]
            scanned |= {table for table in large for line in plan if f"Seq Scan on {table} " in line}
    return {"statements_per_evaluation": count, "distinct_statements": len(statements),
            "large_tables_read_in_full": sorted(scanned)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--warmup", type=int, default=50)
    args = parser.parse_args()
    url, schema = os.environ["POSTGRES_TEST_URL"], f"bench_{uuid.uuid4().hex}"
    admin = psycopg2.connect(url)
    admin.autocommit = True
    cur = admin.cursor()
    cur.execute(f"CREATE SCHEMA {schema}")
    os.environ["DB_URL"] = f"{url}?options=-csearch_path%3D{schema}"
    try:
        started = time.perf_counter()
        with contextlib.redirect_stdout(io.StringIO()):  # structured logs
            migrate.apply_postgres()
            _seed_iam()
            principals = _seed_agents()
            cur.execute("ANALYZE")
            seeded = round(time.perf_counter() - started)
            result = {**measure(principals, args.requests, args.warmup), **full_scans(principals[0])}
        cur.execute("SHOW server_version")
        print(json.dumps({**result, "seed_seconds": seeded, "postgres": cur.fetchone()[0],
                          "python": platform.python_version(), "machine": platform.processor(),
                          "os": platform.platform(), "cpus": os.cpu_count(), "dataset": {
                              "agents": AGENTS, "tools_per_agent": TOOLS, "servers": SERVERS,
                              "grant_observations": GRANTS, "identity_center_users": DIRECTORY_USERS}}, indent=2))
    finally:
        cur.execute(f"DROP SCHEMA {schema} CASCADE")
        admin.close()


if __name__ == "__main__":
    main()
