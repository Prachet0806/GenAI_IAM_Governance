"""Opt-in PostgreSQL scale and tenant-isolation regression checks."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from time import perf_counter
import os

import pytest

from common import repo, workflow, workspaces
from common.ai_assets import registry
from common.db import db
from lambdas.generate_reviews.handler import generate_campaign
from lambdas.risk_evaluation.handler import evaluate_risk
from scripts import migrate
from tests.test_evidence_workflow import ACCOUNT_A, ACCOUNT_B, _policies, _publish
from tests.test_migrations import postgres_schema  # noqa: F401


@pytest.mark.skipif(os.getenv("RUN_GOVERNANCE_SCALE") != "1", reason="opt-in PostgreSQL scale fixture")
def test_large_governance_workspaces(postgres_schema):
    migrate.apply_postgres()
    count = 20_000
    base = _policies()[0]
    policies = [
        {**base, "PolicyArn": f"{base['PolicyArn']}-{index}", "AttachmentId": f"{base['PolicyArn']}-{index}"}
        for index in range(count)
    ]
    for _ in range(24):
        _publish(policies=[])
    snapshot_id, _ = _publish(policies=policies)
    _publish(account=ACCOUNT_B, policies=[])
    evaluate_risk(None, None)
    campaign = generate_campaign({"account_id": ACCOUNT_A}, None)["campaign_id"]

    def record_inventory(index):
        with db.get_connection() as conn:
            source = registry.register_source(conn, ACCOUNT_A, "MCP", f"benchmark-{index}", "admin")
        name = f"benchmark-{index}"
        assets = [{"kind": "MCP_SERVER", "external_id": name, "name": name}] + [
            {"kind": "TOOL", "external_id": f"{name}/tool_{number}", "name": f"tool_{number}"}
            for number in range(1_000)
        ]
        edges = [{"from": ["MCP_SERVER", name], "relation": "PROVIDES_TOOL",
                  "to": ["TOOL", tool["external_id"]]} for tool in assets[1:]]
        with db.get_connection() as conn:
            now = datetime.now(timezone.utc)
            registry.record_observation(conn, ACCOUNT_A, source, (now - timedelta(hours=1)).isoformat(), assets, edges)
            registry.record_observation(conn, ACCOUNT_A, source, now.isoformat(), assets, edges)

    with ThreadPoolExecutor(max_workers=4) as pool:
        tuple(pool.map(record_inventory, range(4)))
    with db.get_connection() as conn:
        repo.assign_campaign_reviewer(conn, campaign, "auditor", "admin")
        now = datetime.now(timezone.utc)
        cur = conn.cursor()
        db.execute(cur, """INSERT INTO review_workflow_events
            (event_id,campaign_id,review_id,event_type,actor_sub,details,created_at)
            SELECT 'scale-' || row_number() OVER (ORDER BY review_id),campaign_id,review_id,
                   'REVIEW_ASSIGNED','admin','{}',?
            FROM access_reviews WHERE campaign_id=? ORDER BY review_id LIMIT 5000""", (now, campaign))
        cur.execute("ANALYZE")
        started = perf_counter()
        first = workflow.queue(conn, "auditor", limit=50, sort_by="risk", account_scopes=[ACCOUNT_A])
        last = workflow.queue(conn, "auditor", limit=50, offset=count - 50, sort_by="risk", account_scopes=[ACCOUNT_A])
        assert len(first) == len(last) == 50
        assert set(row["review_id"] for row in first).isdisjoint(row["review_id"] for row in last)
        assert all(row["snapshot_id"] == snapshot_id for row in first + last)
        assert not workflow.queue(conn, "auditor", account_scopes=[ACCOUNT_B])
        assert workspaces.campaign_progress(conn, campaign)["total"] == count
        assert workflow.queue_summary(conn, "auditor", account_scopes=[ACCOUNT_A])["assigned"] == count
        assert len(registry.current_assets(conn, ACCOUNT_A)) == 4_004
        assert not registry.current_assets(conn, ACCOUNT_B)
        audit = workspaces.audit_events(conn, [ACCOUNT_A], limit=50, offset=4_950, event_type="REVIEW_ASSIGNED")
        assert len(audit["events"]) == 50 and audit["total"] == 5_000
        assert not workspaces.audit_events(conn, [ACCOUNT_B], limit=50)["events"]
        print(f"Governance scale query batch: {perf_counter() - started:.3f} s")
