"""Activity timeline (docs/unified-governance.md, section 11): what each event source recorded.

Each source keeps its own event ID, order and timestamp. The sources are returned side by side and never
sorted together, because their clocks and orders are not comparable.
"""

import json

from common.agent_runtime import policy

APPEND_ONLY, LOG = "APPEND_ONLY", "LOG"
_REVIEW = "JOIN access_reviews r ON r.review_id=e.review_id JOIN campaigns c ON c.campaign_id=r.campaign_id"
_CAMPAIGN = "JOIN campaigns c ON c.campaign_id=e.campaign_id"
_DECISION = ("account_id", "principal_id", "owner_sub", "delegation_id", "credential_jti", "execution_id",
             "blueprint_id", "blueprint_version", "server_asset_id", "tool_name", "tool_asset_id", "tool_sha256",
             "server_sha256", "arguments_sha256", "reasons", "approval_id", "evidence_sha256", "evidence_version")
# table: (joins, account, event ID, own sequence, time, actor, event, subject, other columns)
_SOURCES = {
    "review_decision_events": (_REVIEW, "c.account_id", "e.event_id", None, "e.decided_at", "e.reviewer_sub",
                               "e.decision", "e.review_id",
                               ("snapshot_id", "grant_id", "reviewer_comment", "decision_origin")),
    "review_workflow_events": (_CAMPAIGN, "c.account_id", "e.event_id", None, "e.created_at", "e.actor_sub",
                               "e.event_type", "COALESCE(e.review_id,e.campaign_id)",
                               ("campaign_id", "previous_value", "new_value")),
    "campaign_reviewer_events": (_CAMPAIGN, "c.account_id", "e.event_id", None, "e.created_at", "e.actor_sub",
                                 "e.event_type", "e.campaign_id", ("reviewer_sub",)),
    "remediation_approval_events": (_REVIEW, "c.account_id", "e.event_id", None, "e.approved_at", "e.approver_sub",
                                    "e.event_type", "e.review_id",
                                    ("approval_id", "decision_event_id", "action_type", "approval_reason")),
    "remediation_action_events": (_REVIEW, "c.account_id", "e.event_id", "e.event_sequence", "e.created_at",
                                  "e.actor_id", "e.event_type", "e.review_id", ("attempt_id", "action_type")),
    "remediation_reconciliation_events": (_REVIEW, "c.account_id", "e.event_id", "e.event_sequence", "e.created_at",
                                          "e.actor_id", "e.event_type", "e.review_id",
                                          ("request_id", "hold_event_id")),
    "remediation_approval_declines": (_REVIEW, "c.account_id", "e.decline_id", None, "e.declined_at",
                                      "e.approver_sub", "'DECLINED'", "e.review_id", ("decision_event_id", "reason")),
    "blueprint_events": ("", "e.account_id", "e.event_id", "e.seq", "e.recorded_at", "e.actor_sub", "e.event",
                         "e.blueprint_id", ("version", "reason", "content_sha256")),
    "agent_principal_events": ("", "e.account_id", "e.event_id", "e.seq", "e.recorded_at", "e.actor_sub", "e.event",
                               "e.principal_id", ("owner_sub", "reason")),
    "agent_delegation_events": ("", "e.account_id", "e.event_id", "e.seq", "e.recorded_at", "e.actor_sub", "e.event",
                                "e.delegation_id", ("jti", "reason")),
    "agent_executions": ("", "e.account_id", "e.execution_id", None, "e.started_at", "e.principal_id", "'STARTED'",
                         "e.execution_id", ("principal_id", "owner_sub", "delegation_id", "credential_jti",
                                            "claimed_parent_execution_id", "verified_parent_execution_id")),
    "agent_policy_decisions": ("", "e.account_id", "e.request_id", None, "e.decided_at", "e.principal_id",
                               "e.decision", "e.tool_asset_id", _DECISION),
    "agent_tool_invocations": ("JOIN agent_policy_decisions d ON d.request_id=e.request_id", "d.account_id",
                               "e.request_id", None, "e.completed_at", "d.principal_id", "e.outcome",
                               "d.tool_asset_id", ("execution_id", "error_code", "latency_ms", "response_sha256")),
    "ai_tool_attestations": ("", "e.account_id", "e.attestation_id", None, "e.attested_at", "e.attested_by",
                             "COALESCE(e.disposition,'ATTESTED')", "e.tool_asset_id",
                             ("tool_content_sha256", "capability", "suggested_capability", "evidence",
                              "override_reason")),
    "evidence_invalidations": ("JOIN published_snapshots s ON s.snapshot_id=e.snapshot_id", "s.account_id",
                               "e.invalidation_id", None, "e.recorded_at", "e.actor_sub", "e.reason_code",
                               "e.snapshot_id", ("manifest_sha256", "detail")),
    "governance_identity_link_events": ("JOIN governance_identity_links l ON l.link_id=e.link_id", "l.account_id",
                                        "e.link_id||':'||e.seq", "e.seq", "e.created_at", "e.actor_sub", "e.event",
                                        "e.link_id", ("reason",)),
    # The credential reference is left out: comparing it is the shared-credential finding's job.
    "gateway_upstream_config_events": ("", "e.account_id", "e.deployment_id||'|'||e.upstream_url||'|'||e.seq",
                                       "e.seq", "e.recorded_at", "e.deployment_id", "e.event", "e.upstream_url",
                                       ("declared_identity",)),
    "governance_finding_acknowledgements": ("", "e.account_id", "e.acknowledgement_id", None, "e.acknowledged_at",
                                            "e.actor_sub", "'ACKNOWLEDGED'", "e.finding_key",
                                            ("evidence_sha256", "note")),
    "agent_certification_events": ("JOIN agent_certification_items i ON i.item_id=e.item_id", "i.account_id",
                                   "e.item_id||':'||e.seq", "e.seq", "e.created_at", "e.actor_sub", "e.event",
                                   "e.item_id", ("reviewer_sub", "reason", "path_sha256", "outcome",
                                                 "declared_identity_acknowledged", "evidence_gaps_acknowledged",
                                                 "sod_bypassed")),
    # Log rows carry no account, so only those about a campaign or a review can be placed in one. Their
    # message and details stay out, as in the operations view.
    "audit_logs": ("""LEFT JOIN access_reviews r ON e.entity_type='access_review' AND r.review_id=e.entity_id
                   JOIN campaigns c ON c.campaign_id=COALESCE(r.campaign_id,
                       CASE WHEN e.entity_type='campaign' THEN e.entity_id END)""",
                   "c.account_id", "e.id", None, "e.timestamp", "NULL", "e.action", "e.entity_id",
                   ("level", "entity_type", "status")),
}
SOURCES = tuple(_SOURCES)


def _events(reader, name: str, account_id: str, limit: int, offset: int) -> list[dict]:
    joins, account, event_id, sequence, at, actor, event, subject, other = _SOURCES[name]
    rows = reader.rows(f"""SELECT {event_id},{sequence or 'NULL'},{at},{actor},{event},{subject}
            {''.join(f',e.{column}' for column in other)}
        FROM {name} e {joins} WHERE {account}=? ORDER BY {at} DESC,{event_id} DESC LIMIT ? OFFSET ?""",
        (account_id, limit, offset))
    events = []
    for key, own_sequence, occurred_at, actor_ref, kind, subject_ref, *values in rows:
        item = {"event_id": key, "sequence": own_sequence, "occurred_at": str(occurred_at), "actor": actor_ref,
                "event": kind, "subject": subject_ref, "detail": dict(zip(other, values))}
        if name == "agent_policy_decisions":
            item["detail"]["reasons"] = json.loads(item["detail"]["reasons"])
            # The hash sits in the row it covers: it shows accidental change, not a deliberate rewrite.
            item["self_hash_valid"] = policy.verify_decision(
                {**item["detail"], "request_id": key, "decision": kind, "decided_at": occurred_at})
        events.append(item)
    return events


def timeline(reader, account_id: str, source: str | None, limit: int, offset: int) -> list[dict]:
    """Newest events of each source, by that source's own time."""
    result = []
    for name in (source,) if source else SOURCES:
        events = _events(reader, name, account_id, limit + 1, offset)
        result.append({"source": name, "integrity": LOG if name == "audit_logs" else APPEND_ONLY,
                       "events": events[:limit],
                       "next_offset": offset + limit if len(events) > limit else None})
    return result
