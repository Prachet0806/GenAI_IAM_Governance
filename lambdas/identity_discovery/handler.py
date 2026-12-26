# lambdas/identity_discovery/handler.py
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import aws_clients, config, evidence, logger, policy_assessment, repo
from common.db import db


def _is_mock() -> bool:
    return config.is_seeded_iam()


def _mock_identities():
    """Rich 12-user seed data for offline demos (covers HIGH/MEDIUM/LOW + edge cases)."""
    now = datetime.now(timezone.utc)
    aws = "arn:aws:iam::123456789012"
    managed = lambda name: {
        "PolicyArn": f"{aws}:policy/{name}",
        "PolicyName": name,
        "Document": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*" if "Administrator" in name else "iam:List*",
                    "Resource": "*",
                }
            ],
        },
    }
    return [
        {
            "UserId": "MOCK-USER-01",
            "UserName": "alice@example.com",
            "Arn": f"{aws}:user/alice",
            "CreateDate": now,
            "Policies": [managed("PowerUserAccess"), managed("ReadOnlyAccess")],
        },
        {
            "UserId": "MOCK-USER-02",
            "UserName": "bob@example.com",
            "Arn": f"{aws}:user/bob",
            "CreateDate": now,
            "Policies": [managed("AdministratorAccess")],
        },
        {
            "UserId": "MOCK-USER-03",
            "UserName": "carol@example.com",
            "Arn": f"{aws}:user/carol",
            "CreateDate": now,
            "Policies": [managed("SuperUserFull")],
        },
        {
            "UserId": "MOCK-USER-04",
            "UserName": "dave@example.com",
            "Arn": f"{aws}:user/dave",
            "CreateDate": now,
            "Policies": [managed("BreakGlass-AdministratorAccess")],
        },
        {
            "UserId": "MOCK-USER-05",
            "UserName": "erin@example.com",
            "Arn": f"{aws}:user/erin",
            "CreateDate": now,
            "Policies": [managed("DeveloperAccess")],
        },
        {
            "UserId": "MOCK-USER-06",
            "UserName": "frank@example.com",
            "Arn": f"{aws}:user/frank",
            "CreateDate": now,
            "Policies": [managed("NetworkAdmin")],
        },
        {
            "UserId": "MOCK-USER-07",
            "UserName": "grace@example.com",
            "Arn": f"{aws}:user/grace",
            "CreateDate": now,
            "Policies": [managed("Put-Delete-Modify-Data")],
        },
        {
            "UserId": "MOCK-USER-08",
            "UserName": "heidi@example.com",
            "Arn": f"{aws}:user/heidi",
            "CreateDate": now,
            "Policies": [managed("ReadOnlyAccess")],
        },
        {
            "UserId": "MOCK-USER-09",
            "UserName": "ivan@example.com",
            "Arn": f"{aws}:user/ivan",
            "CreateDate": now,
            "Policies": [managed("BillingReadOnly")],
        },
        {
            "UserId": "MOCK-USER-10",
            "UserName": "judy@example.com",
            "Arn": f"{aws}:user/judy",
            "CreateDate": now,
            "Policies": [managed("SecurityAuditView")],
        },
        # Edge cases: 'rewrite-engine' must NOT trigger write->MEDIUM; oscar exercises multi-entitlement.
        {
            "UserId": "MOCK-USER-11",
            "UserName": "mallory@example.com",
            "Arn": f"{aws}:user/mallory",
            "CreateDate": now,
            "Policies": [managed("rewrite-engine")],
        },
        {
            "UserId": "MOCK-USER-12",
            "UserName": "oscar@example.com",
            "Arn": f"{aws}:user/oscar",
            "CreateDate": now,
            "Policies": [managed("ReadOnlyAccess"), managed("PowerUserAccess")],
        },
    ]


def _iam_client():
    from botocore.config import Config as BotoConfig

    client_config = BotoConfig(
        connect_timeout=5,
        read_timeout=20,
        retries={"mode": "standard", "max_attempts": 5},
    )
    return aws_clients.client("iam", client_config=client_config)


def _list_all_attached_policies(
    iam_client, principal_name: str, principal_type: str = "user"
):
    """Paginate attached-policy APIs for users or groups."""
    policies = []
    marker = None
    operation = (
        "list_attached_user_policies"
        if principal_type == "user"
        else "list_attached_group_policies"
    )
    parameter = "UserName" if principal_type == "user" else "GroupName"
    while True:
        kwargs = {parameter: principal_name}
        if marker:
            kwargs["Marker"] = marker
        resp = getattr(iam_client, operation)(**kwargs)
        policies.extend(resp.get("AttachedPolicies", []))
        if resp.get("IsTruncated"):
            next_marker = resp.get("Marker")
            if not next_marker or next_marker == marker:
                raise RuntimeError("IAM policy pagination did not advance")
            marker = next_marker
        else:
            break
    return policies


def _list_all(iam_client, operation: str, result_key: str, **kwargs):
    """Paginate IAM list operations without silently truncating inventory."""
    paginator = iam_client.get_paginator(operation)
    return [
        item
        for page in paginator.paginate(**kwargs)
        for item in page.get(result_key, [])
    ]


def _inline_policy(iam_client, operation: str, principal: str, getter: str):
    names = _list_all(iam_client, operation, "PolicyNames", **{principal: getter})
    items = []
    for name in names:
        # IAM exposes separate get_user_policy/get_group_policy operations.
        policy_getter = (
            "get_user_policy" if principal == "UserName" else "get_group_policy"
        )
        document = getattr(iam_client, policy_getter)(
            **{principal: getter, "PolicyName": name}
        ).get("PolicyDocument")
        if isinstance(document, str):
            from urllib.parse import unquote

            document = policy_assessment.decode_policy_json(unquote(document))
        if not isinstance(document, dict):
            raise RuntimeError("Inline IAM policy document is missing or invalid")
        items.append(
            {
                "PolicyArn": f"inline:{principal.lower()}:{getter}:{name}",
                "PolicyName": f"{getter}:{name}",
                "InlineName": name,
                "Document": document,
                "ObservedAt": datetime.now(timezone.utc).isoformat(),
            }
        )
    return items


def _user_entitlements(iam_client, user, cache=None):
    """Return direct policies plus policies inherited through IAM groups.

    cache keeps the policies and groups already read in this scan, so users who share them cost no more calls.
    """
    cache = {} if cache is None else cache
    user_name = user["UserName"]
    user_id = user["UserId"]
    policies = []
    for policy in _list_all_attached_policies(iam_client, user_name):
        document, version = _get_policy_document(iam_client, policy["PolicyArn"], cache)
        policies.append({
            **policy, "Document": document, "PolicyVersion": version,
            "GrantType": "DIRECT_MANAGED", "SourceId": user_id,
            "SourceName": user_name, "AttachmentId": policy["PolicyArn"],
            "ObservedAt": datetime.now(timezone.utc).isoformat(),
        })
    for policy in _inline_policy(iam_client, "list_user_policies", "UserName", user_name):
        policies.append({
            **policy, "GrantType": "DIRECT_INLINE", "SourceId": user_id,
            "SourceName": user_name, "AttachmentId": policy["InlineName"],
        })
    for group in _list_all(
        iam_client, "list_groups_for_user", "Groups", UserName=user_name
    ):
        if group["GroupId"] not in cache:
            cache[group["GroupId"]] = _group_entitlements(iam_client, group, cache)
        policies.extend(cache[group["GroupId"]])
    unique = {
        (p["GrantType"], p["SourceId"], p["AttachmentId"]): p for p in policies
    }
    return list(unique.values())


def _group_entitlements(iam_client, group, cache):
    group_name = group["GroupName"]
    group_id = group["GroupId"]
    policies = []
    for policy in _list_all_attached_policies(iam_client, group_name, "group"):
        document, version = _get_policy_document(iam_client, policy["PolicyArn"], cache)
        policies.append({
            **policy, "Document": document, "PolicyVersion": version,
            "GrantType": "GROUP_MANAGED", "SourceId": group_id,
            "SourceName": group_name, "AttachmentId": policy["PolicyArn"],
            "ObservedAt": datetime.now(timezone.utc).isoformat(),
        })
    for policy in _inline_policy(
        iam_client, "list_group_policies", "GroupName", group_name
    ):
        policies.append({
            **policy, "GrantType": "GROUP_INLINE", "SourceId": group_id,
            "SourceName": group_name, "AttachmentId": policy["InlineName"],
        })
    return policies


def _get_policy_document(iam_client, policy_arn: str, cache=None):
    """Read a policy and its version. Only a scan passes a cache; a removal must always read live."""
    if cache is not None:
        if policy_arn not in cache:
            cache[policy_arn] = _get_policy_document(iam_client, policy_arn)
        return cache[policy_arn]
    policy = iam_client.get_policy(PolicyArn=policy_arn).get("Policy", {})
    version_id = policy.get("DefaultVersionId")
    if not version_id:
        raise RuntimeError("Managed policy has no readable default version")
    version = iam_client.get_policy_version(
        PolicyArn=policy_arn, VersionId=version_id
    ).get("PolicyVersion", {})
    if version.get("VersionId", version_id) != version_id:
        raise RuntimeError("Managed policy returned a different version")
    document = version.get("Document")
    if isinstance(document, str):
        from urllib.parse import unquote

        document = policy_assessment.decode_policy_json(unquote(document))
    if not isinstance(document, dict):
        raise RuntimeError("Managed policy document is missing or invalid")
    current = iam_client.get_policy(PolicyArn=policy_arn).get("Policy", {})
    if current.get("DefaultVersionId") != version_id:
        raise RuntimeError("Managed policy default version changed during collection")
    return document, version_id


def _source_account_id() -> str:
    if _is_mock():
        return evidence.account_from_arn(_mock_identities()[0]["Arn"])
    from botocore.config import Config as BotoConfig

    sts = aws_clients.client(
        "sts",
        client_config=BotoConfig(connect_timeout=5, read_timeout=10, retries={"max_attempts": 3}),
    )
    account_id = sts.get_caller_identity()["Account"]
    if not str(account_id).isdigit() or len(str(account_id)) != 12:
        raise RuntimeError("STS did not return a valid AWS account ID")
    return str(account_id)


def _iter_identities():
    if _is_mock():
        for entry in _mock_identities():
            yield entry
    else:
        iam_client = _iam_client()
        cache = {}
        paginator = iam_client.get_paginator("list_users")
        for page in paginator.paginate():
            if page.get("IsTruncated") and not page.get("Marker"):
                raise RuntimeError("IAM ListUsers page is truncated without a continuation marker")
            for user in page["Users"]:
                policies = _user_entitlements(iam_client, user, cache)
                yield {**user, "Policies": policies}


def discover_identities(event, context):
    logger.log("discover_identities", "start", "Starting Identity Discovery")
    run_id = str(uuid.uuid4())
    started = datetime.now(timezone.utc).isoformat()
    mode = config.iam_source_mode()
    scope = evidence.IAM_USER_POLICY_SCOPE
    account_id = (
        evidence.account_from_arn(_mock_identities()[0]["Arn"])
        if _is_mock() else config.get_source_account_id()
    )
    with db.get_connection() as conn:
        # Register the RUNNING snapshot under the shared lock. If remediation is
        # already in its final AWS section, discovery waits until it commits.
        repo.lock_inventory_remediation(conn)
        repo.start_discovery_attempt(conn, run_id, started, mode, account_id, scope)
    user_count, errors = 0, 0
    discovered_users = []
    observations = []
    try:
        if mode == "FLOCI":
            aws_clients.assert_floci_ready()
        if not _is_mock() and _source_account_id() != account_id:
            raise RuntimeError("AWS credentials do not match AWS_ACCOUNT_ID")
        # Do network pagination and policy retrieval without holding a database
        # transaction or the global inventory/remediation mutex.
        for user in _iter_identities():
            try:
                if not {"UserId", "UserName", "Arn"} <= user.keys():
                    raise ValueError("IAM user is missing required identity fields")
                user["CreateDate"].isoformat()
                policies = list(user.get("Policies", []))
                discovered_users.append(user)
                for policy in policies:
                    observations.append(
                        evidence.grant_observation(account_id, user, policy, run_id)
                    )
                user_count += 1
            except Exception as e:
                errors += 1
                logger.log(
                    "discover_identities",
                    "error",
                    "Failed processing discovered user",
                    level="ERROR",
                    details={
                        "user_name": user.get("UserName", "UNKNOWN"),
                        "error_type": type(e).__name__,
                    },
                )
        if errors:
            raise RuntimeError(
                "Incomplete identity data; current entitlement snapshot was not replaced"
            )

        with db.get_connection() as conn:
            # Serialize only the database publication phase against remediation.
            repo.lock_inventory_remediation(conn)
            coverage = {
                "scope_version": scope,
                "source_kind": mode,
                "pagination_complete": True,
                "complete_for_declared_scope": True,
                "coverage": [
                    "iam_users", "user_attached_managed_policies",
                    "user_inline_policies", "group_membership",
                    "group_attached_managed_policies", "group_inline_policies",
                ],
                "unassessed_surfaces": [
                    "role_trust_policies", "identity_center_group_membership",
                    "resource_policies", "permission_boundaries",
                    "service_control_policies", "resource_control_policies",
                    "session_policies", "effective_permissions",
                ],
                "principal_count": len(discovered_users),
                "grant_count": len(observations),
                "missing_policy_evidence": sum(
                    item["evidence_status"] == "MISSING" for item in observations
                ),
            }
            collected_at = datetime.now(timezone.utc).isoformat()
            repo.record_collection_success(
                conn, run_id, account_id, scope, collected_at,
                discovered_users, observations, coverage,
            )
        with db.get_connection() as conn:
            repo.lock_inventory_remediation(conn)
            published = repo.publish_discovery_snapshot(
                conn, run_id, account_id, scope,
                collected_at,
                discovered_users, observations, coverage,
            )
            status = "COMPLETE" if published else "INCOMPLETE"
    except Exception as e:
        with db.get_connection() as conn:
            collection_complete = repo.collection_succeeded(conn, run_id)
            repo.finish_discovery_run(
                conn,
                run_id,
                datetime.now(timezone.utc).isoformat(),
                "INCOMPLETE" if collection_complete else "FAILED",
                user_count,
                errors + 1,
                {"error_type": type(e).__name__, "account_id": account_id,
                 "source_scope": scope,
                 "reason": "publication_failed" if collection_complete else "collection_failed"},
            )
        logger.log(
            "discover_identities",
            "error",
            "Discovery failed; previous entitlement links retained",
            level="ERROR",
            details={"run_id": run_id, "error_type": type(e).__name__},
        )
        return {"status": "failed", "run_id": run_id, "users_processed": user_count}

    logger.log(
        "discover_identities",
        "success" if errors == 0 else "warn",
        f"Discovery {status.lower()} ({mode})",
        details={"run_id": run_id, "account_id": account_id, "source_scope": scope,
                 "users_processed": user_count, "errors": errors},
    )
    try:
        with db.get_connection() as conn:
            repo.insert_audit_log(
                conn,
                str(uuid.uuid4()),
                datetime.now(timezone.utc),
                "INFO",
                "discover_identities",
                status,
                "Identity discovery run completed",
                entity_type="discovery_run",
                entity_id=run_id,
                details={"users_processed": user_count, "errors": errors},
            )
    except Exception as exc:
        logger.log(
            "discover_identities",
            "warn",
            "Audit event persistence failed",
            level="WARN",
            details={"error_type": type(exc).__name__},
        )
    return {
        "status": status.lower(),
        "run_id": run_id,
        "users_processed": user_count,
        "errors": errors,
    }


# --- LOCAL TESTING ---
if __name__ == "__main__":
    discover_identities(None, None)
