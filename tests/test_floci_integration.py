"""Opt-in SDK-to-Floci scan. Run against a disposable local Floci instance."""

import json
import os
import uuid

import pytest

from common import aws_clients, evidence
from common.db import db
from lambdas.identity_discovery.handler import discover_identities
from lambdas.role_discovery.handler import discover_roles
from scripts import migrate


@pytest.mark.skipif(os.getenv("FLOCI_INTEGRATION") != "1", reason="requires Floci")
def test_floci_iam_scan_publishes_real_sdk_observation(tmp_path, monkeypatch):
    monkeypatch.setenv("MOCK_IAM", "false")
    monkeypatch.setenv("SEEDED_IAM", "false")
    monkeypatch.setenv("AWS_ACCOUNT_ID", "111111111111")
    monkeypatch.setenv("FLOCI_ACCOUNT_ID", "111111111111")
    monkeypatch.setenv("DB_URL", f"sqlite:///{tmp_path / 'floci.db'}")
    aws_clients.assert_floci_ready()
    assert aws_clients.client("sts").get_caller_identity()["Account"] == "111111111111"

    iam = aws_clients.client("iam")
    suffix = uuid.uuid4().hex[:10]
    user_name = f"governance-floci-{suffix}"
    policy_name = f"governance-floci-reader-{suffix}"
    policy_document = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
    }]})
    iam.create_user(UserName=user_name)
    policy_arn = iam.create_policy(
        PolicyName=policy_name, PolicyDocument=policy_document,
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName=user_name, PolicyArn=policy_arn)
    role_name = f"governance-floci-role-{suffix}"
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }))

    migrate.apply_sqlite()
    result = discover_identities(None, None)
    assert result["status"] == "complete", result
    role_result = discover_roles(None, None)
    assert role_result["status"] == "COMPLETE", role_result
    with db.get_connection() as conn:
        row = conn.execute(
            "SELECT source, account_id, source_scope FROM discovery_runs "
            "WHERE run_id=?", (result["run_id"],)
        ).fetchone()
        assert row == (
            f"FLOCI:{evidence.IAM_USER_POLICY_SCOPE}",
            "111111111111", evidence.IAM_USER_POLICY_SCOPE,
        )
        grant = conn.execute(
            "SELECT p.attachment_id, o.evidence_status FROM grant_observations o "
            "JOIN grant_paths p ON p.grant_id=o.grant_id "
            "WHERE p.attachment_id=?", (policy_arn,),
        ).fetchone()
        assert grant == (policy_arn, "COMPLETE")
        role = conn.execute(
            "SELECT p.principal_arn FROM grant_paths p "
            "JOIN grant_observations o ON o.grant_id=p.grant_id "
            "WHERE o.snapshot_id=? AND p.grant_type='ROLE_TRUST' AND p.principal_arn LIKE ?",
            (role_result["snapshot_id"], f"%:role/{role_name}"),
        ).fetchone()
        assert role is not None


@pytest.mark.skipif(os.getenv("FLOCI_INTEGRATION") != "1", reason="requires Floci")
def test_floci_identity_center_directory(tmp_path, monkeypatch):
    """Floci returns neither UserStatus nor ExternalIds, so this proves the calls, not those two fields."""
    from lambdas.identity_center_discovery.handler import discover_identity_center, discover_identity_center_directory

    account = "111111111111"
    for name, value in (("MOCK_IAM", "false"), ("SEEDED_IAM", "false"), ("AWS_ACCOUNT_ID", account),
                        ("FLOCI_ACCOUNT_ID", account), ("DB_URL", f"sqlite:///{tmp_path / 'floci.db'}")):
        monkeypatch.setenv(name, value)
    admin, store = aws_clients.client("sso-admin"), aws_clients.client("identitystore")
    instance = admin.list_instances()["Instances"][0]
    arn, store_id, suffix = instance["InstanceArn"], instance["IdentityStoreId"], uuid.uuid4().hex[:10]
    user = store.create_user(IdentityStoreId=store_id, UserName=f"dave-{suffix}", DisplayName="Dave",
                             Name={"GivenName": "Dave", "FamilyName": "D"})["UserId"]
    group = store.create_group(IdentityStoreId=store_id, DisplayName=f"ops-{suffix}")["GroupId"]
    store.create_group_membership(IdentityStoreId=store_id, GroupId=group, MemberId={"UserId": user})
    permission_set = admin.create_permission_set(
        InstanceArn=arn, Name=f"reader-{suffix}")["PermissionSet"]["PermissionSetArn"]
    admin.put_inline_policy_to_permission_set(InstanceArn=arn, PermissionSetArn=permission_set, InlinePolicy=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))
    admin.create_account_assignment(InstanceArn=arn, TargetId=account, TargetType="AWS_ACCOUNT",
                                    PermissionSetArn=permission_set, PrincipalType="GROUP", PrincipalId=group)
    migrate.apply_sqlite()
    event = {"account_id": account, "instance_arn": arn}
    assert discover_identity_center(event, None)["status"] == "COMPLETE"
    result = discover_identity_center_directory(event, None)
    assert result["status"] == "COMPLETE", result
    with db.get_connection() as conn:
        assert (evidence.stable_id(arn, "GROUP", group),) in conn.execute(
            """SELECT m.group_principal_id FROM identity_center_directory_memberships m
               JOIN identity_center_directory_users u ON u.snapshot_id=m.snapshot_id
                AND u.principal_id=m.user_principal_id WHERE u.user_id=?""", (user,)).fetchall()
