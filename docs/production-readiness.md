# Deployment and acceptance

This is a prototype, not a production deployment. The local stack, image builds and Floci tests do not replace the checks here. Do them all on the exact commit you release.

## What the deployment must add

| Area | Needed |
| --- | --- |
| AWS discovery | Read-only roles, separate from remediation credentials. The Identity Center directory scan also needs `identitystore:ListGroupMemberships`. Check paging and coverage against real accounts; no scan has run against a real Identity Center |
| Sign-in | A managed OIDC provider, HTTPS, a TLS gateway, rate limits and a [reviewer directory](#reviewer-directory) |
| AI worker | Read access to pinned evidence and write access to AI jobs and artifacts only; none to decisions or remediation. See the [release gate](ai-governance.md#release-gate) |
| Data | Managed PostgreSQL with TLS and backups, and an S3 bucket with versioning, retention and encryption. `AUDIT_S3_KMS_KEY_ID` selects a KMS key |
| Agent gateway | [Network isolation](#gateway-isolation), a reverse proxy that exposes only `/agent-gateway/`, and managed keys |
| Operations | Scheduled workers, monitoring, alerts, secrets and recovery. The app shows recorded jobs, not whether a worker is alive. Reminders for review deadlines are not sent |

Staging and production refuse to start without `AUDIT_S3_BUCKET`, with `LOCAL_ONLY=true`, without an account-scope claim, or with `GOVERNANCE_SOD_BYPASS` or `MCP_ALLOW_PRIVATE_NETWORK` turned on. A token with a missing or malformed account scope gets no access.

## Reviewer directory

Assigning a reviewer needs proof that the person is an eligible reviewer now. Set `OIDC_REVIEWER_DIRECTORY_URL` to an HTTPS adapter for the same provider as `OIDC_ISSUER`, and `OIDC_REVIEWER_DIRECTORY_TOKEN` to its bearer token.

- The API sends a POST with `sub` and `account_id`.
- The adapter returns `404` for an unknown person, or `200` with `sub`, `iss`, a boolean `active`, the groups in `OIDC_GROUP_CLAIM` and the accounts in `OIDC_ACCOUNT_SCOPE_CLAIM`.
- Without the adapter, or when it is down, assignment returns `503`.

For local work only, `OIDC_ALLOW_UNVERIFIED_REVIEWER_ASSIGNMENTS=true` with `APP_ENV=development` accepts any subject.

## Gateway isolation

Each protected MCP server must accept connections only from the gateway, and only with the gateway's upstream token.

Test it from an agent's host: a direct connection to every server in `MCP_ALLOWED_HOSTS` must fail, while the same tool call through the gateway succeeds.

## Agent credential keys

To rotate `AGENT_CREDENTIAL_SIGNING_KEY` without refusing live agents:

1. Set the new key as `AGENT_CREDENTIAL_SECONDARY_KEY` on every instance. It is accepted but never signs.
2. Swap the two keys.
3. After an hour, the longest a credential lasts, remove the old one.

If a key leaks, replace it and set no secondary key. That ends every credential at once.

## Staging remediation

The live worker can do two things: detach a managed policy from an IAM user (`DetachUserPolicy`) and delete a user's inline policy (`DeleteUserPolicy`). Group, role, trust and Identity Center grants are not eligible. Production is blocked in code. A verified removal never proves that all access is gone.

1. **Prepare.** Use a dedicated AWS account and a restricted role that can change only the target. Record the account, role, operator, approver, ticket and planned action.
2. **Collect.** Apply all migrations. Scan and assess real AWS. Confirm a complete published snapshot with no newer failed attempt, then create a review.
3. **Approve.** A reviewer records `REVOKED` through the API. A different person approves it. Run with `DRY_RUN=true`, and check the candidate, the allowlist, and that administrator and break-glass accounts are denied.
4. **Run.** Check the user, attachment and policy hash yourself. For this run only, set:

   ```
   APP_ENV=staging
   LIVE_AWS=true
   SEEDED_IAM=false
   AWS_ACCOUNT_ID=<the staging account>
   DRY_RUN=false
   ENABLE_REMEDIATION=true
   ALLOW_LIVE_REMEDIATION=true
   REMEDIATION_ALLOWLIST=<the exact target>
   STAGING_REMEDIATION_ACCEPTANCE_ID=<your record>
   ```

5. **Verify.** The review's remediation history must read `PREFLIGHT_PASSED`, `ACTION_REQUESTED`, `ACTION_VERIFIED`, and still say `principal_access_status=not_evaluated`. A failure records a `failure_code`.
6. **Try the failures.** A changed policy, a newer or failed scan, an expired lease, two workers, a lost AWS reply and a policy that is still attached. An uncertain result needs read-only reconciliation, then a new snapshot, review and approval. Never repeat the action.
7. **Clean up.** Remove the live settings and the acceptance ID. Keep the commit, IDs, manifest hash, people and outcome in your change record. The ID is only the operator's word that this procedure was followed.

Passing in staging is not a reason to remove the production block. That needs its own security decision.

## Release record

For each release, keep local and CI results, account isolation with real sign-in, AWS staging results, any AI provider evaluation, backup recovery, monitoring, and the owner's go or no-go decision. None of the real-environment checks has been done yet.

## Scale test

With `POSTGRES_TEST_URL` set to a disposable database and `RUN_GOVERNANCE_SCALE=1`, run:

```powershell
python -m pytest -q -s tests/test_postgres_governance_scale.py
```

It checks account scoping and paging with 20,000 grants and reviews, 24 snapshots, 5,000 audit events and four concurrent inventory publishers.
