# API and roles

The Next.js frontend calls these FastAPI routes through its own server, which keeps the access token out of the browser. The full schema is `frontend/openapi.json`. The API decides every permission; hidden buttons are only navigation.

## Rules for every route

- **Sign-in.** The API checks the token's signature, issuer, audience, expiry and `sub`. People are identified by `sub`, never by email or name.
- **Account scope** comes from the `OIDC_ACCOUNT_SCOPE_CLAIM` in the token. A missing or malformed scope gives no access. Scope is applied before counts, totals and exports.
- **Roles add up**, but each change checks its own role again. An unset group matches nobody.
- **Times are UTC**, including those without an offset.
- **Lists** use `limit` and `offset`. There is no `/api/v1`, cursor paging or `Idempotency-Key`.
- **Status codes:** `401` not signed in, `403` wrong role or account, `404` unknown or hidden, `409` conflicts with the current state, `422` invalid content, `503` a dependency or key is missing.

## AWS access reviews

| Role (group setting) | Can |
| --- | --- |
| Reviewer (`REVIEWER_GROUP`) | Read and decide reviews in campaigns they are assigned to; open an exception; ask for AI help |
| Campaign admin (`CAMPAIGN_ADMIN_GROUP`) | Create and manage campaigns, assign reviewers, resolve exceptions, invalidate snapshots, read evidence and audit records, export |
| Remediation approver (`REMEDIATION_APPROVER_GROUP`) | Approve or decline remediation, but not of their own decision |
| Auditor (`AUDITOR_GROUP`) | Read history and audit records, export. No changes |
| Operator (`REMEDIATION_OPERATOR_GROUP`) | See health, integrations and recorded jobs; start a read-only reconciliation |

### Reviewer

`GET /reviews/queue`, `/reviews/summary`, `/reviews/{id}`, `/reviews/{id}/history`; `POST /reviews/{id}/decision`, `/reviews/{id}/exception`

- A decision needs an open campaign, a pending review, no open exception and evidence that was not invalidated. A newer scan does not block it. `REVOKED` needs a comment.
- An unassigned review is open to the whole campaign pool. Assigning it to one person closes it to the others.
- With unified governance on, nobody can decide a review of their own access, or of a group they belong to. This uses their confirmed identity links; `can_decide_reason` is `OWN_ACCESS`.
- A decision covers **one observed grant**. The API always returns `principal_access_status=not_evaluated`.

### Campaign admin

`GET /campaigns`, `/campaigns/{id}` with `/progress`, `/reviews`, `/reviewers` and `/events`; `GET /snapshots`, `/snapshots/{id}/readiness`, `/snapshots/{id}/compare/{other}`, `/discovery-attempts`, `/sources/{account}/coverage`

`POST /campaigns`, `/campaigns/{id}/{reviewers,assignments,state,owner,deadline}`, `/reviews/{id}/{assignment,deadline}`, `/reviews/{id}/exception/resolve`, `/snapshots/{id}/invalidate`; `DELETE /campaigns/{id}/reviewers`

- In staging and production, assignment asks the [reviewer directory](production-readiness.md#reviewer-directory): `503` when it is missing or down, `403` when the person is not eligible.
- `/campaigns/{id}/assignments` takes one reviewer and up to 100 reviews. All of them are saved or none.
- State `CANCELLED` is final, and allowed only after the campaign's snapshot was invalidated.
- Snapshots can be compared only within one account and scope.
- Reading evidence does not let an admin decide.

### Remediation approver

`GET /approvals`, `/approvals/{review_id}`, `/reviews/{id}/remediation`; `POST /approvals/{review_id}/decision`

Approval does not prove that AWS changed. `POST /reviews/{id}/remediation-approval` is an older approve-only route.

### Auditor

`GET /audit/events`, `/audit/reviews/{id}`; `GET /exports`, `/exports/{id}` with `/verify` and `/download`; `POST /exports`

An export holds CSV, JSON, an evidence bundle and a manifest, for at most 25,000 reviews (`413` above that). Campaign admins can use these routes too.

### Operator

`GET /operations/{health,integrations,jobs,audit}`; `POST /reviews/{id}/remediation/reconciliation` with a reason

Recorded jobs do not show that a worker is alive.

### AI help

`POST /reviews/{id}/ai/explanation`, `/reviews/{id}/ai/questions`; `GET /ai/jobs/{id}`; `POST /ai/jobs/{id}/retry` (campaign admin)

Off by default. See [AI explanations and Q&A](ai-governance.md).

## Agent governance

| Role (group setting) | Can |
| --- | --- |
| Blueprint author (`BLUEPRINT_AUTHOR_GROUP`) | Create, edit and submit Blueprints |
| Blueprint approver (`BLUEPRINT_APPROVER_GROUP`) | Attest tools; approve, reject, deprecate and revoke versions |
| Agent admin (`AGENT_ADMIN_GROUP`) | Register, suspend, reactivate and decommission agents; propose owners; revoke delegations and credentials |
| Agent owner (no group) | Accept ownership; delegate, issue and revoke credentials, and decide tool calls for their own agents |

Auditors can read all of it. Governance analysts can read agents while unified governance is on. An agent's owner, or proposed owner, sees only their own agents.

**Blueprints:** `GET /ai-assets`, `/blueprints`, `/blueprints/{id}`, `/blueprints/{id}/versions/{n}`, `/blueprints/{id}/compare/{a}/{b}`; `POST /blueprints`, `/blueprints/{id}/versions`, `/blueprints/{id}/versions/{n}/{content,submit,approve,reject,deprecate,revoke}`, `/ai-assets/{id}/attestations`

- Whoever created, edited or submitted a version cannot approve it. Nor can whoever attested an override it relies on.
- Reject, deprecate and revoke need a reason.
- A discovered tool's `telemetry_fingerprint` is the value AI Telemetry Intelligence expects in `tool_hashes`. It is not `contract_sha256` or `content_sha256`.

**Agents:** `GET /agents`, `/agents/{id}` with `/delegations`, `/delegable`, `/approvals` and `/activity`; `POST /agents`, `/agents/{id}/{owner,accept-ownership,suspend,reactivate,decommission}`, `/agents/{id}/delegations`, `/agents/{id}/delegations/{did}/{revoke,credentials}`, `/agents/{id}/credentials/{jti}/revoke`, `/agents/{id}/approvals/{aid}/{approve,deny}`

- Only the proposed owner can accept, and not if they proposed themselves.
- Only the current owner can delegate, issue credentials and decide calls.
- A credential is shown once. Without `AGENT_CREDENTIAL_SIGNING_KEY` the answer is `503`.
- Admin actions on an agent, revoking a delegation and denying a call need a reason. Registering does not.

**Gateway:** agents, not browsers, call `POST /agent-gateway/mcp/{server}`. The frontend does not proxy it, and the shipped compose file does not publish it. See the [gateway rules](agent-governance.md#mcp-gateway).

## Unified governance

Every route here answers `404` unless `ENABLE_UNIFIED_GOVERNANCE=true`. [Unified governance](unified-governance.md) explains the terms and [who may do what](unified-governance.md#13-authorization).

| Route | What it does |
| --- | --- |
| `GET /governance/paths?template=&subject=` | Paths of an agent (`E1`, or `E1_TRUST` with one more role) or of a person (`T2`). Analyst or auditor. A path with a hop outside the caller's accounts is withheld. `exercised` on an agent path counts successful calls to its tool under that delegation. Paths, hops and sources carry `evidence_basis`; show it, never work it out |
| `GET`, `POST /governance/runtime-identities` | Which AWS identity an MCP server uses. Agent admin, but not for a server their own agent uses. It never says whether the ARN exists |
| `GET`, `POST /governance/identity-links`; `POST …/{id}/{confirm,revoke,dispute,resolve}` | Links between a person and their AWS users. One analyst proposes, another confirms. Everyone sees links to themselves, can dispute them, and can withdraw an unconfirmed one |
| `GET /governance/findings`, `…/{key}` | What needs attention. Filter by `producer`, `type`, or `severity` with its `severity_scale`. `detail` depends on the type; for an MCP server, `detail.affected_agents` has counts and the first five agents. `unknown` lists checks that could not be answered; `complete: false` means a limit was reached |
| `GET /governance/findings/{key}/agents` | Every agent behind a finding about an MCP server, by `limit` (up to 100) and `offset`. Filter by `gateway`, `certification`, `called` or `owner`. Any other finding answers 404 |
| `POST /governance/findings/{key}/acknowledge` | Records that an analyst saw this exact evidence. It hides nothing and ends when the evidence changes |
| `GET /governance/freshness` | How current each source is |
| `GET /governance/certifications`, `…/{id}` | IAM reviews and agent items together. Agent reviewers see only their own items. Once decided, `decided_path` is what the reviewer saw |
| `POST /governance/certifications/batches`, `…/{id}/assign` | Campaign admin creates and assigns. They never see a path |
| `POST /governance/certifications/{id}/decision` | The assigned agent reviewer decides. Rejecting revokes that delegation or suspends that agent at once |
| `GET /governance/activity` | Newest events of each source, for auditors. Page with `source` and `offset`. Sources share no common order |
| `GET /agents/{id}/runtime-summary` | For the agent's owner: each server's declared identity and the highest severity through it |

A decision answers `409` when the reviewer has a conflict of interest, or when one of these is missing:

| Field | Needed when |
| --- | --- |
| `acknowledged_path_sha256` | The path changed since the item was created. Send its current hash |
| `acknowledge_declared_identity` | The path rests on a declared identity |
| `acknowledge_evidence_gaps` | Approving while `evidence_gaps` is true |

`GET /me` returns the caller's roles, accounts, agents and whether unified governance is on.

## Changing a route

Update the API, the allowlist in `frontend/src/app/api/backend/[...path]/route.ts`, the generated schema (`pnpm api:types`), and the tests. Test sign-in, wrong role, another account's IDs, filtered totals and concurrent changes.
