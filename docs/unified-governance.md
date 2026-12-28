# Unified governance architecture (v5.2)

Status: decisions D1–D15 approved by the owner on 2026-12-22, three with conditions (section 18). G0 closed the same day with the identity provider spike not run, so V1 ships with declared identity links only. UG1 is built behind `ENABLE_UNIFIED_GOVERNANCE`; the owner waived G1's buyer decision on 2026-12-22, so nothing here is evidence of demand, and G1 closed with the first CI run on `0dfae86`. UG2–UG6 are built behind the same flag, with their screens; only UG3's correlation headers are always sent. All of it is tested against Floci and fakes, not a real Identity Center. One gate item is open: a person tracing findings, in G4. Replaces v4 in full.
Revision 5.1 (2026-12-22) applies an external review of v4; section 20 records each point and what changed.
Revision 5.2 (2026-12-22) writes the approval conditions and the owner's notes on v5.1 into the contract; section 21 maps each to where it now lives.
Checked against branch `upgrade` at `89530cf`, migration head `0025`.

## 1. Purpose

Extend the platform so one reviewer can trace and certify the chain from a person, through an agent and its tools, to the AWS permissions behind them:

1. Who is accountable for an agent?
2. Which tools can it use, and which MCP servers provide them?
3. Which AWS identities do those servers use, and what do those identities' policies grant?
4. Which tools has the agent actually called?
5. How current and trustworthy is each piece of evidence?
6. Has an authorized, independent person certified the chain?

> Certify the complete chain of human accountability, agent delegation and infrastructure authority without making unsupported claims about effective access.

The unified view is a read model. It does not replace the IAM or AI governance systems, decide authorization, or evaluate effective AWS access.

## 2. What changed from v4

| Area | v4 | v5 |
|---|---|---|
| Edges | Copied into `governance_edges` by projection runs | Computed on read from existing tables that are already immutable and versioned |
| Subjects | Two new tables | Deterministic references, no tables |
| Declared runtime identity | Attributes on the MCP server asset, through the configuration source | Separate table. The v4 route would stop agents working (section 7.2) |
| Declared runtime identity | A declared hop could make a path standing authority | Its own edge type. Paths through it are *declared exposure*, never standing authority |
| Identity Center groups | `SAME_PERSON` to a group | `MEMBER_OF` edge, with a new collection scope |
| Federated links | Exact `iss` + `sub` | Exact match on a configured token claim |
| Removed access | Undefined | Absent from the current publication means not current |
| Findings | Stored, with lifecycle | Computed. Only acknowledgements are stored |
| Handoff audit source | `agent_execution_handoffs` | `agent_executions`, because handoff rows are deleted on expiry |
| Order of work | Identity links first | Agent exposure path (E1) first, then a buyer decision |
| Migrations | `0026`–`0031` reserved | Next free number at merge |

Section 17 lists where v5 also corrects the review of v4.

## 3. Invariants

| ID | Invariant |
|---|---|
| I1 | The read model never writes to domain tables and never takes part in runtime authorization. |
| I2 | Every edge carries claim type, provenance, interpretation and a derived status. |
| I3 | Identities are never merged by inference. Every link has named evidence and can be revoked. |
| I4 | Every edge names the exact source row it came from. |
| I5 | Everything works with AI features disabled (FIN-38). |
| I6 | Account scope and role checks run before any record, count, aggregate or export is produced. |
| I7 | Relationships are not transitive. `CONFIGURED_TO_AUTHENTICATE_AS`, `HOSTED_AS`, `AUTHENTICATES_AS`, `ACTS_AS` and `DELEGATED` mean different things. |
| I9 | Configuration is never standing authority. Only a path whose every hop is collected, federated, runtime, assessed or verified evidence can be called standing authority. |
| I8 | `NOT_CURRENT` means the evidence does not support a current claim. It never means the access is absent, and the gateway may still allow the call. |

Also:

- Existing IAM review and remediation state machines stay authoritative.
- LLMs never create edges, links, findings or decisions.
- Governance code may import domain code. Domain code never imports governance code.

## 4. Existing sources

| Source | What it already guarantees | Limits to preserve |
|---|---|---|
| `published_snapshots`, `grant_paths`, `grant_observations` | Immutable. A scan publishes only if it is complete for its declared scope; `source_publications` names the current one | A failed scan leaves the previous publication in place |
| `collection_receipts` | Immutable digest of a scan's grant observations, stored apart from them | Covers grant rows only |
| `grant_risk_assessments` | Immutable, versioned severity for one grant | A document-pattern triage, not an authorization result. `Deny` statements are not subtracted |
| `ai_asset_observations`, `ai_assets`, `ai_asset_relationships` | Immutable, complete per source; the latest per source is current | No age limit exists today |
| `agent_principals`, `agent_delegations`, `blueprint_versions` | Live authority, read by the PDP on every call | Can change at any moment |
| `agent_policy_decisions`, `agent_tool_invocations`, `agent_executions` | Append-only | Prove calls through the gateway only |

Do not use the `users` table as evidence of presence. It is updated in place and keeps principals that no longer exist.

Permission boundaries, SCPs, RCPs, resource policies and session policies are not evaluated anywhere in the platform. An attached policy is not proof of effective access, and a trust policy is not proof that a role was assumed.

## 5. Claim contract

### 5.1 Fields

| Field | Values |
|---|---|
| `claim_type` | `IDENTITY_LINK`, `RELATIONSHIP`, `GRANT`, `AUTHORIZATION`, `EXERCISE`. Fixed per edge type |
| `provenance` | `COLLECTED`, `FEDERATED`, `DECLARED`, `VERIFIED`, `RUNTIME`, `TELEMETRY`, `ASSESSED` |
| `interpretation` | `DEFINITE` (the evidence establishes the claim within its stated scope), `POSSIBLE`, `UNANALYZABLE` |
| `claim_status` | `CURRENT`, `HISTORICAL`, `STALE`, `INVALIDATED`, `DISPUTED`, `UNKNOWN`. Always derived, never stored |
| `status_reason` | Required unless the status is `CURRENT` |
| `source` | Table, primary key, snapshot/observation/event ID, content hash where one exists, and `as_of` time |

`DEFINITE` on a `DECLARED` edge means the declaration exists. It does not mean the declaration is true. That is why declared runtime identity has its own edge type (section 7.1) and its own path kind (section 9.3).

### 5.2 Status precedence

The first matching row wins.

| Order | Status | Condition |
|---|---|---|
| 1 | `INVALIDATED` | The source evidence was invalidated, or the domain record was revoked or no longer holds |
| 2 | `DISPUTED` | An open identity-link dispute, or the tool's latest attestation is disputed |
| 3 | `HISTORICAL` | The row is not in its source's current publication or observation, or was superseded or expired |
| 4 | `STALE` | A reason in section 5.3 applies |
| 5 | `CURRENT` | None of the above |

`UNKNOWN` describes a required hop with no usable edge. It never applies to an edge that exists. A revoked or disputed record keeps that status after it is superseded; history views show the dates.

### 5.3 Stale reasons

| Reason | Applies to | Condition |
|---|---|---|
| `newer_attempt_unpublished` | IAM and Identity Center | `source_attempt_heads` points to a different run than the current publication |
| `freshness_window_elapsed` | IAM and Identity Center | Older than `MAX_DISCOVERY_AGE_HOURS` (existing: default 24, maximum 168) |
| `freshness_window_elapsed` | AI inventory | Older than `AI_INVENTORY_MAX_AGE_HOURS` (new: default 168, because discovery is run by hand today). It is the maximum age of the newest complete inventory, not a collection schedule |

The IAM rule must agree with `repo.eligible_published_snapshot`, so a snapshot cannot be current here and ineligible for a campaign. As with campaign eligibility today, paths read `STALE` while a new scan is running.

There is no `projection_lag`, because nothing is projected.

### 5.4 Removed access

A scan publishes only when complete. So a grant missing from the current publication has been removed, and its old observation is `HISTORICAL`. Standing-authority queries read current publications only.

### 5.5 Live authority

`ACCOUNTABLE_OWNER` and `DELEGATED` come from live domain state, using existing domain functions.

`ACCOUNTABLE_OWNER`:

| State | Status and reason |
|---|---|
| Owner accepted and still a `USER` owner in the inventory | `CURRENT` |
| Transfer proposed but not accepted | `CURRENT` for the existing owner, who stays accountable |
| Principal `PENDING`, no owner yet | `UNKNOWN / owner_pending` |
| Owner no longer listed in the inventory | `INVALIDATED / owner_not_in_inventory` |
| Principal decommissioned | `HISTORICAL / principal_decommissioned` |

`DELEGATED` (first match wins):

| State | Status and reason |
|---|---|
| Delegation revoked | `INVALIDATED / delegation_revoked` |
| Ownership changed since the grant | `INVALIDATED / owner_changed` |
| Principal not effective | `INVALIDATED / principal_not_effective` |
| Delegated Blueprint version is not the published one | `INVALIDATED / blueprint_version_replaced` |
| Blueprint fails `check_effective` | `INVALIDATED / blueprint_not_effective` |
| Delegation expired | `HISTORICAL / delegation_expired` |
| Otherwise | `CURRENT` |

A test compares this table with the PDP. For each fixture state, `DELEGATED` is `CURRENT` exactly when the PDP accepts the same delegation with a valid credential.

## 6. Subjects and identity links

### 6.1 Subject references

A subject is a deterministic reference built from an immutable native ID. No subject table is needed.

| Type | Native ID |
|---|---|
| `HUMAN` | OIDC issuer and `sub` |
| `IAM_USER`, `IAM_ROLE` | Account and AWS unique ID (already stored as `principal_id`) |
| `IDC_USER`, `IDC_GROUP` | Existing `stable_id(instance_arn, kind, principal_id)` |
| `AGENT_PRINCIPAL` | `principal_id` |
| `WORKLOAD_IDENTITY`, `SERVICE_CREDENTIAL` | Account and declared reference |

ARNs, emails and names are display aliases taken from observations. A role recreated under the same ARN has a new unique ID, so it is a different subject.

`owner_sub` is stored without an issuer, so it is read under the configured `OIDC_ISSUER`. Changing the issuer needs a planned migration of ownership records and links.

An IAM user with no policies has no grant observation, so it cannot be resolved from pinned evidence. It reports `UNKNOWN / no_pinned_observation`.

### 6.2 New collection scope

Group membership and `ExternalIds` are not collected today. Add a source scope, `identity-center-directory-v1`, separate from account assignments so a directory permission failure cannot block existing campaigns:

- For each user or group assigned in the account, record group members (`ListGroupMemberships`) and each user's `ExternalIds` and `UserStatus`.
- Publish through `publish_source`, with the directory rows written in the publication transaction to immutable, snapshot-keyed tables.
- Record a digest of the directory rows in the receipt's coverage JSON, because the receipt digest covers grant observations only.

### 6.3 Federated links

`GOVERNANCE_FEDERATION_MAP` maps an `ExternalIds` issuer string to the name of the token claim that carries the same value, for example `{"<external issuer>": "sub"}`. If it is empty, federated linking is off.

The person creates the link while signed in (`POST /governance/identity-links/self`). The server compares the configured claim from their validated token with the current directory publication. A link is created only on one exact match, storing the issuer, claim name, value and snapshot as evidence.

This handles providers whose `sub` differs from their provisioning ID, because the server sees both values in one validated token. Email is never compared.

The match is exact on both sides: the map's key must equal `ExternalIds[].Issuer`, and the claim value must equal `ExternalIds[].Id` (the API field is `Id`). Matching the issuer alone identifies a provider, not a person. The token's `iss` is not compared with `ExternalIds.Issuer`: they are usually different strings (an OIDC issuer URL versus the provisioning issuer), so the map records the pairing explicitly.

| Case | Result |
|---|---|
| A user has several `ExternalIds` | Only entries whose issuer is in the map are used |
| One value is found on two or more users | No link; existing links on that value become `DISPUTED / ambiguous_external_id` |
| A user has two entries for one mapped issuer | No link for that user |
| The value changes on the user | The old link is `INVALIDATED / source_withdrawn`; the person links again |
| The directory publication is not current | Self-linking is refused until a complete scan publishes |

Contract for the self-link request:

| Rule | Detail |
|---|---|
| Trusted issuer | Only tokens already validated against `OIDC_ISSUER`, audience and JWKS by `common/auth.py`. A token from any other issuer never reaches the comparison |
| Configured claim | Must be immutable and unique per person at the provider. Startup refuses `email`, `preferred_username`, `upn`, `name` and `unique_name`, because those can be reassigned. The spike in UG0 records which claim was chosen and why it qualifies |
| Uniqueness | Enforced on the directory side: a value on two users, or two values for one mapped issuer on one user, never links (table above). Provider-side uniqueness cannot be checked here, so it is the configuration requirement above |
| Self only | The linked person is always the token's `sub`. The request body carries no subject, claim or value |
| Replay | The value comes only from the validated token of this request, which is refused after `exp`. Repeating the request while a link is active changes nothing. A link stores no token |
| Identity store | The link records the `identity_store_id`, and holds only against publications of that store |
| Account scope | A link is a fact about a person, not an account. Paths that use it still show only hops in accounts within the caller's scope (13) |
| Claim changes | If the person's token later presents a different value for the mapped claim, their next governance request appends a `claim_mismatch` event and the link derives as `INVALIDATED / claim_changed`. They link again |

If the external ID is missing from the current directory publication, the link derives as `INVALIDATED / source_withdrawn`. No job is needed, and a failed scan cannot withdraw a link because it never publishes. If the same external ID returns on the same Identity Center user, the link holds again unless someone revoked it.

### 6.4 Declared links

IAM users have no external IDs, so their links are always declared.

| Action | Who |
|---|---|
| Propose | Governance analyst |
| Confirm | A different governance analyst |
| Revoke | Governance analyst; the linked person only before it is confirmed |
| Dispute | Governance analyst, or the linked person |
| Resolve a dispute | A governance analyst who did not raise it |

Neither the proposer nor the confirmer may be the linked person. People are compared by `sub`, so holding several groups never makes one person count as two. An unconfirmed link produces no edge. Auditors stay read-only.

Tables: `governance_identity_links` (immutable terms) and `governance_identity_link_events` (append-only, per-link sequence). State is derived from the events.

Rules settled while building UG2:

- With federated linking deferred, Identity Center users are linked by declaration too. A declared link's state comes only from its events, so the withdrawal rule in 6.3 does not apply to it. A person who leaves the directory loses the hops after the link instead.
- The target must be an exact match in the account's current publication: an IAM user ARN, resolved to its unique ID, or an Identity Store user ID. Names and emails never match.
- One user belongs to at most one person: a second person's link to it cannot be proposed or confirmed while the first stands.
- A disputed proposal cannot be confirmed until the dispute is resolved. Resolving keeps the link; to reject it, revoke it. Revocation is final, and the person can be linked again with a new link.
- The linked person can withdraw an unconfirmed link but cannot revoke a confirmed one, only dispute it. A confirmed link stops them from deciding IAM reviews of their own access, including access through an Identity Center group in a published directory, and a dispute does not lift that. While the feature is off, links do not count, because nobody could correct one.
- That IAM review rule is domain code (`repo.is_own_access`) that reads the link tables, so IAM reviews do not depend on governance code.
- Links are listed by the account in which the target was found. An Identity Center link still appears in paths in any account, because it is a fact about the person.

## 7. Runtime identity

### 7.1 Three relationships

| Relationship | Meaning | V1 |
|---|---|---|
| `CONFIGURED_TO_AUTHENTICATE_AS` | Configuration says the server authenticates upstream as this identity | Emitted, `DECLARED` |
| `CONFIGURED_HOSTED_AS` | Configuration says this identity runs the server | Reserved; the API refuses it, because nothing reads it |
| `AUTHENTICATES_AS` | Trusted evidence shows the identity the server actually authenticates as | Reserved, `VERIFIED` only |
| `HOSTED_AS` | Trusted evidence shows the identity actually running the server | Reserved, `VERIFIED` only |
| `ACTS_AS` | Trusted session evidence shows the identity used for one operation | Reserved |

None implies another. A verified relationship does not supersede a declaration: they are different facts, and both stay visible. A disagreement between them is a finding.

### 7.2 Why declarations need their own table

v4 put declarations on the MCP server asset through the `CONFIG` inventory source. That would change live enforcement. An asset's attributes are part of its content hash, and `validated_inventory` rejects a Blueprint when any current sighting of a pinned asset has a different hash ([registry.py:68](../common/blueprints/registry.py)). A second sighting of a server with extra identity attributes would therefore make every Blueprint that uses it ineffective.

### 7.3 `governance_runtime_identity_claims`

| Field | Rule |
|---|---|
| `relationship_key` | `stable_id(account, edge_type, server_asset_id)`: one active target per server and edge type. The server ref is its immutable `asset_id`, never a name or URL; the edge type fixes the direction |
| `edge_type` | `CONFIGURED_TO_AUTHENTICATE_AS` |
| `target_type` | `IAM_ROLE`, `IAM_USER`, `NON_AWS` |
| `target_ref` | ARN, or a description for `NON_AWS` |
| `pinned_principal_id` | Unique ID the ARN resolved to when declared, or null |
| `pinned_server_url` | The server's inventory URL when declared |
| `declared_by`, `reason`, `declared_at` | Required |
| `superseded_at` | The only column that can change, once, from null |

A partial unique index on `relationship_key WHERE superseded_at IS NULL` guarantees one active row. Superseding and inserting happen in one transaction.

`NON_AWS` separates "this server uses no AWS identity" from "nobody has declared one". Without it, every SaaS server would be a permanent unknown.

Only `AGENT_ADMIN_GROUP` can declare, and not for a server that a Blueprint of an agent they own or are about to own uses. Otherwise an owner could alone make the findings about their agent disappear. Metadata reported by the server itself is never used, because a server could understate its own reach. The API accepts a declaration without saying whether the ARN resolved, so agent admins cannot use it to probe IAM.

| Condition on read | Hop |
|---|---|
| No active declaration | `UNKNOWN / not_declared` |
| ARN did not resolve when declared | `UNKNOWN / not_resolved_at_declaration` (declare again after collection) |
| ARN missing from the current publication | `UNKNOWN / declared_arn_unresolved` |
| ARN now belongs to a different unique ID | `UNKNOWN / declared_principal_replaced` |
| Server URL differs from the pinned one | `UNKNOWN / server_endpoint_changed` |

### 7.4 Gateway credentials

At API startup, record which credential and declared identity the gateway uses for each upstream.

- New env `MCP_GATEWAY_UPSTREAM_IDENTITIES`, with the same nested shape as the token map: `{account_id: {https_url: identity}}`. A key that is not in the token map stops startup. A missing identity is allowed and reads as `UNKNOWN`.
- `credential_ref = HMAC-SHA256(GOVERNANCE_CREDENTIAL_REF_KEY, token)`. The raw token is never stored. Without the key the reference is null and the hop is `UNKNOWN`.
- `credential_ref_key_id` comes from `GOVERNANCE_CREDENTIAL_REF_KEY_ID` and is stored with each reference. References are compared only within one key ID, so rotating the key does not look like a shared credential or hide one. To rotate, deploy the new key and ID together; the next startup records every upstream again under the new ID.
- A shared-credential finding across accounts is shown only to a caller who may see every account involved.
- `GOVERNANCE_DEPLOYMENT_ID` is required in staging and production when upstream tokens are set.

`gateway_upstream_config_events` is append-only, with `UNIQUE(deployment_id, account_id, upstream_url, seq)` and event `CONFIGURED` or `REMOVED`. A worker writes the next `seq` only if the fingerprint differs from the last event. Workers of one deployment take turns under a lock, so the later ones read the first one's events and find nothing to write; the unique key backs this up. This also records a change from A to B and back to A.

Failure to write an event is logged and never blocks startup or a gateway call.

Rules settled while building UG3:

- Settings are checked before startup completes; the write then runs in the background, once per start. If it fails, the change is recorded at the next start.
- With the flag on, startup also stops if the reference key is under 32 bytes or has no ID, if an identity equals a token, or if an upstream URL carries a secret. The gateway already refuses to call such a URL.
- Outside staging and production a missing deployment ID reads as `local`.
- The hop is `UNKNOWN / identity_not_declared` or `UNKNOWN / credential_ref_not_recorded` when either half is missing.
- Removing an upstream is recorded only by a later start with the same deployment ID. A retired deployment ID keeps its last recorded state.
- UG3 has no endpoint. The hop and the shared-credential groups are read by the UG4 findings.

`UPSTREAM_IDENTITY` is the gateway's credential toward the MCP server. It is not the server's identity toward AWS and is not a hop in E1 or T1. Its provenance is `DECLARED`, because an operator sets it.

### 7.5 Correlation headers

The gateway sends two values it generated itself on each upstream request:

```
X-Governance-Execution: <execution_id>
X-Governance-Decision: <evidence_sha256>
```

- `forward()` receives the decision record; `mcp.http_rpc` gains `extra_headers`.
- `http_rpc` refuses `Authorization`, `Host`, `Content-Type`, `Accept`, `Mcp-Session-Id` and `MCP-Protocol-Version` in `extra_headers`.
- The caller-supplied `request_id` is never sent.
- The upstream learns the execution ID. That grants nothing, because `owns_execution` also checks the credential.

Together the two values identify exactly one invocation. The decision hash covers `request_id`, which is `<execution_id>:<JSON-RPC id>`, the primary key of `agent_policy_decisions`; a repeated id is refused as a replay, and `agent_tool_invocations` holds at most one row per `request_id`. Two identical calls in one execution therefore have different ids, decisions and hashes. The caller's JSON-RPC id is only trusted because the gateway scopes it to an execution it issued.

The headers are part of the gateway, so they are sent whether or not `ENABLE_UNIFIED_GOVERNANCE` is on. Nothing reads these headers in V1. They let upstream logs be matched later, when `ACTS_AS` is built.

## 8. Edge catalogue

| Edge type | Direction | Claim type | Provenance | Source |
|---|---|---|---|---|
| `ACCOUNTABLE_OWNER` | Human → agent principal | `RELATIONSHIP` | `RUNTIME` | `agent_principals` |
| `DELEGATED` | Agent principal → tool | `AUTHORIZATION` | `RUNTIME` | `agent_delegations` |
| `PROVIDES_TOOL` | MCP server → tool | `RELATIONSHIP` | `COLLECTED` | Current inventory, limited to servers pinned by the delegated Blueprint |
| `CONFIGURED_TO_AUTHENTICATE_AS` | MCP server → identity | `RELATIONSHIP` | `DECLARED` | `governance_runtime_identity_claims` |
| `CONFIGURED_HOSTED_AS` | MCP server → workload identity | `RELATIONSHIP` | `DECLARED` | Reserved |
| `AUTHENTICATES_AS`, `HOSTED_AS` | MCP server → identity | `RELATIONSHIP` | `VERIFIED` | Reserved; needs a trusted evidence source |
| `IAM_GRANT` | IAM user or role → policy version | `GRANT` | `COLLECTED` | `grant_observations`, direct, group and role grants |
| `ROLE_TRUST` | Trusted principal → IAM role | `GRANT` | `ASSESSED` | Trust document of the target role |
| `STATEMENT_MATCH` | Policy version or account assignment → statement | `RELATIONSHIP` | `ASSESSED` | `grant_risk_assessments` |
| `SAME_PERSON` | Human → IAM or Identity Center user | `IDENTITY_LINK` | `FEDERATED` / `DECLARED` | `governance_identity_links` |
| `MEMBER_OF` | Identity Center user → group | `RELATIONSHIP` | `COLLECTED` | Directory publication |
| `IDC_ASSIGNMENT` | Identity Center user or group → account assignment (account + permission set) | `GRANT` | `COLLECTED` | `grant_observations` |
| `UPSTREAM_IDENTITY` | Gateway configuration → service identity | `RELATIONSHIP` | `DECLARED` | `gateway_upstream_config_events` |
| `INVOKED` | Agent principal → tool | `EXERCISE` | `TELEMETRY` | `agent_tool_invocations` |
| `ACTS_AS` | Execution → identity | `EXERCISE` | `TELEMETRY` | Reserved |

`LISTED_OWNER`, `REPRESENTS`, `USES_TOOL`, `USES_MODEL` and `CONNECTS_TO` keep their v4 meanings (`RELATIONSHIP`, `COLLECTED`). v4's `ACCESSES` is named `REFERENCES_RESOURCE` here, because inventory shows that a tool names a resource, not that it touched it; the inventory's own relation stays `ACCESSES`. These edges get an adapter only when a path, finding or screen needs one.

Node references:

| Node | Reference |
|---|---|
| Policy version | `policy_id` plus `policy_sha256` of the observed document |
| Statement | Policy version reference plus `statement_index` from the assessment. The matched rule, reason codes and severity are evidence on the hop, not separate nodes |
| Account assignment | Account, permission set ARN and principal, matching the stored `attachment_id`. The same permission set in two accounts is two nodes |

### 8.1 Rules that prevent false claims

- **Trust is not a grant to the role.** Trust documents are stored in `grant_observations` with grant type `ROLE_TRUST` and the role itself as principal. `IAM_GRANT` must exclude them, or a role would appear to hold its own trust policy as a permission.
- **Groups.** `IAM_GRANT` shows the IAM group from the stored `source_id` and `source_name`. No IAM group subject is needed.
- **Provider.** `CONNECTS_TO` never stands in for `PROVIDES_TOOL`.
- **Resources.** IAM resource strings are shown as text. They never become resource nodes.

### 8.2 Statement interpretation

The claim is that the policy text contains this `Allow` statement, not that AWS would allow the call. That is why `STATEMENT_MATCH` is a `RELATIONSHIP` and the grant itself is `IAM_GRANT` or `IDC_ASSIGNMENT`.

| Evidence | Result |
|---|---|
| `Allow`, fully parsed, no condition | `DEFINITE` |
| `Allow` with `Condition`, `NotAction` or `NotResource` | `POSSIBLE` |
| Malformed or unsupported statement, or policy document missing | `UNANALYZABLE` |
| `Deny` | Not a hop. The path lists the limitation `DENY_PRESENT_NOT_SUBTRACTED` |

A document-level `Deny` does not downgrade the other statements, so a broad grant cannot be hidden by adding an unrelated `Deny`.

### 8.3 Role trust interpretation

| Trust document | Result |
|---|---|
| Names the exact principal, same account, no condition | `DEFINITE` |
| Names the exact principal in another account, or trusts an account as a whole | `DEFINITE` only if the caller also has an unconditional collected `Allow` for `sts:AssumeRole` on that exact role; otherwise `POSSIBLE` |
| Wildcard principal, `Condition`, `NotPrincipal`, or any `Deny` | `POSSIBLE` |
| Trusts only services or federated providers | No edge from the caller |

In the same account, a trust policy that names the principal directly is enough by itself. Across accounts, AWS needs a grant on both sides.

The caller's `Allow` covers the role if its `Resource` names the role or matches it by wildcard, and only a `CURRENT`, `DEFINITE` statement counts. A trust policy that names one session of the caller's role is `POSSIBLE`.

## 9. Paths

### 9.1 Templates

**E1: agent declared exposure**, 6 hops. Built in V1.

```
HUMAN ─ACCOUNTABLE_OWNER→ AGENT_PRINCIPAL ─DELEGATED→ TOOL ←PROVIDES_TOOL─ MCP_SERVER
      ─CONFIGURED_TO_AUTHENTICATE_AS→ IAM_ROLE | IAM_USER ─IAM_GRANT→ POLICY_VERSION ─STATEMENT_MATCH→ STATEMENT
```

**E1+trust** (`E1_TRUST` in the API), 7 hops: one `ROLE_TRUST` hop after the runtime identity hop. Only roles in accounts the caller may see are considered.

**T1: agent standing authority.** The same chain with `AUTHENTICATES_AS` (verified) in place of the configured hop, and T1+trust likewise. Deferred until a trusted source of runtime identity exists; V1 never returns T1.

**T2: human standing authority**

| Form | Path | Hops |
|---|---|---|
| IAM | `HUMAN → IAM_USER → POLICY_VERSION → STATEMENT` | 3 |
| Identity Center, direct | `HUMAN → IDC_USER → PERMISSION_SET → STATEMENT` | 3 |
| Identity Center, group | `HUMAN → IDC_USER → IDC_GROUP → PERMISSION_SET → STATEMENT` | 4 |

The API takes the person's `sub` as the subject. A missing link or assignment is `UNKNOWN / no_link_in_scope` or `UNKNOWN / no_assignment_in_scope`: the same answer whether it does not exist or lies in an account the caller may not see. A group assignment in an account with no directory publication is `UNKNOWN / no_directory_evidence`.

Agent paths (E1, T1) and human paths (T2) are never joined. A person's own access says nothing about their agent's.

### 9.2 Result

A path is `CURRENT` only if every hop is `CURRENT` and `DEFINITE`. Otherwise it is `NOT_CURRENT`, with `non_current_hops` giving each hop, status, interpretation, reason and source. The rule is the same for every template; the path kind (section 9.3) says what a `CURRENT` result means.

Every result also returns:

| Field | Content |
|---|---|
| `path_kind` | Section 9.3 |
| `conditions` | `EXACT_CALL_APPROVAL` when the tool's mode is `REQUIRE_APPROVAL`: the agent cannot use it alone |
| `limitations` | Surfaces not evaluated, plus document limitations such as unsubtracted `Deny` |
| `as_of_window` | Oldest and newest evidence time, because hops come from separate scans |
| `path_sha256` | Canonical hash of hops, statuses and evidence content hashes, used by certification. `STALE` counts as `CURRENT`: a failed or missing scan is not a change of access |
| `truncated` | True if a fan-out cap was reached. A truncated path is never called complete |

An E1 path whose server is declared `NON_AWS` ends there with `terminal: NON_AWS`.

### 9.3 Path kinds

| Kind | Templates | A `CURRENT` result means |
|---|---|---|
| `DECLARED_EXPOSURE` | E1, E1+trust | If the configuration is true, this agent can reach this grant through tools it holds now. It does not show the server really uses the identity |
| `STANDING_AUTHORITY` | T1, T1+trust (deferred), T2 | Every hop is established by evidence |

A path containing a `DECLARED` hop is never `STANDING_AUTHORITY` (I9). Screens, findings, certification items and exports always show the kind, in words.

Every agent path response states the standing-authority result explicitly, so its absence is never an empty list:

```json
"standing_authority": {"status": "NOT_AVAILABLE", "reason": "NO_VERIFIED_RUNTIME_IDENTITY_SOURCE"}
```

`NOT_AVAILABLE` means V1 cannot evaluate it, not that the agent has none. The interface shows the same state beside the E1 result.

T2 counts as standing authority with a declared `SAME_PERSON` link because that link has two-person confirmation and its provenance is shown on the hop. A runtime identity declaration has one author and nothing that can check it.

### 9.4 Consistency boundary

One path or finding request reads its sources at one point:

- The request time is taken once and used for every freshness and expiry check.
- On Postgres, the whole evaluation runs in one `REPEATABLE READ READ ONLY` transaction, so every table is read from the same snapshot even if a scan publishes or a delegation is revoked meanwhile. The default `READ COMMITTED` would let each query see a different moment.
- On SQLite, used for development and CI only, the evaluation runs inside one `BEGIN` transaction; its shared lock keeps writers out until the read ends, under the existing 15-second busy timeout.
- Each result reports the snapshot and observation IDs it used, so two reads can be compared.

A source that is unreachable fails the request with 503 (14.1). A source that is reachable but has no current publication gives `UNKNOWN` or `STALE` hops, as in section 5. A change committed after the snapshot appears on the next read.

The boundary does not cover the gateway: a decision the PDP makes during the read is not in the result, and the result never feeds the PDP.

### 9.5 Exercise history

A separate query. It returns decisions and invocations with timestamps, execution and request IDs, and the result of `verify_decision`. It never supports a claim of current authority.

### 9.6 Visibility

A path is returned only if the caller may see every hop, including hops in another account. Otherwise the whole path is withheld, with no count or hint.

Every path response carries the same fixed notice that results are limited to the caller's scope. It appears whether or not anything was withheld, so an empty result cannot be mistaken for "no access" and the notice reveals nothing.

## 10. Findings

Findings are computed on read by pure functions over adapters and paths.

| Field | Rule |
|---|---|
| `finding_key` | `stable_id(producer, type, account, subject and object refs)`. Evidence IDs are excluded, or every scan would create a new finding |
| `evidence_sha256` | Hash of the evidence content that produced it |
| Severity | The producer's own value and scale. Scales are never merged, compared or sorted together |
| Other | Producer version, confidence, completeness, path kind, evidence pins, path reference, non-current hops |

| Producer | Findings |
|---|---|
| IAM | High-risk grant; possible trust path; stale or invalidated evidence; incomplete coverage |
| AI | Unattested or disputed tool; Blueprint pin mismatch; delegation expiring or invalid; owner changed |
| Cross-domain | Server with a high-severity declared identity; no declared runtime identity; access that an approved certification did not include; upstream credential shared between servers; owner has no identity link; owner's identity link revoked or withdrawn while delegations are live; `OWNER_IDENTITY_DISABLED`; configured and verified runtime identities disagree (once verified evidence exists) |

`OWNER_IDENTITY_DISABLED` (v4's `OWNER_INACTIVE`) means the owner's linked Identity Center user has `UserStatus = DISABLED` in the current, complete directory publication while delegations are live. It says the Identity Center account is disabled, nothing more. Its title and text must not say the owner is inactive, has left, or is no longer accountable, and no certification, finding or summary may infer any of those from it. A missing status, a stale publication or an owner without a link gives no finding and is reported as unknown. The reviewer directory's `active` field is not used, because it answers only for eligible reviewers.

Every producer is evaluated on read against the request time, from current publications and live domain state. So a delegation passing its expiry, a freshness window elapsing or a Blueprint becoming ineffective appears or clears on the next read, with no write and no rebuild. Tool attestations have no expiry in the code, so none is modelled.

`governance_finding_acknowledgements` is append-only: finding key, evidence hash, actor, note, time. An acknowledgement stops applying when the evidence hash changes. V1 has no suppression and no first-seen date, since both need a scheduled job.

These findings replace the `agent_drift_findings` table planned as M8 in the AI roadmap. Only one is built.

Rules settled while building UG4:

- One listed finding is not built: "configured and verified identities disagree" needs verified evidence, which has no source.
- `ACCESS_NOT_CERTIFIED` compares an agent's paths with its latest approvals. An approved owner stands for the whole agent; otherwise only the approved delegations are compared. It reports new tools, servers, identities and policy content, once per agent. Ended access, older evidence and a renewed delegation with the same access are not reported, nor is an approval from before migration `0033`, which kept no path.
- Incomplete coverage is reported in two ways: a publication marked incomplete, and each grant whose risk could not be assessed. A source that has never published appears in `GET /governance/freshness`, not as a finding.
- A tool is reported as unattested only if it is low or medium risk. Riskier tools always need per-call approval, so no attestation is expected.
- "Expiring" means within 7 days. "Invalid" means the PDP would refuse the delegation even with a valid credential.
- A revoked identity link is reported only while the owner has no other confirmed link. Otherwise replacing a wrong link would leave a finding that can never clear.
- `severity` is an object with `scale` and `value`, or null where the producer has none. Filtering by severity without its scale is refused with 422.
- Each IAM source contributes at most 500 grant findings, worst first; past that the response says `complete: false`.
- An acknowledgement must name the evidence hash the person reviewed. If the evidence has changed since, it is refused with 409.
- Rows with no timestamp of their own, such as a delegation, are reported as of the request time.
- AI discovery does not record failed attempts, so freshness shows no latest attempt for AI sources.
- Findings apply the PDP's own per-agent rules to rows read for the whole account at once, so the number of queries does not grow with agents or owners. It grows by four per MCP server. On the D13 data set (200 agents, 50 servers, 10,000 grants) the whole list, one finding or an acknowledgement takes about 1.1 s, measured 2026-12-23 over 3 requests, down from about 6 s when each agent was read on its own. When all 200 agents have an approval to compare, it takes about 1.9 s (2026-12-28). No target is set.

## 11. Activity timeline

A read-time union that keeps each source's own event ID, order and timestamp. It states no global order.

| Integrity | Sources |
|---|---|
| `APPEND_ONLY` | `review_decision_events`, `review_workflow_events`, `campaign_reviewer_events`, `remediation_approval_events`, `remediation_action_events`, `remediation_reconciliation_events`, `remediation_approval_declines`, `blueprint_events`, `agent_principal_events`, `agent_delegation_events`, `agent_executions`, `agent_policy_decisions`, `agent_tool_invocations`, `ai_tool_attestations`, `evidence_invalidations`, and the new event tables |
| `LOG` | `audit_logs` |

- `APPEND_ONLY` means database triggers block updates and deletes. A database owner can still bypass them.
- `agent_policy_decisions` also returns `self_hash_valid`. The hash sits in the row it covers, so it detects accidental change, not a deliberate rewrite.
- `HASH_VERIFIABLE` is reserved for evidence whose hash is held elsewhere, such as grant observations against their collection receipt, or an export against its manifest. No timeline source qualifies.
- `agent_execution_handoffs` is left out because expired rows are deleted. `agent_executions.verified_parent_execution_id` is the lasting record.

## 12. Certification

`access_reviews` and its workflow do not change.

### 12.1 Records

- `agent_certification_items`: type (`AGENT_OWNERSHIP` or `AGENT_DELEGATION`), target, batch, due date, and the path's `path_sha256` and kind when created. Never changed.
- `agent_certification_events`: append-only. A decision keeps the whole access path the reviewer saw, about 0.6 MB for a typical agent of the D13 data set and at most 200 paths. Assignments and the decision share one numbered order per item, so a reassignment and a decision cannot both win.
- A read-only union with `access_reviews`, done in a query rather than a database view, serves the queue.

Campaign admins create batches and assign reviewers. They cannot decide.

`require_verified_reviewer_assignment` checks `REVIEWER_GROUP` only. It gains a group parameter so agent reviewers are checked against `AGENT_REVIEWER_GROUP`.

### 12.2 Decisions

| Decision | Effect |
|---|---|
| Approve | Recorded only |
| Reject a delegation | `delegation.revoke` |
| Reject ownership | `registry.suspend`, which an agent admin can reverse |

The decision and its effect commit in one transaction. If the delegation was already revoked, that is recorded as the outcome.

This gives an assigned reviewer a power they do not otherwise have: today only the owner or an agent admin can revoke, and only an agent admin can suspend. It is limited as follows:

- It exists only inside the decision endpoint, for an item assigned to the caller. It is not a role and grants nothing elsewhere.
- Rejecting a delegation revokes the one `delegation_id` stored on the item. Rejecting ownership suspends the one principal stored on the item.
- Suspension changes only that principal's status. It revokes none of its delegations and touches no other agent; the PDP already refuses a suspended principal, and an agent admin's reactivation restores it as it was.
- The checks in 12.3 apply even when the reviewer holds other groups.
- The decision event and the domain's own event (`REVOKED` or `SUSPENDED`) name the reviewer and the item, and the state change uses the existing transitions.

IAM permissions are still reviewed and removed through the existing IAM flow. Identity links are revoked through section 6.4.

### 12.3 Separation of duties

A reviewer cannot decide an item if they are the agent's owner or proposed owner, the delegation's grantor, the Blueprint version's author or approver, the attester of an overridden tool in it, or the person who declared a runtime identity on the path.

Identity-link proposers and confirmers are excluded where a link is part of the path. E1 has none, so this applies only if a later item type uses one.

The person who created the batch or assigned the item cannot decide it. Holding an admin group never allows a decision. A decision needs the reviewer group, an assignment to that item, and none of the exclusions above. Exclusions override every group.

If nobody assigned is eligible, the item shows `NO_ELIGIBLE_REVIEWER` to the campaign admin instead of waiting silently.

### 12.4 Acknowledgements

- If `path_sha256` differs from the item's, the reviewer must acknowledge the change before deciding.
- A `DECLARED_EXPOSURE` path needs an explicit acknowledgement that the runtime identity is configured, not verified.
- Approving needs a third acknowledgement when something on the path is missing, stale, disputed or cut off. It is recorded with the decision. Rejecting does not need it.

### 12.5 Bypass

A separation-of-duties bypass works only when `APP_ENV=development`. Any other value, or none, refuses to start with it enabled. Each bypassed decision stores `sod_bypassed = true`, which exports always show.

Rules settled while building UG5:

- A batch covers the whole account: every owned agent that is not decommissioned and every live delegation, except those with an open item. It holds at most 200 items. Targets that never had an item come first, then those that waited longest, so repeated batches reach all of them. `more_to_certify` says that some are left, and `next_last_certified_at` when the first of those last had an item.
- The item's path hash covers the owner, every path in the item's own account, and whether the list was cut off. A reviewer with a wider account scope sees more paths, so they are asked to acknowledge the difference.
- To acknowledge a changed path the reviewer sends the current hash, so a path that changes again after they looked is refused with 409.
- An ownership item is about all of the agent's live delegations, so everyone excluded by any of them is excluded.
- The declarer of a server's identity is excluded even if that hop is hidden from the reviewer. The refusal names only the caller's own role.
- `sod_bypassed` is true only when a real conflict was bypassed, not whenever the setting is on.
- The queue shows IAM reviews assigned to the reviewer by name. Unassigned ones stay in the existing review queue.
- Agent items go into the evidence bundle of an account export, not a campaign export, and the CSV and JSON keep their format. No access path is exported; an auditor reads what the reviewer saw on the item, without paths through accounts outside the auditor's scope. If agent items cannot be read the export fails, rather than leave them out.
- `path_changed` on an open item means the hash differs from the item's. On a decided one it means there is access now that the decision did not cover.
- An activity response groups events by source and pages one source at a time. `audit_logs` has no account column, so only rows about a campaign or review appear, without message or details.
- On the D13 data set, measured once on 2026-12-25: a decision takes about 0.2 s, a 200-row queue 0.2 s, activity 0.1 s and a full 200-item batch about 2.6 s. No target is set.

## 13. Authorization

Two new groups: `GOVERNANCE_ANALYST_GROUP` and `AGENT_REVIEWER_GROUP`, added to `auth.identity_summary`. An unset group matches nobody, as with existing groups.

| Role | Unified governance access |
|---|---|
| Governance analyst | Account-scoped IAM and AI reads, paths and findings. Propose, confirm, revoke and dispute identity links. No certification decisions |
| Auditor | Account-scoped reads, including activity and certification decisions. No writes |
| Campaign admin | Create and assign certification batches. No decisions, no paths |
| Agent admin | Declare runtime identities. No cross-domain paths |
| IAM reviewer | Assigned IAM items and their evidence only |
| Agent reviewer | Assigned agent items and their full paths only |
| Blueprint author or approver | No change: AI domain only |
| Remediation approver or operator | No change |
| Agent owner | The two-field summary below, for their own agents |
| Any signed-in person | Create their own federated link. See or dispute links to themselves, and withdraw one nobody confirmed |

Rules that apply to every role:

- **Account scope** comes from the existing `OIDC_ACCOUNT_SCOPE_CLAIM` in the validated token, not from any group; staging and production refuse to start without it. Every query filters by it before counting.
- **Groups are additive** for reads. A write needs the specific group, and the separation-of-duties rules in 12.3 override any combination of groups.
- **People are matched by `sub`** under the configured issuer, as owners already are. Email and display name are never used.

### 13.1 Agent owner summary

For each MCP server their agent has delegated tools on:

1. The declared runtime identity.
2. `declared_identity_exposure`: the highest IAM severity reachable through that declaration.

The second field is computed from E1 paths only. It never reuses a standing-authority result, and its name says it rests on a declaration.

Rules for the severity:

- It is calculated only from E1 paths whose hops are all `CURRENT`, and only from hops in accounts within the owner's token scope. If a hop lies outside that scope, the result is `UNKNOWN`.
- Severity is the maximum on the existing order `UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL`, so it is deterministic. An `UNKNOWN` or incomplete assessment is never treated as `LOW`.
- If there is no current path, it is `UNKNOWN`.
- A `HIGH` or `CRITICAL` grant with a condition counts, because a condition can only narrow it.
- If any path is `NOT_CURRENT` or truncated, a result below `HIGH` is returned as `UNKNOWN`, because a low value could understate the risk. `HIGH` and `CRITICAL` are returned as they are.
- Nothing else is returned: no policy names, statements, links, intermediate nodes or reasons.

This deliberately reveals that an assessed grant exists. Each read is written to the audit log.

Rules settled while building UG6:

- **An identity outside the owner's accounts looks undeclared.** Naming the reason would tell the owner that something exists there.
- **Analysts can read agents** while the feature is on, so they can choose one to trace. They cannot change one.
- **People act on links to themselves whatever their account scope**, because the link is about them.
- **A signed-in person without a role lands on their own identity links** instead of access denied, while the feature is on.
- **Agent admins declare server identities on their own screen**, added on 2026-12-25. It lists what is declared and never says whether the ARN resolved. A declaration that points outside the admin's accounts is shown as existing, without its target, so nobody replaces it by accident.
- **Browser tests use the real API on demo data** (`tests/governance_demo.py`), not mocked replies. Only token validation, AWS and the MCP server are stand-ins.

## 14. API and interface

| Method and path | Milestone |
|---|---|
| `POST /governance/runtime-identities`, `GET …` | UG1, UG6 |
| `GET /governance/paths?template=&subject=` | UG1 |
| `GET /governance/identity-links`, `POST …`, `POST …/self`, `POST …/{id}/{confirm,revoke,dispute,resolve}` | UG2 |
| `GET /governance/findings`, `GET …/{key}`, `POST …/{key}/acknowledge` | UG4 |
| `GET /governance/freshness` | UG4 |
| `GET /governance/activity` | UG5 |
| `GET /governance/certifications`, `GET …/{id}`, `POST …/batches`, `POST …/{id}/{assign,decision}` | UG5 |
| `GET /agents/{id}/runtime-summary` (owner summary) | UG6 |

Routes live in a new `api/governance.py` router, not in the 2,363-line `api/review_service.py`.

Screens, in order: Access Path Explorer, Certification Workspace, Risk Center, Identity Explorer, Freshness. The activity union extends the existing Audit workspace. The Resource Explorer is cut from V1.

Screens must show declared exposure, standing authority and exercise history separately, label every path with its kind, and state for `NOT_CURRENT` that access may still exist.

### 14.1 Operations

| Area | Rule |
|---|---|
| Rollout | `ENABLE_UNIFIED_GOVERNANCE`, default off. When off: every governance route returns the same 404 as an unknown path, before authentication; the startup recorder does nothing; the frontend hides the new screens; the new groups grant nothing; and there are no background jobs, because V1 has none. Routes stay in the OpenAPI schema so generated types do not depend on the flag |
| Failure | A governance read that fails returns 503 for that request. Nothing is served from an older result, because nothing is stored |
| Projection, recovery, backfill | None: no projection exists. New tables start empty and are filled by new writes |
| Limits | Template depth is fixed. Proposed caps: 500 candidates per hop, 200 paths per response. When a cap is hit, each returned path is still complete, but the response sets `truncated: true` and `complete: false`, findings from it carry completeness `PARTIAL`, and the owner summary treats it as incomplete (13.1) |
| Indexes | Add `grant_observations(snapshot_id, principal_arn)` for ARN resolution. Each adapter's query plan is checked on Postgres in the UG1 benchmark |
| Caching | None in V1. Adding one later needs invalidation on publication, inventory observation, link event and declaration |
| Observability | Log each path query's template, duration, hop counts and truncation, never the path itself |
| Enforcement | Unaffected when governance fails (X3) |
| Consistency | Section 9.4 |

## 15. Implementation plan

Milestones are named UG0–UG6 because the AI roadmap already uses M1–M9. A milestone starts only when the previous gate has passed.

### Checks at every gate

| # | Check |
|---|---|
| X1 | Full test suite passes on SQLite |
| X2 | New test files are added to the `postgres-integration` job, which runs a fixed list, and pass there |
| X3 | An import test proves `common/agent_runtime`, `common/agent_identity`, `common/blueprints` and `common/ai_assets` never import `common/governance`. The gateway tests also pass with every governance function patched to raise |
| X4 | Tests run with `ENABLE_GENAI=false` |
| X5 | OpenAPI and generated types are regenerated, and changes are listed in the PR |
| X6 | Fixture tokens and keys appear in no new table and no log line |
| X7 | Migration tests pass: fresh install, rerun, upgrade from the previous head, drift detection, and concurrent migration on Postgres |
| X8 | Two-account test for each endpoint: the other account's caller gets no rows, counts or aggregates |

### UG0: baseline and freeze

1. Add `.gitattributes`. Renormalize the 14 files stored with CRLF in a commit that changes nothing else. Two of them are the `0001` migration files. Their checksums should not change, because `load_sql` reads in text mode, but the gate confirms it.
2. Add the import-boundary test (X3).
3. Identity provider spike: for two or three real users, record the `ExternalIds` values and which token claim matches them. Also check that `UserStatus` is populated.
4. Point the README and both roadmaps to this document. Mark AI roadmap M8 as replaced by section 10.

**Gate G0**
- [x] No file is stored with CRLF, and the renormalizing commit is empty when line endings are ignored, except for the new `.gitattributes`.
- [x] An existing database migrated before the change still starts without a drift error. Checked on SQLite with a database created by the code from before the change.
- [x] Frontend `openapi.json` is byte-identical.
- [x] The owner approves section 18. Approved 2026-12-22, with conditions on D5, D8 and D13.
- [x] The spike result is recorded, including the chosen claim and why it is immutable and unique. If no claim matches, V1 ships with declared links only.

**Spike result: not run.** No Identity Center environment was available, so no claim was chosen and none was shown to be immutable and unique. The owner's decision on 2026-12-22: V1 ships with declared links only, and federated linking (6.3) is deferred until a design partner can supply real `ExternalIds` and token claims. Floci is the stand-in until then. It cannot replace the spike: for a user created there, `DescribeUser` returned neither `ExternalIds` nor `UserStatus`.

### UG1: agent exposure path (E1)

1. Migration: `governance_runtime_identity_claims`.
2. `common/governance/`: claim contract, adapters for the E1 edges, E1 path query.
3. Declaration endpoint and path endpoint behind `ENABLE_UNIFIED_GOVERNANCE`, with both new groups added to `auth.py`. In UG1, paths are readable by analysts and auditors only.
4. Migration: the `grant_observations(snapshot_id, principal_arn)` index.
5. A benchmark at a stated scale. Proposed: 200 agents, 20 tools each, 50 servers, 10,000 grants.

Tests
- Every row in 5.2, 5.3, 5.5, 7.3, 8.2 and 9.2.
- Freshness changes with the clock alone, without a write.
- A grant removed by a new complete scan leaves the path. A failed scan makes the path `STALE`, not empty.
- The IAM status rule agrees with `eligible_published_snapshot` for every fixture.
- `DELEGATED` agrees with the PDP for every fixture.
- A role's trust policy never appears as its `IAM_GRANT`.
- Declaring an identity changes no asset hash, and the affected Blueprint stays effective.
- Two concurrent declarations leave one active row (Postgres).
- `CONNECTS_TO` alone yields no path. A capped query reports `truncated`.
- No result through a configured identity is ever labelled `STANDING_AUTHORITY`.
- With the flag off, every governance route returns the same response as an unknown path, unauthenticated or not, and the gateway tests pass unchanged.
- Every agent path response carries `standing_authority: NOT_AVAILABLE / NO_VERIFIED_RUNTIME_IDENTITY_SOURCE`.
- A delegation revoked or a scan published between the queries of one evaluation does not appear in it (Postgres, with a pause injected between queries).
- A capped response sets `truncated` and `complete: false`.

**Gate G1**
- [x] X1–X8 and the tests above pass. Run locally on 2026-12-22 on SQLite and Postgres 17, and in CI on `0dfae86`.
- [x] **D13 benchmark.** The targets are provisional until this measures them. It measures the server-side time of `GET /governance/paths?template=E1&subject=` for one agent, from request to response, over 1,000 requests after 50 warm-up requests, with no cache (V1 has none), on the CI Postgres version, on a stated machine. The dataset: 200 agents with 20 delegated tools each, across 50 servers, every server declared to a role, 10,000 grant observations, one Identity Center directory of 500 users, and a stated share of paths that hit a cap. The 300 ms p95 becomes an acceptance criterion only after the owner reviews the measurement; if it fails, optimize the slowest adapter first, and copying edges into a table needs a new decision.

  Measured 2026-12-22 with `python -m benchmarks.governance_paths`. The owner was shown the result the same day and kept the 300 ms limit provisional, so it is not yet an acceptance criterion: **p50 147 ms, p95 187 ms, p99 203 ms**, maximum 223 ms. Machine: 16-thread AMD laptop, Windows 11, Python 3.12.10, Postgres 17.12 in Docker. 10% of requests hit the 200-path cap, the mean was 110 paths, and the largest response was 1.2 MB. One evaluation runs 35 statements, and none reads a table of over 1,000 rows in full. Limits of the measurement: one client at a time; requests run in-process, so network transfer and OIDC signature checks are not included; the directory is 500 users with Identity Center assignments, because the directory tables arrive in UG2; and 8,275 of the grants are copies held by roles no server uses.
- [x] By hand, one demo path is followed from the API response to every source row. Each of the six hops led to exactly one row.
- [x] **Buyer decision: waived by the owner on 2026-12-22.** This is not a "go": no buyer was asked and no demand was shown. The owner is building this as a project, not a product for sale, and chose to continue. If that changes, run the check below before claiming demand. The question: *does declared identity exposure give enough governance value to justify adoption before verified runtime identity is available?* Use the protocol in [product validation](product-validation.md), with the minimum effect and stop conditions written down before the first session. The demo is E1: the full chain, each hop's provenance, interpretation and status, and the explicit `NOT_AVAILABLE` standing-authority state beside it. Record for each partner whether they correctly say what the path does and does not prove, and whether they would act on it (certify, revoke, or ask for a verified source). A partner who reads declared exposure as proven access counts against go. Record go or no-go. On no-go, stop here.

The buyer decision comes here because the agent chain is the differentiator, and nothing after it is needed to test demand. Partners must see that V1 shows declared exposure, not verified authority; whether that is valuable is part of the question. The IAM roadmap treats Release 3 and later as separate investments, so a "go" here is also the authorization for UG2 onward. The owner's waiver gives the same authorization without the evidence.

### UG2: identity links and human path (T2)

1. Collection scope `identity-center-directory-v1` and its snapshot-keyed tables.
2. Migrations for identity links and events.
3. Link endpoints for propose, confirm, revoke, dispute and resolve. `self` is deferred with federated linking (G0).
4. Adapters `SAME_PERSON`, `MEMBER_OF`, `IDC_ASSIGNMENT`; T2 queries.
5. `ROLE_TRUST` adapter and E1+trust.

Tests
- Emails never link. *Deferred with federated linking:* matching emails with different external IDs, the wrong claim, and a matching issuer alone never link.
- *Deferred with federated linking:* every row of both tables in 6.3: a value on two users, two entries for one issuer, a refused mutable claim, a body carrying a subject, a repeated request, and a changed claim.
- Confirming your own proposal is refused, as is proposing or confirming a link to yourself.
- `OWNER_IDENTITY_DISABLED` source data distinguishes `ENABLED`, `DISABLED` and missing.
- A failed directory scan withdraws nothing. A complete one without the membership removes the access. *Deferred with federated linking:* a complete one without the external ID withdraws the link.
- A directory failure does not affect campaign eligibility for existing scopes.
- Each T2 form resolves. Without directory evidence, a group assignment shows `UNKNOWN`.
- Every row of 8.3.

**Gate G2**
- [x] X1–X8 and the tests above pass, except those marked deferred. Run locally on 2026-12-22 on SQLite, Postgres 17 and Floci 2.5.0, and in CI on `0dfae86`. `E1` was re-timed over 200 requests after the change: p95 210 ms, with the same 35 statements. `E1_TRUST` and `T2` have not been timed.
- [x] Directory collection has run against a real Identity Center instance, or the gap is recorded as unverified. **Unverified:** no real instance was available, so real `UserStatus`, `ExternalIds`, permissions and paging are untested. Floci 2.5.0 answers the user, group, membership, permission set and assignment calls, but returned neither `ExternalIds` nor `UserStatus`, so tests that need those fields use fake responses.

### UG3: gateway configuration and headers

1. Migration: `gateway_upstream_config_events`.
2. Startup recorder, identity map validation, credential references.
3. `extra_headers` in `http_rpc` and the two correlation headers.
4. `UPSTREAM_IDENTITY` adapter.

Tests
- Restarting unchanged writes nothing. A → B → A writes three events. Four workers starting at once write one event (Postgres).
- A recorder failure does not stop startup or a gateway call.
- A missing key gives a null reference. A rotated key reports no shared credential across key IDs.
- The upstream receives both headers, and the decision hash matches the stored decision through `verify_decision`.
- Two identical calls in one execution produce different decisions, hashes and invocation rows. Repeating a JSON-RPC id is refused as a replay and forwards nothing.
- Agent-supplied `X-Governance-*` headers change nothing. Reserved names in `extra_headers` raise.
- A child execution keeps its own ID and its verified parent.

The fake `http_rpc` in `tests/test_agent_runtime.py` must accept `extra_headers`. No existing assertion should change.

**Gate G3**
- [x] X1–X8 and the tests above pass. Run locally on 2026-12-22 on SQLite, Postgres 17 and Floci 2.5.0; CI passed on `d77d80f`.
- [x] PDP and gateway decisions are unchanged: every existing assertion in `tests/test_agent_runtime.py` passes as written.

### UG4: findings and freshness

1. Finding producers and endpoints.
2. Migration: `governance_finding_acknowledgements`.
3. Freshness endpoint: per source, last complete collection, current publication, latest attempt, window, status and reason.

Tests
- The same data gives the same findings and keys on SQLite and Postgres.
- A new scan with unchanged content keeps the finding key and its acknowledgement. Changed content ends the acknowledgement.
- Every evidence pin resolves to a row.
- Filtering by one severity scale never returns another.
- Moving the clock past a delegation's expiry or a freshness window changes findings with no write.
- Findings built from withheld paths are not returned or counted.

**Gate G4**
- [x] X1–X8 and the tests above pass. Run locally on 2026-12-23 on SQLite, Postgres 17 and Floci 2.5.0; CI passed on `d77d80f`.
- [ ] A person traces one finding of each type to its source rows. Tests do this for all 17 types, in Python and in the browser; a person has not. `python -m tests.governance_demo` has one of each in account 222222222222.

### UG5: certification and activity

1. Migration: certification items and events.
2. Batch, assignment and decision endpoints; group parameter on reviewer verification.
3. Separation of duties, acknowledgements, bypass rule.
4. Activity union and certification exports.

Tests
- The `access_reviews` schema is unchanged, and the campaign and remediation tests pass as written.
- Each excluded role in 12.3 is refused separately.
- A changed path blocks the decision until acknowledged.
- End to end: rejecting a delegation makes the gateway refuse the agent's next call.
- If the domain call fails, no decision is recorded.
- A reviewer cannot revoke anything outside their assigned item.
- Rejecting ownership leaves the agent's delegations and every other agent unchanged, and reactivation restores the agent.
- A reviewer who is also an agent admin or campaign admin is still refused by each exclusion in 12.3.
- Startup refuses the bypass for `staging`, `production` and an unset `APP_ENV`.
- Each activity row matches its source row and integrity class.

**Gate G5**
- [x] X1–X8 and the tests above pass. Run locally on 2026-12-23 on SQLite, Postgres 17 and Floci 2.5.0; CI passed on `d77d80f`.
- [x] The owner explicitly accepts the reviewer power described in 12.2. Accepted on 2026-12-24.

### UG6: interface and role completion

1. Agent owner summary.
2. A role × endpoint table that generates the authorization tests, so an endpoint without a row fails CI.
3. The five screens, the Audit workspace extension, and entries in the frontend proxy's route allowlist.

Tests
- The full role × endpoint table, including withheld paths and exports.
- The owner summary returns exactly two fields, and never a low severity while evidence is incomplete.
- No text for `OWNER_IDENTITY_DISABLED` says inactive, left or not accountable.
- One browser test per new screen. Existing browser tests pass.

**Gate G6: V1 complete**
- [x] X1–X8 and the tests above pass. Run locally on 2026-12-24 on SQLite, Postgres 17 and Floci 2.5.0; CI passed on `7eb3efe`.
- [x] E1, E1+trust and all three T2 forms are traced in the browser on demo data. Playwright does this in `frontend/e2e/governance.spec.ts`.
- [x] Each row of section 16 has a named test.
- [x] The accessibility checks used for existing screens pass on the new ones. Axe only; nobody has tried them with a screen reader.

### Migrations

Take the next free number at merge. `scripts/migrate.py` refuses gaps in the sequence, so reserving numbers for later phases would stop earlier or parallel work from migrating. Applied migrations are never edited. Each new table gets immutability triggers on SQLite and Postgres, and account-scoped tables carry `account_id`.

### Effort

v4's line counts are dropped. v5 removes the subject, edge, projection-run and finding tables and the projection jobs, but adds a directory collector. Re-estimate UG2–UG6 from what UG1 actually took.

## 16. Definition of done

A reviewer can trace E1 and T2 as in section 9, and the system keeps these apart. The v4 goal of tracing agent *standing authority* (T1) needs verified runtime identity, which is deferred:

| Distinction | Shown by | Test |
|---|---|---|
| Federated and declared identity links | `provenance`; V1 has declared links only | `test_each_human_form_resolves_to_a_statement` |
| Ownership and inherited permission | Agent and human paths are never joined | `test_complete_path_is_declared_exposure_and_names_every_source_row` |
| Registered, delegated and invoked tools | Separate edge types and queries | `governance.spec.ts`: "analyst traces what an agent could reach" |
| Declared exposure and standing authority | `path_kind`, and separate edge types for configured and verified identity | `test_complete_path_is_declared_exposure_and_names_every_source_row` |
| Policy grant and effective access | Statement interpretation and `limitations` | `test_deny_is_a_limitation_and_downgrades_nothing` |
| Possible and definite | `interpretation` | `test_statement_interpretation` |
| Exercised and standing authority | Separate queries | `governance.spec.ts`: "analyst traces what an agent could reach" |
| Current, stale, historical, invalidated and disputed | `claim_status` with a reason | `test_status_precedence_and_reasons` |
| Unsupported by evidence and absent | I8, and the notice on every path response | `governance.spec.ts`: "analyst traces what a person holds" |
| Undeclared and not using AWS | `not_declared` and `NON_AWS` | `test_not_declared_and_non_aws_are_different` |

It also shows that enforcement, IAM review and remediation work with governance code failing (`test_gateway_and_iam_reviews_work_the_same_when_every_governance_function_raises`) and AI disabled (X4).

## 17. Corrections to the v4 review

`unified-governance-plan-review.md` led to v5, but checking its fixes against the code showed some were wrong. v5 is correct where they differ.

| Review item | Problem | v5 |
|---|---|---|
| B4: `STALE/source_incomplete` | IAM scans never publish incomplete data. `evidence_status` describes one grant's policy document, not a scan | 5.3, 5.4 |
| B6: a pending transfer is `UNKNOWN` | The current owner stays accountable until the new one accepts | 5.5 |
| B2: map to `oid` | The app stores only `sub`, so it had no way to compare another claim | 6.3 |
| B7: auditors can dispute | Auditors are read-only | 6.4 |
| B3: Identity Center path is 3 hops | 4 through a group, once statements are included | 9.1 |
| S2: role trust always needs `sts:AssumeRole` | Not when a same-account trust policy names the principal directly | 8.3 |
| S4: `UNIQUE(deployment_id, fingerprint)` | Would miss a change back to an earlier configuration | 7.4 |
| S7: evidence pins in the finding fingerprint | Every scan would create new findings and drop acknowledgements | 10 |
| S6: `OWNER_INACTIVE` has no source | Identity Center's `DescribeUser` returns `UserStatus` | 6.2, 10 |
| X3: make governance unimportable | The API itself imports it, so the test could not run | 15 |
| Minor M4: new IAM freshness settings | `MAX_DISCOVERY_AGE_HOURS` already exists | 5.3 |
| Buyer decision after T2 | T1 alone is enough to test demand | G1 |

## 18. Decisions approved at G0

Approved by the owner on 2026-12-22: 13 as written, D5 and D8 with conditions, D13 as provisional targets. None was rejected. The core choices (computed on read, declared exposure only in V1, separate identity-link governance, native certification records, default-off rollout) are not to be reopened without a new decision.

| ID | Decision |
|---|---|
| D1 | Compute edges, subjects and findings on read. Copying them into tables needs a new decision |
| D2 | Configured runtime identity is its own edge type; paths through it are `DECLARED_EXPOSURE`, never standing authority; V1 has no agent standing-authority path |
| D3 | `NOT_CURRENT` never means access is absent (I8) |
| D4 | Keep runtime identity declarations out of the asset inventory; agent admins only |
| D5 | Federated links are created by the signed-in person, by exact match on a configured claim. *Condition: the contract in 6.3; verified at G2* |
| D6 | Governance analysts manage declared links under a two-person rule |
| D7 | Add the `identity-center-directory-v1` collection scope |
| D8 | An assigned agent reviewer can revoke that delegation or suspend that agent. *Condition: the limits in 12.2; verified at G5* |
| D9 | The owner summary shows `UNKNOWN` instead of a possibly understated severity |
| D10 | Label no timeline source `HASH_VERIFIABLE` |
| D11 | Separation-of-duties bypass in development only |
| D12 | UG order, with the buyer decision at G1 (waived 2026-12-22) |
| D13 | Provisional targets: 300 ms p95, the benchmark scale, a 168-hour AI inventory window, and the fan-out caps. *Condition: measured as defined at G1 before they become acceptance criteria* |
| D14 | `ACCOUNTABLE_OWNER` and `STATEMENT_MATCH` are `RELATIONSHIP`; v4's `ACCESSES` is `REFERENCES_RESOURCE` |
| D15 | Governance ships behind `ENABLE_UNIFIED_GOVERNANCE`, default off |

## 19. Deferred

- Verified runtime identity (`AUTHENTICATES_AS`, `HOSTED_AS`), agent standing authority (T1) and `ACTS_AS`, until trusted infrastructure or session evidence exists.
- Effective AWS authorization, until the missing policy layers are evaluated.
- AI-generated cross-domain explanations, until the Release 2 evaluation gates pass.
- Finding suppression, first-seen dates and scheduled evaluation.
- Resource Explorer.
- Links between permission sets and the `AWSReservedSSO` roles they create.

## 20. Response to the external review of v4

The review was written against v4. Each point is listed with what v5.1 does.

| Point | Outcome | Where |
|---|---|---|
| 1. A declared identity could become standing authority | Adopted. Configured identity is a separate edge type and path kind; V1 returns declared exposure only. This goes further than v5's `assurance` flag, which still let a declared path read as `CURRENT` standing authority | 7.1, 9.3, I9, D2 |
| 1. The owner summary reused the T1 result | Adopted. `declared_identity_exposure` is computed from E1 | 13.1 |
| 2A. `ACCOUNTABLE_OWNER` is not authorization | Adopted | 8, D14 |
| 2B. `STATEMENT_MATCH` is not a grant | Adopted. Only `Allow` statements are hops, as before; `Deny` stays a limitation | 8, 8.2 |
| 2C. `ACCESSES` overstates inventory | Adopted in the graph only; the inventory relation is not renamed | 8 |
| 3. Correlation may not identify one invocation | Already true in the code: the decision hash covers the unique `request_id`. Explained, and tests added | 7.5, UG3 |
| 4. Match `iss` with `ExternalIds.Issuer` | Not adopted. They are usually different strings, so v5's explicit issuer-to-claim map stays. Its ambiguity rules are adopted | 6.3 |
| 5. Findings lack a freshness lifecycle | Already covered: findings are computed on read, so time-driven changes need no write. Evaluation model stated, and a clock test added | 10, UG4 |
| 6. No authority for owner inactivity | Partly adopted. The source is Identity Center `UserStatus`, renamed `OWNER_IDENTITY_DISABLED` because it shows a disabled account, not ended employment | 10 |
| 7A. Several groups at once | Adopted | 12.3, 13 |
| 7B. Where account scope comes from | Already exists: the OIDC account-scope claim. Stated | 13 |
| 7C. Owner matched by identity bridge | Owners are matched by `sub`, as today. Stated | 13 |
| 7D. Owner severity rules | Adopted, including the owner's account scope | 13.1 |
| 8. `IDC_ASSIGNMENT`, statement nodes, `relationship_key` | Adopted | 7.3, 8 |
| 9. Projection failure, recovery, backfill, concurrency | Not applicable: v5 projects nothing, so there is no old result to serve | 14.1 |
| 9. Rollout, limits, indexes, caching, observability, availability | Adopted | 14.1, D15 |
| P2. HMAC key versioning and scope | Adopted | 7.4 |
| "Make v4.1, keep the v4 phases and tables" | Not adopted. v5 already replaces v4's tables with reads of existing sources; the review's points fit v5 without restoring them | 2 |

## 21. Approval conditions and owner notes on v5.1

| Note | Where it now lives |
|---|---|
| D5: issuer, claim uniqueness, identity store binding, replay, claim change, self only | 6.3 contract table |
| D6: a proposer cannot confirm through other groups | 6.4 |
| D8: assignment-scoped, one delegation or principal, no cascade, exclusions over groups, native events | 12.2, UG5 tests |
| D13: what 300 ms measures, dataset, truncation | G1, 14.1. The 168-hour window is a maximum age, not a collection interval (5.3) |
| D15: disabled mode adds no route, screen, job or permission | 14.1 rollout row, UG1 test |
| E1 is the G1 demo, showing provenance and uncertainty | G1 buyer decision |
| Absent standing authority is an explicit state | 9.3 |
| `OWNER_IDENTITY_DISABLED` stays narrow | 10, UG6 test |
| Read-time computation still needs a consistency boundary | 9.4 |
| The buyer question, stated so it can be answered | G1 |
