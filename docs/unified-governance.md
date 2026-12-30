# Unified governance

Built, and off unless `ENABLE_UNIFIED_GOVERNANCE=true`. [Section 15](#15-open-checks-and-measurements) lists what has not been checked. Code comments and applied migrations cite these section numbers, so do not renumber them.

## 1. Purpose

It connects the two halves of the platform, so one reviewer can answer:

1. Who is accountable for an agent?
2. Which tools can it use, and which MCP servers provide them?
3. Which AWS identities do those servers use, and what do those identities' policies grant?
4. How current and trustworthy is each piece of evidence?
5. Has an authorized, independent person certified it?

It is a read model computed from existing records on each request. It does not decide authorization, replace the IAM or agent systems, or evaluate effective AWS access.

## 2. Terms

| Term | Meaning |
|---|---|
| Edge, or hop | One relationship, such as "this person owns this agent", with the exact row that supports it |
| Path | A chain of edges from a person or agent to a policy statement |
| Declared exposure | A path that rests on configuration somebody typed in. It shows what the agent could reach if that is true |
| Standing authority | A path whose every hop is established by evidence or by a link that two people confirmed. Agents never have one today, because nothing verifies which AWS identity a server really uses |
| PDP | The code in the MCP gateway that decides each tool call |

Milestone names in code comments: UG1 agent paths, UG2 identity links and human paths, UG3 gateway configuration, UG4 findings, UG5 certification, UG6 screens and roles.

## 3. Invariants

| ID | Invariant |
|---|---|
| I1 | The read model never writes to domain tables and never takes part in runtime authorization. |
| I2 | Every edge carries claim type, provenance, interpretation and a derived status. |
| I3 | Identities are never merged by inference. Every link has named evidence and can be revoked. |
| I4 | Every edge names the exact source row it came from. |
| I5 | Everything works with AI features disabled. |
| I6 | Account scope and role checks run before any record, count, aggregate or export is produced. |
| I7 | Relationships are not transitive. `CONFIGURED_TO_AUTHENTICATE_AS`, `HOSTED_AS`, `AUTHENTICATES_AS`, `ACTS_AS` and `DELEGATED` mean different things. |
| I8 | `NOT_CURRENT` means the evidence does not support a current claim. It never means the access is absent, and the gateway may still allow the call. |
| I9 | A server identity that somebody declared is never standing authority. The only declared hop allowed in standing authority is an identity link confirmed by two people (section 9.3). |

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
| `ai_asset_observations`, `ai_assets`, `ai_asset_relationships` | Immutable, complete per source; the latest per source is current | Counts as stale after `AI_INVENTORY_MAX_AGE_HOURS` |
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
| `source` | Table, primary key, snapshot/observation/event ID, content hash where one exists, `as_of` time, and the row's own `provenance`, `evidence_basis` and `confirmation` |
| `evidence_basis` | How the claim is known: `OBSERVED`, `DECLARED`, `VERIFIED` or `UNKNOWN` (section 14) |
| `confirmation` | Declared rows only: `ONE_PERSON`, `TWO_PEOPLE` (one proposed it, another confirmed it) or `CONFIGURATION` (set in the gateway) |

`DEFINITE` on a `DECLARED` edge means the declaration exists. It does not mean the declaration is true. That is why declared runtime identity has its own edge type (section 7.1) and its own path kind (section 9.3).

The adapter that reads a row says how it is known. The table does not decide it: `ai_assets` holds what discovery found (`COLLECTED`) and what a person typed in (`DECLARED`). A source without a known provenance fails instead of being shown as observed. Paths and findings carry the weakest basis of their evidence as `evidence_basis`, and the count of each as `evidence_summary`. Status, interpretation, provenance and confirmation stay separate fields.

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
| `freshness_window_elapsed` | IAM and Identity Center | Older than `MAX_DISCOVERY_AGE_HOURS` (default 24, maximum 168) |
| `freshness_window_elapsed` | AI inventory | Older than `AI_INVENTORY_MAX_AGE_HOURS` (default 168). This is a maximum age, not a collection schedule |

The IAM rule must agree with `repo.eligible_published_snapshot`, so a snapshot cannot be current here and ineligible for a campaign. Paths therefore read `STALE` while a new scan is running.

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

A subject is a reference built from an immutable native ID.

| Type | Native ID |
|---|---|
| `HUMAN` | OIDC issuer and `sub` |
| `IAM_USER`, `IAM_ROLE` | Account and AWS unique ID (already stored as `principal_id`) |
| `IDC_USER`, `IDC_GROUP` | Existing `stable_id(instance_arn, kind, principal_id)` |
| `AGENT_PRINCIPAL` | `principal_id` |

ARNs, emails and names are display aliases taken from observations. A role recreated under the same ARN has a new unique ID, so it is a different subject.

`owner_sub` is stored without an issuer, so it is read under the configured `OIDC_ISSUER`. Changing the issuer needs a planned migration of ownership records and links.

An IAM user with no policies has no grant observation, so it cannot be resolved from pinned evidence. It reports `UNKNOWN / no_pinned_observation`.

### 6.2 Identity Center directory

The scope `identity-center-directory-v1` is separate from account assignments, so a directory permission failure cannot block campaigns. For each user or group assigned in the account it records the group's members and each user's `ExternalIds` and `UserStatus`. The rows are immutable and belong to one snapshot, and the receipt keeps a digest of them.

### 6.3 Federated links (not built)

Every link is declared today. A person creating their own link by matching a token claim to Identity Center's `ExternalIds` is deferred until a real Identity Center and provider can show which claim is immutable and unique. If it is built:

- An operator maps each `ExternalIds` issuer to one token claim. The token's `iss` is usually a different string, so it is not compared.
- `email`, `preferred_username`, `upn`, `name` and `unique_name` are refused, because they can be reassigned.
- Only an exact, unique match on a current directory publication links, and only for the signed-in person.
- A changed claim, or a withdrawn external ID, ends the link.

### 6.4 Declared links

| Action | Who |
|---|---|
| Propose | Governance analyst |
| Confirm | A different governance analyst |
| Revoke | Governance analyst; the linked person only before it is confirmed |
| Dispute | Governance analyst, or the linked person |
| Resolve a dispute | A governance analyst who did not raise it |

Neither the proposer nor the confirmer may be the linked person. People are compared by `sub`, so holding several groups never makes one person count as two. An unconfirmed link produces no edge. Auditors stay read-only.

Tables: `governance_identity_links` (immutable terms) and `governance_identity_link_events` (append-only, per-link sequence). State is derived from the events.

Rules:

- A link's state comes only from its events. A person who leaves the directory keeps the link but loses the hops after it.
- The target must be an exact match in the account's current publication: an IAM user ARN, resolved to its unique ID, or an Identity Store user ID. Names and emails never match.
- One user belongs to at most one person: a second person's link to it cannot be proposed or confirmed while the first stands.
- A disputed proposal cannot be confirmed until the dispute is resolved. Resolving keeps the link; to reject it, revoke it. Revocation is final, and the person can be linked again with a new link.
- The linked person can withdraw an unconfirmed link but cannot revoke a confirmed one, only dispute it. A confirmed link stops them from deciding IAM reviews of their own access, including access through an Identity Center group in a published directory, and a dispute does not lift that. While the feature is off, links do not count, because nobody could correct one.
- That IAM review rule is domain code (`repo.is_own_access`) that reads the link tables, so IAM reviews do not depend on governance code.
- Links are listed by the account in which the target was found. An Identity Center link still appears in paths in any account, because it is a fact about the person.

## 7. Runtime identity

### 7.1 Relationships

| Relationship | Meaning | Today |
|---|---|---|
| `CONFIGURED_TO_AUTHENTICATE_AS` | Configuration says the server authenticates upstream as this identity | Emitted, `DECLARED` |
| `CONFIGURED_HOSTED_AS` | Configuration says this identity runs the server | Reserved; the API refuses it, because nothing reads it |
| `AUTHENTICATES_AS` | Trusted evidence shows the identity the server actually authenticates as | Reserved, `VERIFIED` only |
| `HOSTED_AS` | Trusted evidence shows the identity actually running the server | Reserved, `VERIFIED` only |
| `ACTS_AS` | Trusted session evidence shows the identity used for one operation | Reserved |

None implies another.

### 7.2 Why declarations have their own table

Attributes of an MCP server in the inventory are part of its content hash, and every Blueprint pins that hash. Storing a declared identity there would make every Blueprint that uses the server stop working.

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

- `MCP_GATEWAY_UPSTREAM_IDENTITIES` has the same shape as the token map: `{account_id: {https_url: identity}}`. A key that is not in the token map stops startup. A missing identity is allowed and reads as `UNKNOWN`.
- `credential_ref = HMAC-SHA256(GOVERNANCE_CREDENTIAL_REF_KEY, token)`. The raw token is never stored. Without the key the reference is null and the hop is `UNKNOWN`.
- `credential_ref_key_id` comes from `GOVERNANCE_CREDENTIAL_REF_KEY_ID` and is stored with each reference. References are compared only within one key ID, so rotating the key does not look like a shared credential or hide one. To rotate, deploy the new key and ID together; the next startup records every upstream again under the new ID.
- A shared-credential finding across accounts is shown only to a caller who may see every account involved.
- `GOVERNANCE_DEPLOYMENT_ID` is required in staging and production when upstream tokens are set.

`gateway_upstream_config_events` is append-only, with `UNIQUE(deployment_id, account_id, upstream_url, seq)` and event `CONFIGURED` or `REMOVED`. A worker writes the next `seq` only if the fingerprint differs from the last event. Workers of one deployment take turns under a lock, so the later ones read the first one's events and find nothing to write; the unique key backs this up. This also records a change from A to B and back to A.

Failure to write an event is logged and never blocks startup or a gateway call.

Rules:

- Settings are checked before startup completes; the write then runs in the background, once per start. If it fails, the change is recorded at the next start.
- With the flag on, startup also stops if the reference key is under 32 bytes or has no ID, if an identity equals a token, or if an upstream URL carries a secret. The gateway already refuses to call such a URL.
- Outside staging and production a missing deployment ID reads as `local`.
- The hop is `UNKNOWN / identity_not_declared` or `UNKNOWN / credential_ref_not_recorded` when either half is missing.
- Removing an upstream is recorded only by a later start with the same deployment ID. A retired deployment ID keeps its last recorded state.
- These records have no endpoint of their own. Findings read them.

`UPSTREAM_IDENTITY` is the gateway's credential toward the MCP server. It is not the server's identity toward AWS and is never part of an agent path. Its provenance is `DECLARED`, because an operator sets it.

### 7.5 Correlation headers

The gateway sends two values it generated itself on each upstream request:

```
X-Governance-Execution: <execution_id>
X-Governance-Decision: <evidence_sha256>
```

- They are sent whether or not unified governance is on. An agent cannot set or change them.
- Together they identify exactly one call: the decision hash covers the request ID, and a repeated request ID is refused.
- Nothing in this platform reads them back. They let you match an upstream log line to a stored decision.
- The upstream learns the execution ID, which grants nothing without the credential.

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
| `SAME_PERSON` | Human → IAM or Identity Center user | `IDENTITY_LINK` | `DECLARED` | `governance_identity_links` |
| `MEMBER_OF` | Identity Center user → group | `RELATIONSHIP` | `COLLECTED` | Directory publication |
| `IDC_ASSIGNMENT` | Identity Center user or group → account assignment (account + permission set) | `GRANT` | `COLLECTED` | `grant_observations` |
| `UPSTREAM_IDENTITY` | Gateway configuration → service identity | `RELATIONSHIP` | `DECLARED` | `gateway_upstream_config_events` |
| `ACTS_AS` | Execution → identity | `EXERCISE` | `TELEMETRY` | Reserved |

What an agent actually called is not an edge. It is a separate list (section 9.5).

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

**E1: agent declared exposure**, 6 hops.

```
HUMAN ─ACCOUNTABLE_OWNER→ AGENT_PRINCIPAL ─DELEGATED→ TOOL ←PROVIDES_TOOL─ MCP_SERVER
      ─CONFIGURED_TO_AUTHENTICATE_AS→ IAM_ROLE | IAM_USER ─IAM_GRANT→ POLICY_VERSION ─STATEMENT_MATCH→ STATEMENT
```

**E1+trust** (`E1_TRUST` in the API), 7 hops: one `ROLE_TRUST` hop after the runtime identity hop. Only roles in accounts the caller may see are considered.

**T1: agent standing authority** (not built). The same chain with a verified `AUTHENTICATES_AS` in place of the configured hop. It needs a trusted source of runtime identity.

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
| `exercised` | Agent paths only. The number and latest time of the successful calls to the path's tool that this path's delegation allowed, or null (section 9.5). Not in the hash, because using a tool changes no access |
| `truncated` | True if a fan-out cap was reached. A truncated path is never called complete |

An E1 path whose server is declared `NON_AWS` ends there with `terminal: NON_AWS`.

### 9.3 Path kinds

| Kind | Templates | A `CURRENT` result means |
|---|---|---|
| `DECLARED_EXPOSURE` | E1, E1+trust | If the configuration is true, this agent can reach this grant through tools it holds now. It does not show the server really uses the identity |
| `STANDING_AUTHORITY` | T2 | Every hop is established by evidence, or by a confirmed identity link |

A path through a declared server identity is never `STANDING_AUTHORITY` (I9). Screens, findings and certification items always show the kind, in words.

Every agent path response states the standing-authority result explicitly, so its absence is never an empty list:

```json
"standing_authority": {"status": "NOT_AVAILABLE", "reason": "NO_VERIFIED_RUNTIME_IDENTITY_SOURCE"}
```

`NOT_AVAILABLE` means it cannot be evaluated, not that the agent has none. The screens show it beside the path.

T2 counts as standing authority with a declared `SAME_PERSON` link because that link has two-person confirmation and its provenance is shown on the hop. A runtime identity declaration has one author and nothing that can check it.

### 9.4 Consistency boundary

One path or finding request reads its sources at one point:

- The request time is taken once and used for every freshness and expiry check.
- On Postgres, the whole evaluation runs in one `REPEATABLE READ READ ONLY` transaction, so every table is read from the same snapshot even if a scan publishes or a delegation is revoked meanwhile.
- On SQLite, used for development and CI only, the evaluation runs inside one `BEGIN` transaction; its shared lock keeps writers out until the read ends, under the existing 15-second busy timeout.
- Each result reports the snapshot and observation IDs it used, so two reads can be compared.

A source that is unreachable fails the request with 503 (14.1). A source that is reachable but has no current publication gives `UNKNOWN` or `STALE` hops, as in section 5. A change committed after the snapshot appears on the next read.

The boundary does not cover the gateway: a decision the PDP makes during the read is not in the result, and the result never feeds the PDP.

### 9.5 Exercise history

What the agent actually called: decisions and results with their times, IDs and a check of each evidence hash, from `GET /agents/{id}/activity`. It never supports a claim of current authority.

Each agent path repeats the count and last time of successful calls to its tool under its own delegation. The gateway stores the delegation with each decision, so a call never counts for another delegation of the same tool, nor for a renewed one. Failed, denied and unknown-outcome calls are not counted. A call shows that the agent used the tool. It does not show which AWS permissions the server used. The assigned agent reviewer sees these two values with the path, and they are kept with the decision.

The counts come from `agent_tool_exercise`. A database trigger updates it in the transaction that records the call, so the two cannot disagree, and a call cannot be recorded twice. `agent_tool_invocations` stays the evidence.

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
| Cross-domain | Server with a high-severity declared identity; no declared runtime identity; access that an approved certification did not include; upstream credential shared between servers; owner has no identity link; owner's identity link revoked or withdrawn while delegations are live; `OWNER_IDENTITY_DISABLED` |

`OWNER_IDENTITY_DISABLED` means the owner's linked Identity Center user has `UserStatus = DISABLED` in the current, complete directory publication while delegations are live. It says the Identity Center account is disabled, nothing more. Its title and text must not say the owner is inactive, has left, or is no longer accountable, and no certification, finding or summary may infer any of those from it. A missing status, a stale publication or an owner without a link gives no finding and is reported as unknown. The reviewer directory's `active` field is not used, because it answers only for eligible reviewers.

Every producer is evaluated on read against the request time, from current publications and live domain state. So an expired delegation or stale scan appears or clears on the next read. Tool attestations do not expire.

`governance_finding_acknowledgements` is append-only: finding key, evidence hash, actor, note, time. An acknowledgement stops applying when the evidence hash changes. Findings cannot be suppressed and have no first-seen date.

Rules:

- A finding about an MCP server counts the agents with a live delegation for one of its tools and names the first five. `GET /governance/findings/{key}/agents` pages through all of them. For each agent it keeps three things apart: whether the gateway would allow a call now, whether a call ever succeeded, and whether an approval covers the access.
- **Certifying agents never settles who a server is.** `SERVER_HIGH_SEVERITY_IDENTITY` and `SERVER_IDENTITY_UNKNOWN` show one step per role: establish the identity first, then certify. The first finding ends when the declared identity holds no high or critical grant or another identity is declared; the second ends when a usable identity is declared. Nothing can verify an identity yet, so that step always reads "not verified".
- Every finding type names who can act on it and what to do next. An analyst cannot do most of these steps, because the person who finds a problem should not also decide it.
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
- Findings apply the PDP's own per-agent rules to rows read for the whole account at once, so the number of queries does not grow with agents or owners. It grows by four per MCP server. See [section 15](#15-open-checks-and-measurements) for timings.

## 11. Activity timeline

A read-time union that keeps each source's own event ID, order and timestamp. It states no global order.

| Integrity | Sources |
|---|---|
| `APPEND_ONLY` | `review_decision_events`, `review_workflow_events`, `campaign_reviewer_events`, `remediation_approval_events`, `remediation_action_events`, `remediation_reconciliation_events`, `remediation_approval_declines`, `blueprint_events`, `agent_principal_events`, `agent_delegation_events`, `agent_executions`, `agent_policy_decisions`, `agent_tool_invocations`, `ai_tool_attestations`, `evidence_invalidations`, and the governance event tables |
| `LOG` | `audit_logs` |

- `APPEND_ONLY` means database triggers block updates and deletes. A database owner can still bypass them.
- `agent_policy_decisions` also returns `self_hash_valid`. The hash sits in the row it covers, so it detects accidental change, not a deliberate rewrite.
- `HASH_VERIFIABLE` is reserved for evidence whose hash is held elsewhere, such as grant observations against their collection receipt, or an export against its manifest. No timeline source qualifies.
- `agent_execution_handoffs` is left out because expired rows are deleted. `agent_executions.verified_parent_execution_id` is the lasting record.

## 12. Certification

Agent certification has its own records. `access_reviews` keeps its own workflow.

### 12.1 Records

- `agent_certification_items`: type (`AGENT_OWNERSHIP` or `AGENT_DELEGATION`), target, batch, due date, and the path's `path_sha256` and kind when created. Never changed.
- `agent_certification_events`: append-only. A decision keeps the whole access path the reviewer saw, about 0.6 MB for a typical agent at the scale in section 15, and at most 200 paths. Assignments and the decision share one numbered order per item, so a reassignment and a decision cannot both win.
- A read-only union with `access_reviews`, done in a query rather than a database view, serves the queue.

Campaign admins create batches and assign reviewers. They cannot decide.

The reviewer directory checks agent reviewers against `AGENT_REVIEWER_GROUP`.

### 12.2 Decisions

| Decision | Effect |
|---|---|
| Approve | Recorded only |
| Reject a delegation | `delegation.revoke` |
| Reject ownership | `registry.suspend`, which an agent admin can reverse |

The decision and its effect commit in one transaction. If the delegation was already revoked, that is recorded as the outcome.

Otherwise only the owner or an agent admin can revoke, and only an agent admin can suspend. The project owner accepted this extra reviewer power on 2026-12-24, with these limits:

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

### 12.6 Batches, queue and export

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

## 13. Authorization

This feature adds two groups: `GOVERNANCE_ANALYST_GROUP` and `AGENT_REVIEWER_GROUP`. An unset group matches nobody.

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
| Any signed-in person | See or dispute links to themselves, and withdraw one nobody confirmed |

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

More rules:

- **An identity outside the owner's accounts looks undeclared.** Naming the reason would tell the owner that something exists there.
- **Analysts can read agents** while the feature is on, so they can choose one to trace. They cannot change one.
- **People act on links to themselves whatever their account scope**, because the link is about them.
- **A signed-in person without a role lands on their own identity links** instead of access denied, while the feature is on.
- **Agent admins declare server identities on their own screen.** It lists what is declared and never says whether the ARN resolved. A declaration that points outside the admin's accounts is shown as existing, without its target, so nobody replaces it by accident.

## 14. API and interface

[API and roles](frontend-api-contract.md#unified-governance) lists the routes. The screens are Access paths, Risk center, Identity explorer, Server identities, Certification and Evidence freshness; activity is part of the Audit workspace.

Screens show declared exposure and standing authority separately, label every path with its kind, and say for `NOT_CURRENT` that access may still exist.

Every step also says how it is known. This is separate from its status: an observed step can be stale. The API decides the label (section 5.1) and the screens only show it.

| Label | Shown when | It does not mean |
|---|---|---|
| Observed | Provenance is `COLLECTED`, `RUNTIME` or `ASSESSED`: read from AWS, the AI inventory or this system's records | The access is effective |
| Declared | Provenance is `DECLARED`: a person entered it. The screen says who stands behind it | It is true |
| Verified | Provenance is `VERIFIED`. Nothing produces this today | |
| Exercised | Added to the tool step when `exercised` is not null. Never a basis by itself | AWS access was used, or still exists |
| Unknown | Status is `UNKNOWN`, or the policy is `UNANALYZABLE` | There is no access |

A finding takes the weakest label of its evidence: unknown, then declared, then observed.

### 14.1 Operations

| Area | Rule |
|---|---|
| Rollout | `ENABLE_UNIFIED_GOVERNANCE`, default off. When off: every governance route returns the same 404 as an unknown path, before authentication; the startup recorder does nothing; the screens are hidden; and the two groups grant nothing. Routes stay in the OpenAPI schema so generated types do not depend on the flag |
| Failure | A governance read that fails returns 503 for that request. Nothing is served from an older result, because nothing is stored |
| Limits | Path length is fixed. At most 500 candidates per hop, 200 paths per response. When a cap is hit, each returned path is still complete, but the response sets `truncated: true` and `complete: false`, findings from it carry completeness `PARTIAL`, and the owner summary treats it as incomplete (13.1) |
| Caching | None. Adding one needs invalidation on publication, inventory observation, link event and declaration |
| Observability | Log each path query's template, duration, hop counts and truncation, never the path itself |
| Enforcement | The gateway, IAM review and remediation keep working when governance code fails; a test proves it. The agent packages may not import `common/governance` |

## 15. Open checks and measurements

Everything is tested on SQLite, PostgreSQL and Floci, and in CI. These checks are still open:

- **Identity Center.** Directory collection has never run against a real instance. Floci returns neither `ExternalIds` nor `UserStatus`, so tests use fake replies for them. Real permissions and paging are untested.
- **Findings by hand.** Tests trace one finding of each of the 17 types to its source rows. A person has not. `python -m tests.governance_demo` has one of each in account 222222222222.
- **Accessibility.** Checked with Axe only, not with a screen reader.
- **Demand.** Nobody has been asked whether declared exposure is useful without verified identity. The project owner waived that check on 2026-12-22 because this is a project, not a product for sale. The waiver is not evidence of demand.

**Known limits**

- Approvals from before migration `0033` have no stored path.
- Relations between servers and tools that a person typed in are declared since migration `0034`, and observed before. That changes the hash of their paths, so an open certification of one asks the reviewer to confirm the change.
- Someone could declare a server's identity and later become the owner of an agent that uses it. No finding flags that.

**Measured times.** The data set has 200 agents with 20 tools each, 50 servers and 10,000 grants, on a 16-thread AMD laptop with PostgreSQL 17 in Docker and one client at a time.

| Request | Time | Date |
|---|---|---|
| Agent path (`E1`), 1,000 requests | p50 147 ms, p95 187 ms, p99 203 ms | 2026-12-22 |
| Agent path after identity links were added, 200 requests | p95 210 ms | 2026-12-22 |
| Agent path after calls were counted per delegation, 200 requests | p50 125 ms, p95 170 ms | 2026-12-30 |
| Findings list | About 1.1 s | 2026-12-23 |
| Findings list when all 200 agents have an approval | About 1.9 s | 2026-12-28 |
| One decision; a 200-row queue | About 0.2 s each | 2026-12-25 |
| Activity | About 0.1 s | 2026-12-25 |
| A batch of 200 items | About 2.6 s | 2026-12-25 |

Counting an agent's past calls, median, on 2026-12-30:

| Calls by that agent | Adding up the call history | Reading `agent_tool_exercise` |
|---|---|---|
| 1,000 | 11 ms | 3 ms |
| 10,000 | 132 ms | 2 ms |
| 100,000 | 247 ms | 2 ms |
| 1,000,000 | 1,040 ms | 2 ms |

One page of a server's agents takes about 0.8 s with 400 agents on the server, because the cross-domain findings are worked out first.

The path target is 300 ms p95 and is provisional. Nothing else has a target. `E1_TRUST` and `T2` have not been timed. Network transfer and token checks are not included. Repeat the path measurement with `python -m benchmarks.governance_paths`.

## 16. Settled choices

Reopening one of these needs a new decision by the project owner.

- Edges, paths and findings are computed on read. Only declarations, links, acknowledgements and certifications are stored.
- An agent path is declared exposure and never standing authority.
- `NOT_CURRENT` never means that access is absent.
- Declared identities stay out of the asset inventory, and only agent admins declare them.
- Identity links follow a two-person rule.
- An assigned agent reviewer can revoke that delegation or suspend that agent.
- The owner summary shows `UNKNOWN` rather than a severity that may be too low.
- The feature is off by default, and the separation-of-duties bypass works only in development.

Not built: verified server identities and agent standing authority, effective AWS authorization, federated links, AI-written explanations of findings, scheduled evaluation, and links between permission sets and the `AWSReservedSSO` roles they create.
