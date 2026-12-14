# AI identity and runtime governance roadmap

Separate initiative. [IAM governance roadmap](roadmap.md) keeps Release 1/2 commitments; nothing here changes those gates or authorizes work in them. [AI governance](ai-governance.md) covers how *this application* uses an AI provider. This roadmap covers a different boundary: how an *organization's* agents use identities, models, MCP servers, tools and data.

Status (2026-12-13): M0 done (`main` merged at `5d14930`, CI green). M1 storage layer committed (`344ed64`): `common/ai_assets/`, migration `0016`. M2 MCP discovery committed (`0eef50a`). M3 Blueprints committed (`7759aae`): `common/blueprints/`, migration `0017`, API routes and the `/blueprints` workspace. M4 agent identity committed (`e5ac838`). M5 delegation, M6 runtime policy and MCP gateway, and M7 telemetry committed (`29c4543`): `common/agent_identity/delegation.py`, `common/agent_runtime/`, migrations `0019`–`0021`, API routes and agent page sections. Follow-up fixes (`b046019`) added tool attestations (migration `0022`). Tests pass on SQLite and PostgreSQL 17. M8–M9 not started.

## Starting point

Reuse, do not rebuild: canonical hashing (`common/evidence.py`), immutable collection receipts, source-scoped publication and invalidation (`common/evidence_manifest.py`, `common/snapshot_history.py`, migrations `0012`–`0014`), account authorization (`common/auth.py`), additive provenance pattern (`0015`), and Floci fault/benchmark tooling. What is missing is AI-asset and runtime-action evidence with its own contract.

Non-goals: conversational/model-backed Q&A (the deterministic review Q&A stays as is), LLM-generated authorization decisions, a secrets-management platform, and splitting the existing repository into new top-level packages.

## M0 — branch stabilization (P0)

Done 2026-12-13: pending work committed (`fa40e45`), PR #1 merge from `main` (tree identical to `9b0adf1`) merged into `upgrade` (`5d14930`), pushed, CI green.

## Tracks and milestones

Track A (existing IAM release gates in `roadmap.md`) continues independently. Tracks B and C are this initiative.

| Milestone | Track | Scope | Priority |
| --- | --- | --- | --- |
| M1 | B | AI asset inventory and relationships | P0 |
| M2 | B | MCP discovery and tool classification | P0 |
| M3 | B | AI Blueprint registry and approval | P0 |
| M4 | B | Agent identity and ownership | P1 |
| M5 | B | Delegation and scoped credentials | P1 |
| M6 | C | Runtime PDP and MCP gateway (PEP) | P1 |
| M7 | C | Action telemetry and audit | P1 |
| M8 | C | Drift detection | P2 |
| M9 | C | AI usage/cost attribution | P3 |

The initiative is not meaningful until M1, M3 and M6 are done: asset inventory, versioned Blueprints, and runtime tool authorization with demonstrated enforcement.

## Module boundaries

| Module | Responsibility |
| --- | --- |
| `common/evidence.py` | Shared canonicalization; unchanged contract |
| `common/evidence_manifest.py`, `common/repo.py`, `common/workspaces.py` | Existing IAM only; no AI-asset persistence added here |
| `common/ai/` | Existing advisory AI; shares no authority or jobs with runtime enforcement |
| `common/ai_assets/` | Inventory, discovery, relationships, asset risk; own repository module |
| `common/blueprints/` | Design-governance objects and approval |
| `common/agent_identity/` | Agent principals, ownership, delegation, scoped credentials |
| `common/agent_runtime/` | Deterministic PDP (`policy.py`), MCP gateway and execution telemetry (`gateway.py`); drift not built |

Runtime authorization never runs through the `REVIEW_EXPLANATION` job system.

## Milestone contracts

**M1 inventory.** Asset kinds: agent, model, MCP server, tool, resource, human owner. Tables: `ai_assets`, `ai_asset_relationships`, `ai_asset_owners`, `ai_asset_observations`, `ai_asset_sources`. Exit: register each kind; every agent has an owner; tool-to-agent relationships; discovery source and observation time recorded; added/removed/modified detected; history preserved; account isolation tested.

M1 as built: a registered source (`MANUAL`, `MCP`, `CONFIG`) reports its **complete** asset set per observation. Asset kinds are `AGENT`, `MODEL`, `MCP_SERVER`, `TOOL`, `RESOURCE`; human owners are `USER`/`TEAM` rows on an asset, and an agent without one is rejected. Relations are typed by endpoint: `USES_MODEL`, `USES_TOOL`, `CONNECTS_TO` (agent →), `PROVIDES_TOOL` (MCP server → tool), `ACCESSES` (tool → resource). `asset_id = stable_id(account, kind, external_id)`, so the same external id in two accounts is two assets; owners are part of `content_sha256`, so an ownership change is a modification. Observations per source must be strictly newer (the source row's `last_observed_at` update orders and serializes them); an identical resend is idempotent, a different report at the same time is refused. Observation rows are immutable on both databases. `diff_observation` compares against the same source's previous observation. Later milestones added a current view across sources (`current_assets`, `GET /ai-assets`) and approval invalidation through Blueprint pins (M3).

**M2 MCP discovery.** Controlled client connects to a configured server, lists tools, records server/tool identity, canonical input-schema hash, and a deterministic capability class (read, write, external communication, destructive) with risk. Tool names and descriptions are untrusted metadata, never instructions. A schema change creates a new observation and invalidates every approval bound to the old hash.

M2 as built: stdlib Streamable HTTP client (`initialize`, `notifications/initialized`, paginated `tools/list`; JSON or SSE replies; session header kept). Untrusted-server limits: 5 MiB per response, 1000 tools, 50 pages, 10 s timeout, unique non-empty tool names, object input schemas, redirects refused (a redirect could carry the bearer token elsewhere), `https` required. Destinations (discovery and gateway): the host must be in `MCP_ALLOWED_HOSTS` (exact or `*.domain`), the URL may not carry userinfo or credential-like query parameters, and every DNS answer must be a public address (no private, loopback, link-local such as cloud metadata, multicast or reserved). The address is resolved once per operation and every request connects to it, with TLS still verifying the host name, so a DNS change cannot move an operation or its bearer token. `MCP_ALLOW_PRIVATE_NETWORK=true` (local development only) lifts the address check and allows `http` to localhost. A repeated or invalid (non-string, over 1024 characters) `nextCursor` fails discovery at once. Each discovery is one M1 observation from source `MCP/<server name>`: one `MCP_SERVER` asset and one `TOOL` asset per tool (`<server>/<tool>`) linked by `PROVIDES_TOOL`, with description, annotations, input and output schema with their hashes, a versioned `contract_sha256` (`mcp-tool-contract-v1`: name, description, input schema, output schema, annotations) and classification stored as attributes. Classification (`mcp-tool-class-v1`) uses only name verbs; highest risk wins: `READ` low, `WRITE` medium, `EXECUTION`/`EXTERNAL_COMMUNICATION`/unknown high, `DESTRUCTIVE` critical. Descriptions are never read for classification, and annotations can only escalate (`destructiveHint: true`), never lower. `contract_changes` lists tools whose contract changed since the previous observation and which fields changed; Blueprint pins cover the whole tool, so any such change stops them matching. Not yet: stdio transport, OAuth flows, a scheduler, or linking discovered tools to agents (`USES_TOOL` needs agent configuration, M4).

**M3 Blueprints.** A Blueprint binds owner, agent, approved models, MCP servers, tools (by exact asset version and schema hash, not name), resource boundaries, permission rules, restrictions, approval, and content hash. Lifecycle: draft → validate → submit → approve/reject → publish immutable version → compare → deprecate → revoke.

M3 as built: content is `agent`, `models`, `mcp_servers`, `tools`, `resources`; every entry pins `asset_id` + `content_sha256` from the inventory (a tool's hash covers its schema and description). Each tool has a mode, `ALLOW` or `REQUIRE_APPROVAL`, and resources limited to the Blueprint's own. Submit and approve both check the pins against the current inventory (the latest observation of every source in the account): each asset exists, has the right kind, and every current sighting matches the pinned hash. Each tool must be provided by a pinned MCP server, and `ALLOW` is only permitted for tools classified low or medium risk *and* attested by a person: name-based classification is a suggestion, so a Blueprint approver records a `READ` or `WRITE` attestation with evidence (`POST /ai-assets/{id}/attestations`, table `ai_tool_attestations`, migration `0022`) bound to the tool's exact content hash, with the suggested capability and classification version. A changed tool needs a new attestation. Approval publishes the version and supersedes the previous published one; the approver must not have created, edited or submitted that version. One open (draft/submitted) and one published version per Blueprint (partial unique indexes). Content is frozen after submit, rejected/revoked versions are final, versions are never deleted, and events are append-only with a per-Blueprint sequence (database triggers on both engines). `check_effective` re-validates the published version, so a changed tool stops it matching without any write; a new reviewed version must re-pin it. Tools may carry per-parameter rules (`{"<arg>": {"enum": [...]}}` or `{"pattern": "<full-match RE2 regex>"}`, at most 200 characters; RE2 runs in linear time and rejects backreferences and lookarounds, and arguments over 4096 characters never match); every constrained argument must exist in the tool's pinned input schema, and `parameter_violations` gives M6 the check for a call's arguments (a constrained argument must be present, and enum matches are type-exact). Racing approvals of the same version publish exactly once (tested on both engines). API and UI: new `blueprint_author` and `blueprint_approver` roles (see [frontend/API contract](frontend-api-contract.md)); the `/blueprints` workspace builds a draft from the current inventory and offers only `REQUIRE_APPROVAL` for high-risk tools. Parameter rules are enforced at call time by the M6 gateway.

**M4–M5 identity and delegation.** Chain: authenticated human → agent owner → agent principal → delegation grant → approved tool permissions. An agent never inherits its owner's full access. Unique principal IDs, delegation policies, short-lived scoped tokens from a dedicated signing key, expiry, revocation, delegation audit events, cross-agent isolation.

M4 as built: one principal (`agt_<random>`) per inventory `AGENT` per account; ids are never reused, and a partial unique index allows one live (not decommissioned) principal per agent. An `agent_admin` registers it for an owner, who must be a `USER` owner of that agent in the current inventory. The principal stays `PENDING` until that owner accepts while signed in; whoever proposed an owner cannot accept, so no single admin can create an agent they control. Transfers work the same way: the current owner stays accountable until the new one accepts. Lifecycle: `PENDING` → `ACTIVE` ↔ `SUSPENDED` → `DECOMMISSIONED` (final), each change an append-only event with actor and reason. A principal carries no permissions, so an agent never inherits its owner's access. It is *effective* only while `ACTIVE`, its agent is in the current inventory and its owner is still listed there, so an inventory change stops it without any write. Identity columns are immutable and rows are never deleted (triggers on both engines); racing registrations create one principal. Delegation, credentials and the Blueprint binding follow in M5/M6. `GET /me` reports `agent_ownerships` (agents the person owns or may accept, in scope), so the `/agents` workspace is shown to agent readers and owners only, and someone with no role but an agent lands there after sign-in.

M5 as built: only the principal's current owner can delegate, and only tools of the one effective published Blueprint version for that agent, for at most 30 days. Delegation terms are immutable, a revoked delegation is final, and every grant, revocation and credential is an append-only event. Credentials are HS256 tokens signed with `AGENT_CREDENTIAL_SIGNING_KEY` (used for nothing else), lasting 1–60 minutes and never past the delegation; only their id is stored, so the owner or an agent admin can revoke one at once. A token names the principal, delegation and account and carries no permissions. Without the key, issuing returns `503`.

M6 as built: agents speak MCP Streamable HTTP to `POST /agent-gateway/mcp/{server}` with a credential. `initialize` opens an execution (its id is the `Mcp-Session-Id`; `X-Parent-Execution-Id` records a calling execution as *claimed* by the agent, unverified), and `tools/list` shows only the delegated tools of that server. Every `tools/call` is decided from current state: principal effective, delegation active and unexpired and granted by the current owner, the delegated Blueprint version still the published and effective one (so a re-pinned version or changed tool schema denies), server and tool in the Blueprint and the tool delegated and provided by that server, arguments at most 64 KiB and within the parameter rules. The decision (with reasons and an evidence hash) is stored before anything is forwarded, keyed by execution and JSON-RPC id, so a request id is never decided twice and an unstored decision authorizes nothing. `REQUIRE_APPROVAL` tools open an approval for the exact delegation, server, tool and arguments; the approval shows the server and tool name; the current owner approves or denies it in the app, and an approval authorizes one call. An agent may have at most 20 calls waiting, after which further new calls are denied (racing calls use it once, tested on both engines). Allowed calls are forwarded with a gateway-held upstream token (`MCP_GATEWAY_UPSTREAM_TOKENS`), never the agent's credential. At most 8 upstream calls run at once per API process (more get `Gateway is busy`), so a hung tool server cannot hold every API worker; any forwarding failure is recorded. Gateway requests need `Content-Length` and are limited to 1 MiB, checked before the body is read. Deployment: in the shipped `docker-compose.yml` the API has no published port, so agents must run on the compose network or reach the API through a reverse proxy that exposes only `/agent-gateway/` (with its own body-size limit). Not yet: network isolation so the gateway is the only path to protected servers is a deployment control (keep upstream tokens only in the gateway and firewall the servers); resource scope at call time (a Blueprint's resources are not mapped to arguments); checking arguments against the tool's full input schema; approval expiry.

M7 as built: `agent_executions`, `agent_policy_decisions` and `agent_tool_invocations` are append-only (triggers on both engines). A decision records agent, owner, delegation, credential id, execution, Blueprint version, server, tool and its pinned schema hash, argument hash (arguments themselves are kept only on approval requests), decision, reasons and evidence hash; the invocation records outcome (`SUCCEEDED`, `TOOL_ERROR`, `UPSTREAM_UNAVAILABLE`), response hash and latency. `GET /agents/{id}/activity` joins them with the parent execution and re-verifies each evidence hash; the agent page shows delegations, approvals and activity. Not yet: a separate `agent_execution_events` stream and exporting runtime evidence with audit packages.

**M6 enforcement.** Gateway (PEP) intercepts tool calls; PDP decides `ALLOW`, `DENY` or `REQUIRE_APPROVAL` from agent identity, owner, delegation, Blueprint version, MCP server, tool, schema hash, parameters, resource scope and execution context. A decision is bound to one execution request and cannot be replayed. Human approval is bound to the exact action and parameters; any parameter change invalidates it. The gateway must be the only network path to protected servers: tests prove direct access is blocked, not only that the gateway denies.

**M7–M9 telemetry, drift, cost.** Tables: `agent_executions`, `agent_tool_invocations`, `agent_policy_decisions`, `agent_execution_events`, `agent_drift_findings`. Record agent, owner, execution and parent execution IDs, Blueprint version, tool and schema version, decision, outcome, time and evidence hash. Drift findings: unapproved tool, model substitution, unexpected MCP server, changed schema, expired delegation, policy violation, repeated denials. Runtime events have their own schema and lifecycle; audit reconstruction may inform but not share it.

## Test environment and release gate

Synthetic MCP fixture: one agent, two MCP servers, five tools, two owners, three Blueprint versions, plus deliberate unauthorized calls. Run under Floci fault tooling.

| Scenario | Expected |
| --- | --- |
| Approved agent, approved tool | Allow |
| Unregistered tool | Deny |
| Tool schema changed | Require reapproval |
| Expired delegation | Deny |
| Another agent's credential | Deny |
| Revoked Blueprint | Deny |
| Parameters differ from approved action | Re-evaluate; deny if not covered |
| Gateway unavailable | Fail closed |
| Duplicate invocation | Rejected as replay |
| Audit persistence fails | No recorded successful authorization |
| Direct call to protected MCP server | Unreachable |

Also: property-based tests for PDP evaluation; concurrency tests for credential revocation and Blueprint changes racing in-flight calls. The change discipline at the end of [roadmap.md](roadmap.md) (immutable migrations, SQLite/PostgreSQL parity, route/BFF/OpenAPI checks, separate local/CI/staging evidence at one revision) applies unchanged.
