# Agent governance

How an organization's AI agents get an identity, tools and permission to call them. For how *this application* uses an AI provider, see [AI explanations and Q&A](ai-governance.md).

Everything here is built except usage and cost tracking. Code comments use the original milestone names:

| Name | Part | Code | Migrations |
| --- | --- | --- | --- |
| M1 | Inventory | `common/ai_assets/` | `0016` |
| M2 | MCP discovery | `common/ai_assets/mcp.py` | |
| M3 | Blueprints and tool attestations | `common/blueprints/` | `0017`, `0022`, `0024` |
| M4 | Agent identity and ownership | `common/agent_identity/registry.py` | `0018` |
| M5 | Delegation and credentials | `common/agent_identity/delegation.py` | `0019`, `0025` |
| M6 | Policy decisions and MCP gateway | `common/agent_runtime/` | `0020`, `0023`, `0024` |
| M7 | Activity records | `common/agent_runtime/policy.py` | `0021`, `0029` |
| M8 | Drift detection | Replaced by the [findings](unified-governance.md#10-findings) in unified governance | |
| M9 | Usage and cost tracking | Not built | |

LLMs never make an authorization decision here, and the gateway shares no jobs or authority with the AI explanation worker.

## Inventory

- Asset kinds are `AGENT`, `MODEL`, `MCP_SERVER`, `TOOL` and `RESOURCE`. Owners are `USER` or `TEAM` rows on an asset. An agent without an owner is rejected.
- Relations: an agent `USES_MODEL`, `USES_TOOL` and `CONNECTS_TO`; an MCP server `PROVIDES_TOOL`; a tool `ACCESSES` a resource.
- A registered source (`MANUAL`, `MCP` or `CONFIG`) reports its **complete** set of assets each time. Observations are immutable, and each must be newer than the last. Resending the same one changes nothing; a different one for the same time is refused.
- An asset's ID comes from its account, kind and external ID, so accounts never share assets. Owners are part of its content hash, so a change of owner counts as a change.

## MCP discovery

`scripts/discover_mcp.py` connects to one server over Streamable HTTP and records its tools. Names, descriptions and annotations are untrusted data, never instructions.

| Area | Rule |
| --- | --- |
| Limits | 5 MiB per response, 1000 tools, 50 pages, 10 s per network wait, 60 s per operation |
| Refused | Redirects, duplicate or empty tool names, input schemas that are not objects, repeated or invalid page cursors |
| Destination | The host must be in `MCP_ALLOWED_HOSTS` (exact, or `*.domain`) and use HTTPS. The URL may not carry credentials. Every DNS answer must be a public address |
| DNS changes | Addresses are resolved and checked once per operation, then reused, so a DNS change cannot redirect the token |
| Local servers | `MCP_ALLOW_PRIVATE_NETWORK=true` with `APP_ENV=development` allows loopback only. Staging and production refuse to start with it |

These destination rules also apply to the gateway.

Classification uses only verbs in the tool's name. The highest risk wins:

| Class | Risk |
| --- | --- |
| `READ` | Low |
| `WRITE` | Medium |
| `EXECUTION`, `EXTERNAL_COMMUNICATION`, unknown | High |
| `DESTRUCTIVE` | Critical |

Annotations can raise the risk but never lower it.

Not supported: stdio servers, OAuth flows, scheduled discovery, and linking discovered tools to agents automatically.

## Blueprints

A Blueprint lists one agent's models, MCP servers, tools and resources. Every entry pins the asset's content hash, so any change to a tool stops the Blueprint matching until a new version is approved.

**Lifecycle.** Draft, submitted, then published or rejected. A published version can be superseded, deprecated or revoked. Content is frozen on submit, versions are never deleted, and a Blueprint has at most one open and one published version.

**Checks on submit and approval:**

- Every pin matches the current inventory, and each tool is provided by a pinned server.
- The gateway can evaluate each tool's input schema.
- The approver did not create, edit or submit that version.

**Modes.** Each tool is `ALLOW` or `REQUIRE_APPROVAL`. `ALLOW` needs both a low or medium risk class and an attestation.

**Attestations.** A Blueprint approver records that a tool really is `READ` or `WRITE`, with evidence, for one exact content hash. If that differs from the suggested class, it is an override: it needs a reason, the Blueprint must pin its `attestation_id`, and the attester cannot approve that Blueprint. A disputed tool cannot be `ALLOW`. A changed tool or classification version needs a new attestation.

**Parameter rules.** A tool's arguments can be limited in three ways:

| Rule | Meaning |
| --- | --- |
| `{"enum": [...]}` | Exact value and type |
| `{"pattern": "..."}` | Full match with an RE2 expression of at most 200 characters. Arguments over 4096 characters never match |
| `{"resource": true}` | Must equal a listed resource's `locator`, or lie under one that ends in `/` |

A constrained argument must exist in the schema and be present in the call. A tool that lists resources must bind at least one argument to them. **A tool that lists none has no resource boundary.** The check covers the text of the argument only, so the server must not follow symbolic links out of it.

## Agent identity

- Each inventory agent has at most one live principal (`agt_…`). IDs are never reused.
- An agent admin registers it for a person who is a `USER` owner of that agent in the inventory. It stays `PENDING` until that person signs in and accepts. Whoever proposed an owner cannot accept, so no admin can create an agent they control alone.
- Transfers work the same way. The current owner stays accountable until the new one accepts.
- Lifecycle: `PENDING` → `ACTIVE` ↔ `SUSPENDED` → `DECOMMISSIONED`, which is final.
- A principal has no permissions of its own. It works only while it is `ACTIVE`, its agent is in the inventory and its owner is still listed there.

## Delegation and credentials

- Only the current owner can delegate, only tools of the agent's published Blueprint, for at most 30 days. Terms cannot be edited and a revoked delegation is final.
- A delegation ends when ownership changes, even if the same owner returns later.
- Credentials are HS256 tokens that last 1–60 minutes and never outlive the delegation. They name the principal, delegation and account, and carry no permissions. Only the token's ID is stored. The owner or an agent admin can revoke one at once.
- They are signed with `AGENT_CREDENTIAL_SIGNING_KEY`, which is used for nothing else. Without it, issuing returns `503`. See [key rotation](production-readiness.md#agent-credential-keys).

## MCP gateway

Agents call `POST /agent-gateway/mcp/{server}` with a credential.

**Sessions.** `initialize` opens an execution, whose ID is the `Mcp-Session-Id`. The session is bound to that credential, so a new credential needs a new `initialize`. `tools/list` shows only the delegated tools of that server. Both need the same live authority as a call.

**Decision.** Each `tools/call` is checked against current state:

1. The credential, principal, delegation and owner are valid now.
2. The delegated Blueprint version is still published and still matches the inventory.
3. The tool is delegated and provided by that server.
4. The arguments are at most 64 KiB and satisfy the schema, the parameter rules and the resource boundary.

The rows behind these checks are locked while deciding. A revocation either lands first and denies the call, or waits for the decision. A call that was already allowed may still complete.

The decision is stored before anything is forwarded. A request ID is never decided twice, and a decision that could not be stored authorizes nothing.

**Schemas.** Evaluated as JSON Schema Draft 2020-12, with RE2 patterns and no references outside the document. A schema that cannot be evaluated, including any `patternProperties`, denies the call.

**Approval.** A `REQUIRE_APPROVAL` call waits for the owner to approve those exact arguments. One approval covers one call and expires 24 hours after the request. An agent can have at most 20 calls waiting.

**Forwarding.** The gateway uses its own upstream token, never the agent's credential. `MCP_GATEWAY_UPSTREAM_TOKENS` maps an account and an exact URL to a token:

```json
{"111111111111": {"https://mcp.example.com/rpc": "<token>"}}
```

At most 8 upstream calls run at once per API process; more get `Gateway is busy`. Request bodies are limited to 1 MiB and need `Content-Length`. Each upstream request also carries [two correlation headers](unified-governance.md#75-correlation-headers).

**Handoffs.** To prove that one agent started another, the parent calls `execution/createHandoff` with a `childPrincipalId` in the same account. The child passes the one-time `parentHandoff` in `initialize` within two minutes. A parent named only by the `X-Parent-Execution-Id` header is recorded as an unverified claim.

## Activity records

Executions, decisions and tool results are append-only. A decision records the agent, owner, delegation, credential ID, Blueprint version, server and tool hashes, argument hash, reasons and an evidence hash. The arguments themselves are kept only on approval requests. `GET /agents/{id}/activity` checks each evidence hash again.

| Outcome | Meaning |
| --- | --- |
| `SUCCEEDED` | The tool ran |
| `TOOL_ERROR` | The tool ran and reported an error |
| `UPSTREAM_UNAVAILABLE` | The call was never sent |
| `UNKNOWN` | It was sent, but the reply was lost or malformed. The tool may have run, so a retry may repeat it. The agent is told to check first |

Before migration `0029`, all of these failures were recorded as `UPSTREAM_UNAVAILABLE`, and an allowed call with no outcome was not recorded.

These records are not part of audit exports.

## What the deployment must provide

The gateway protects a server only if agents cannot reach that server another way. This repository does not provide that isolation. [Deployment and acceptance](production-readiness.md) has the requirement and its test.
