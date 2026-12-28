# IAM and AI Agent Access Governance

[![CI](https://github.com/Prachet0806/GenAI_IAM_Governance/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Prachet0806/GenAI_IAM_Governance/actions/workflows/ci.yml)

**At a glance**
- **What:** governance for AWS IAM / Identity Center access and for AI agents calling MCP tools. Deterministic rules decide; an optional LLM only explains.
- **Stack:** Python 3.12, FastAPI, 7 Lambda-style handlers (discovery, risk evaluation, review generation, AI explanation, remediation), PostgreSQL/SQLite, Next.js + TypeScript frontend, Docker (API and frontend images).
- **CI (GitHub Actions, 6 jobs):** unit tests; PostgreSQL migration and concurrency tests; AWS SDK integration against the Floci AWS emulator; lifecycle runs with crash and HTTP fault injection on a seeded 100-user account; frontend typecheck, lint, unit and Playwright E2E with an OpenAPI→TypeScript contract-drift check; container builds.

An evidence-first governance engine for two kinds of identity:

- **Human and workload IAM access in AWS.** It scans IAM and Identity Center, publishes immutable observations, runs human review campaigns, and gates narrow remediation behind independent approval. **Deterministic rules decide; AI can only explain.**
- **AI agents and the MCP tools they call.** It inventories agents, models, MCP servers and tools, pins approved tool sets in versioned Blueprints, gives each agent its own owned principal and short-lived delegated credentials, and puts an MCP gateway in front of every tool call. **Every call is decided from current state and recorded before anything is forwarded.**

Neither computes full effective access, and neither is production-ready.

## IAM access certification

```mermaid
flowchart LR
  S[Scoped scan] --> P[Complete published evidence]
  P --> R[Deterministic rules]
  R --> C[Human campaign review]
  C --> A[Independent approval]
  A --> D[Dry-run or narrow staged action]
  P -. minimized approved evidence .-> X[Optional AI explanation]
  X -. advisory only .-> C
  F[Failed scan] --> B[Block new campaign and live remediation]
```

- **AI never decides.** Severity, rule confidence, and evidence completeness are separate deterministic fields. Explanation jobs are default-off, use minimized input under versioned account-scoped approval, and record provenance. Review Q&A checks pinned evidence and abstains when it cannot support a claim. *Tradeoff: more auditability, less automation.*
- **Failed scans cannot enter new decisions.** Old evidence remains, while new campaigns and live remediation wait for a complete scan.
- **Remediation is narrow.** Dry-run is the default. Staged live actions cover only direct IAM-user managed-policy detachment and inline-policy deletion, after independent approval and exact-path pre/postflight. Production mutation is code-blocked.

What exists:

- Separate IAM user/direct/group, role policy/trust, Identity Center assignment, and Identity Center directory (assigned users and group members) scans. A complete scan publishes immutable observations for its declared scope; failed or superseded attempts retain old evidence but block new campaign/live-remediation eligibility. Missing referenced documents and unassessed surfaces are explicit.
- Versioned, append-only policy and grant-path assessments. Severity, rule confidence, evidence completeness, and legacy HIGH routing remain distinct. Campaign reviews pin a published snapshot, observation, attachment, and assessment; old rows disclose missing provenance. Same-account/scope snapshot comparison reports observed changes, not cross-source effective access.
- OIDC API and five IAM workspaces (reviewer, campaign admin, remediation approver, auditor, operator) with server-side role/account/assignment checks, decision and workflow events, independent approval, historical audit reconstruction, and scoped CSV/JSON/evidence/manifest exports with SHA-256 verification. The seeded CLI is a demo tool, not authentication.
- Default-off advisory explanation jobs and a default-off deterministic, stateless review Q&A endpoint. Neither decides or remediates. The candidate evaluation corpus is unreviewed and no real-provider quality result is claimed.

## AI agent and MCP tool security

```mermaid
flowchart LR
  D[MCP discovery] --> I[AI asset inventory]
  I --> T[Human tool attestation]
  I --> BP[Blueprint pins exact tool hashes]
  T --> BP
  BP --> AP[Independent approval]
  O[Agent principal accepted by owner] --> DG[Owner delegation + short-lived credential]
  AP --> DG
  DG --> G[MCP gateway]
  G --> PDP{Decide from current state}
  PDP -->|allow| U[Upstream tool with gateway-held token]
  PDP -->|require approval| H[Owner approves exact call]
  PDP -->|deny| X[Recorded denial]
  H --> U
```

- **Tools are pinned by content, not name.** Discovery hashes each tool's name, description, schemas and annotations. A Blueprint pins exact asset hashes, so any change to a tool stops every Blueprint that uses it from matching until a new version is reviewed.
- **Tool names are untrusted.** Classification uses only name verbs and annotations can only raise risk. A tool may be `ALLOW`ed without per-call approval only if it is low or medium risk *and* a Blueprint approver has attested its real capability against that exact hash. An attestation that overrides the classification needs a reason, is pinned in the Blueprint, and must be published by a different approver; a disputed tool cannot be `ALLOW`ed.
- **No one approves their own work, and no admin owns an agent alone.** Whoever created, edited or submitted a Blueprint version cannot approve it. An agent principal stays `PENDING` until its inventory-listed owner accepts, and the proposer cannot accept.
- **Agents never inherit their owner's access.** A principal carries no permissions. The owner delegates tools of one published Blueprint for at most 30 days; credentials are HS256 tokens from a dedicated key, last 1–60 minutes, carry no permissions and can be revoked at once. A delegation ends when ownership changes and does not revive if the owner returns.
- **The gateway fails closed.** Each `tools/call` re-checks principal, owner, delegation, Blueprint, server, tool, input schema, parameter rules and resource boundary, holding a lock so a racing revocation cannot slip in before the decision commits. Sessions and tool lists need the same live authority. The decision is stored before forwarding and keyed by execution and request id, so it cannot be replayed. `REQUIRE_APPROVAL` calls wait for the owner to approve that exact call within 24 hours of the request. Upstream tokens stay in the gateway; MCP hosts must be allowlisted and resolve to public addresses.

What exists (milestones M1–M7 of the [AI identity and runtime governance roadmap](docs/ai-governance-platform-roadmap.md)):

- AI asset inventory (`common/ai_assets/`) with per-source observations, owners, typed relationships and change detection; MCP Streamable HTTP discovery with size, page, redirect and destination limits (`scripts/discover_mcp.py`).
- Blueprint registry and approval (`common/blueprints/`) with tool attestations, per-parameter enum, RE2 and resource-boundary rules, append-only events and a `/blueprints` workspace.
- Agent principals, ownership, delegation and credentials (`common/agent_identity/`) with an `/agents` workspace for admins and owners.
- Runtime policy decision point and MCP gateway at `POST /agent-gateway/mcp/{server}` (`common/agent_runtime/`), plus append-only executions, decisions and invocations shown as per-agent activity with re-verified evidence hashes.

Not built: drift detection (M8), usage/cost attribution (M9), and key rotation for agent credentials. A tool whose Blueprint entry lists no resources has no resource boundary. Network isolation so the gateway is the only path to protected MCP servers is a deployment control this repository does not provide.

**Evidence:** 34 Python test modules cover migrations, auth, remediation, AI controls, AI asset/Blueprint/agent runtime governance, and Floci scenarios, with concurrency tests on SQLite and PostgreSQL. Eight mocked browser journeys cover the five IAM roles, Blueprints, and agents; eleven more run sign-in and the governance screens against the real API on demo data. Audit exports have SHA-256 verification.

**Not claimed:** real-provider AI quality, real MCP server deployments, or live AWS/OIDC acceptance.

## Docs

[Roadmap and release status](docs/roadmap.md), [evidence/risk contract](docs/evidence-and-risk.md), [AI explanation governance](docs/ai-governance.md), [AI identity and runtime governance](docs/ai-governance-platform-roadmap.md), [unified governance architecture](docs/unified-governance.md) (proposed), [API permission contract](docs/frontend-api-contract.md), [Floci testing](docs/floci.md), [product validation](docs/product-validation.md), and [deployment acceptance](docs/production-readiness.md). Generated OpenAPI is in `frontend/openapi.json`.

## Local seeded quickstart

If no Python environment exists, create one; otherwise use the existing environment. Install `requirements.txt` and choose a **fresh** SQLite `DB_URL` when you want a clean demo. In PowerShell:

```powershell
# Run only if .venv does not already exist:
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:DB_URL = 'sqlite:///iam_governance.db'
$env:LIVE_AWS = 'false'; $env:SEEDED_IAM = 'true'; $env:LOCAL_ONLY = 'true'
python scripts/migrate.py
python lambdas/identity_discovery/handler.py
python lambdas/role_discovery/handler.py
python lambdas/risk_evaluation/handler.py
python lambdas/generate_reviews/handler.py
python scripts/review.py list --status PENDING
```

`scripts/run_demo.sh` also runs a simulated reviewer cycle and preserves the configured database. The CLI can decide only seeded `MOCK` snapshot reviews; `auto-demo` decisions cannot authorize remediation. Use the OIDC API for authenticated review decisions. `python scripts/review.py --help` lists CLI operations.

To inventory an MCP server's tools, allow its host and run discovery. The bearer token is read from the named environment variable, never the command line:

```powershell
$env:MCP_ALLOWED_HOSTS = 'mcp.example.com'
python scripts/discover_mcp.py --account 111111111111 --name example-mcp --url https://mcp.example.com/mcp --actor you@example.com --token-env EXAMPLE_MCP_TOKEN
```

Blueprints, agent registration, delegation and credentials are then managed through the OIDC API or the `/blueprints` and `/agents` workspaces.

## IAM modes and local stack

| Mode | `LIVE_AWS` | `SEEDED_IAM` | Source |
| --- | --- | --- | --- |
| Floci SDK integration | `false` | `false` | `FLOCI` |
| Real AWS credentials/endpoints | `true` | `false` | `AWS` |
| Deterministic offline dataset | `false` | `true` | `MOCK` |

Set `AWS_ACCOUNT_ID` for real IAM user/role scans before the first call; STS then verifies the intended account. In Floci mode it must match `FLOCI_ACCOUNT_ID` (default `111111111111`). The live client rejects AWS endpoint overrides. Floci evidence cannot be reused for live AWS remediation. See [Floci smoke, benchmark, fault, and crash tests](docs/floci.md).

For a local OIDC-backed integration stack, copy `.env.example` to `.env`, set a strong `POSTGRES_PASSWORD`, OIDC/API/frontend secrets and role groups, then run `docker compose up --build`. Migrations precede the API; Compose uses PostgreSQL and Floci with `LIVE_AWS=false`, GenAI off, and remediation dry-run. Frontend is bound to `127.0.0.1:3000` and Floci to `127.0.0.1:4566`. The API has no published port, so agents must run on the compose network or reach the gateway through a reverse proxy that exposes only `/agent-gateway/`. See [frontend setup](frontend/README.md). Compose does not provision a real identity provider, managed AWS resources, public TLS/WAF, worker fleet, backups, or monitoring.

## Configuration and verification

Use `.env.example` as the configuration inventory. Key groups are `DB_URL`; AWS/Floci account, region and credentials; `LIVE_AWS`/`SEEDED_IAM`; OIDC issuer/audience/JWKS/account-scope claim and role groups; frontend Auth.js settings; audit S3/local flags; and remediation environment, dry-run, allow/denylist and approval gates.

- **AI explanation and Q&A:** `ENABLE_GENAI` and `ENABLE_REVIEW_QA` default off. Explanation traffic additionally needs provider key, pseudonym secret, `AI_PROVIDER_DATA_APPROVED`, region, and exact `AI_PROVIDER_APPROVAL_JSON`; do not enable it without the [AI data, quality, and operational gates](docs/ai-governance.md).
- **Agent governance:** `BLUEPRINT_AUTHOR_GROUP`, `BLUEPRINT_APPROVER_GROUP` and `AGENT_ADMIN_GROUP` map OIDC groups to roles. `AGENT_CREDENTIAL_SIGNING_KEY` signs agent credentials and nothing else; without it, issuing returns `503`. `AGENT_CREDENTIAL_SECONDARY_KEY` is also accepted while you [rotate it](docs/production-readiness.md). `MCP_GATEWAY_UPSTREAM_TOKENS` maps account ID and exact HTTPS endpoint to the upstream token, which agents never see; the API refuses to start on any other format. Each upstream request carries `X-Governance-Execution` and `X-Governance-Decision`, which match an upstream log line to one stored decision. `MCP_ALLOWED_HOSTS` lists hosts discovery and the gateway may contact; `MCP_ALLOW_PRIVATE_NETWORK=true` admits loopback servers, and only with `APP_ENV=development`; staging and production refuse to start with it.
- **Unified governance:** `ENABLE_UNIFIED_GOVERNANCE` defaults off. It adds agent admins' declarations of which AWS identity an MCP server uses, and [read-only exposure paths](docs/unified-governance.md) for `GOVERNANCE_ANALYST_GROUP` and auditors. An agent's path shows declared exposure, never proven access. A person's path starts at an IAM or Identity Center user that two analysts confirmed as theirs. Campaign admins can also have agent ownership and delegations certified by `AGENT_REVIEWER_GROUP`; a rejection suspends that agent or revokes that delegation at once. The screens are Access paths, Certification, Risk center, Identity explorer, Server identities and Evidence freshness. To try them, run `python -m tests.governance_demo` (after `pnpm install` in `frontend/`) and open http://localhost:3200: it has test people to sign in as, and one finding of every type in account 222222222222. `GOVERNANCE_SOD_BYPASS=true` lets a conflicted reviewer decide, only with `APP_ENV=development`. `AI_INVENTORY_MAX_AGE_HOURS` (default 168) sets when inventory counts as stale. At startup the API also records which credential reference and declared identity (`MCP_GATEWAY_UPSTREAM_IDENTITIES`) the gateway uses per upstream, never the token; staging and production then need `GOVERNANCE_DEPLOYMENT_ID` if upstream tokens are set.
- **Reviewer assignment:** staging and production need `OIDC_REVIEWER_DIRECTORY_URL` and `OIDC_REVIEWER_DIRECTORY_TOKEN` for a [reviewer directory](docs/production-readiness.md#reviewer-directory); without them assignment returns `503`.

Keep secrets outside Git.

Run `python scripts/migrate.py` before workers/API. Ordered SQL migrations are checksum-verified and applied transactionally; change schema with a **new** numbered migration, never an edited applied file. Export artifacts use unique run paths under `reports/`; `LOCAL_ONLY=true` skips S3, which staging and production refuse: they need `AUDIT_S3_BUCKET`. CI (badge above) runs SQLite/PostgreSQL, Floci, frontend unit/browser/build, and image checks on every push and pull request. Mocked browser journeys do not prove real OIDC/API/AWS behavior. Live AWS, Identity Center, provider, MCP, S3, and production deployment require separate controlled acceptance.
