# IAM and AI Agent Access Governance

[![CI](https://github.com/Prachet0806/GenAI_IAM_Governance/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Prachet0806/GenAI_IAM_Governance/actions/workflows/ci.yml)

Access governance for two kinds of identity:

- **AWS access held by people and roles.** Scan IAM and Identity Center, review each grant in a campaign, and remove a narrow set of grants after independent approval.
- **AI agents and the MCP tools they call.** Inventory agents and tools, approve exact tool versions, give each agent an owner and short-lived credentials, and check every tool call at a gateway.

An optional third part, [unified governance](docs/unified-governance.md), connects the two: from a person, through their agent and its tools, to the AWS permissions behind them.

Deterministic rules and people make every decision. AI can only explain.

**Status: a working prototype, not production-ready.** It has been tested on SQLite, PostgreSQL and Floci (an AWS emulator). It has not been accepted against real AWS, a real identity provider, a real MCP deployment or a real AI provider. It never computes full effective AWS access.

**Stack:** Python 3.12, FastAPI, Lambda-style workers, PostgreSQL or SQLite, Next.js and TypeScript, Docker.

## AWS access certification

```mermaid
flowchart LR
  S[Scan] --> P[Complete published evidence]
  P --> R[Deterministic rules]
  R --> C[Campaign review by a person]
  C --> A[Independent approval]
  A --> D[Dry run or narrow staged action]
  P -. approved, minimized evidence .-> X[Optional AI explanation]
  X -. advisory only .-> C
  F[Failed scan] --> B[Blocks new campaigns and live remediation]
```

- **Evidence is frozen.** A complete scan publishes an immutable snapshot, and each review is pinned to it. A failed scan keeps the old evidence but blocks new campaigns and live remediation.
- **Reviewers decide one grant at a time.** They see the person, how the grant is attached, the exact policy version and the statement a rule matched. They approve, revoke or raise an exception. With unified governance on, nobody can decide a review of access linked to themselves.
- **Uncertainty stays visible.** Severity, rule confidence and evidence completeness are separate fields. Missing or unsupported evidence goes to manual review.
- **Remediation is narrow.** The approver must be someone other than the reviewer. Dry run is the default. Live actions exist only in staging, and only to detach a managed policy from an IAM user or delete a user's inline policy. Production changes are blocked in code.
- **Decisions can be rebuilt.** Auditors can trace a decision to its frozen evidence, and get CSV, JSON, evidence and manifest files with SHA-256 hashes.

## AI agent and MCP tool security

```mermaid
flowchart LR
  D[MCP discovery] --> I[Inventory]
  I --> T[A person attests each tool]
  I --> BP[Blueprint pins exact tool hashes]
  T --> BP
  BP --> AP[Independent approval]
  O[Owner accepts the agent] --> DG[Delegation and short-lived credential]
  AP --> DG
  DG --> G[MCP gateway]
  G --> PDP{Decide from current state}
  PDP -->|allow| U[Upstream tool, with a token only the gateway holds]
  PDP -->|require approval| H[Owner approves the exact call]
  PDP -->|deny| X[Recorded denial]
  H --> U
```

- **Tools are pinned by content, not name.** If a tool's description or schema changes, every Blueprint that uses it stops matching until a new version is approved.
- **No one approves their own work.** A Blueprint needs a different approver, and an agent needs its proposed owner to accept.
- **Agents never inherit their owner's access.** The owner delegates chosen tools for at most 30 days, with credentials that last 1–60 minutes. A change of owner ends every delegation.
- **The gateway fails closed.** Every call is checked against the current owner, delegation, Blueprint, tool version, parameters and resource limits, and recorded before it is forwarded. An approval covers one exact call for 24 hours.

Not built: usage and cost tracking. The repository also cannot make the gateway the only network path to your MCP servers; that is a [deployment control](docs/production-readiness.md).

## Unified governance (off by default)

Set `ENABLE_UNIFIED_GOVERNANCE=true` to add access paths, findings, evidence freshness, identity links between people and AWS users, and certification of agents. The views are read-only. Certification is not: rejecting an item suspends that agent or revokes that delegation at once.

It is built for one investigation: from a risky MCP server, to the agents that use it, the people accountable for them and the AWS permissions they may expose, and then to the person who can act.

Every step says how it is known:

| Label | Meaning |
| --- | --- |
| Observed | Read from AWS, the AI inventory or this system's own records |
| Declared | A person entered it, and nothing has checked it |
| Verified | Checked against a trusted source. Nothing produces this yet |
| Exercised | The agent called this tool successfully under this delegation. That does not show AWS access was used |
| Unknown | The step is needed, but there is no usable evidence |

Which AWS identity a server uses is always declared today, so an agent's path is **declared exposure**, never proof of access. Whether analysts find that useful has [not been tested](docs/roadmap.md#analyst-study).

To try it on demo data, run this and open http://localhost:3200 (run `pnpm install` in `frontend/` once first). It has test people to sign in as, and one of each finding in account 222222222222.

```powershell
python -m tests.governance_demo
```

## Quickstart

This scans a built-in dataset into SQLite. It needs no AWS account.

```powershell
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

With the same settings, `scripts/run_demo.sh` (Bash) also simulates decisions, a dry-run remediation and an export. The CLI is a demo tool: it decides only seeded reviews, and those decisions can never authorize remediation. Real decisions go through the signed-in API.

**Full local stack.** Copy `.env.example` to `.env`, fill in `POSTGRES_PASSWORD`, `AUTH_SECRET` and the OIDC settings from your identity provider, then run `docker compose up --build`. It starts PostgreSQL, Floci, the API and the frontend at http://localhost:3000. The API is not published to the host. See [frontend setup](frontend/README.md).

**Inventory an MCP server.** The token is read from the environment variable you name, never from the command line:

```powershell
$env:MCP_ALLOWED_HOSTS = 'mcp.example.com'
python scripts/discover_mcp.py --account 111111111111 --name example-mcp --url https://mcp.example.com/mcp --actor you@example.com --token-env EXAMPLE_MCP_TOKEN
```

## Configuration

[.env.example](.env.example) lists the settings and explains them. Keep secrets out of Git. The main switches:

| Setting | Effect |
| --- | --- |
| `LIVE_AWS`, `SEEDED_IAM` | Where IAM data comes from; see below |
| `APP_ENV` | `development`, `emulator`, `staging` or `production`. Staging and production refuse to start with unsafe settings |
| `DRY_RUN`, `ENABLE_REMEDIATION` | Remediation is a dry run unless both are changed; live AWS needs [more](docs/production-readiness.md#staging-remediation) |
| `ENABLE_GENAI`, `ENABLE_REVIEW_QA` | AI explanations and review Q&A, both off. Explanations also need a [provider approval record](docs/ai-governance.md) |
| `ENABLE_UNIFIED_GOVERNANCE` | Unified governance, off |
| `AGENT_CREDENTIAL_SIGNING_KEY` | Signs agent credentials. Without it, none can be issued |
| `MCP_ALLOWED_HOSTS`, `MCP_GATEWAY_UPSTREAM_TOKENS` | Hosts the gateway may contact, and the tokens it uses there |
| `AUDIT_S3_BUCKET`, `LOCAL_ONLY` | Staging and production need a bucket and `LOCAL_ONLY=false` |

| IAM source | `LIVE_AWS` | `SEEDED_IAM` | Recorded as |
| --- | --- | --- | --- |
| Floci emulator (default) | `false` | `false` | `FLOCI` |
| Built-in dataset | `false` | `true` | `MOCK` |
| Real AWS | `true` | `false` | `AWS` |

Real AWS scans need `AWS_ACCOUNT_ID`, which is checked against STS. Evidence from Floci or the built-in dataset can never authorize a change in real AWS.

Run `python scripts/migrate.py` before starting a new version. Applied migrations are checksum-verified, so change the schema with a new numbered file, never by editing an old one.

## Tests

CI runs on every push and pull request: Python tests on SQLite, PostgreSQL and Floci, crash and network fault injection, frontend checks, browser tests, an API contract check and image builds. See [frontend checks](frontend/README.md#checks) and [Floci tests](docs/floci.md).

## Documentation

| Document | What it covers |
| --- | --- |
| [Evidence and risk](docs/evidence-and-risk.md) | What a scan proves and how severity is decided |
| [Agent governance](docs/agent-governance.md) | Inventory, Blueprints, agent identity, delegation and the MCP gateway |
| [Unified governance](docs/unified-governance.md) | Paths, findings, identity links and agent certification |
| [AI explanations and Q&A](docs/ai-governance.md) | What is sent to an AI provider, and what must pass before it is turned on |
| [API and roles](docs/frontend-api-contract.md) | Endpoints and who may call them |
| [Deployment and acceptance](docs/production-readiness.md) | What a real deployment still needs, and staging remediation |
| [Floci tests](docs/floci.md) | Emulator, benchmark and fault tests |
| [Roadmap](docs/roadmap.md) | Release status, open gates and the validation protocol |
