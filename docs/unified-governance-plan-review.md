# Unified Governance v4: critique and gated implementation plan

> **Superseded by [unified-governance.md](unified-governance.md) (v5).** Some fixes proposed below turned out to be wrong; v5 section 17 lists them. Use this page only for the reasoning behind v5.

Status: review of "Unified Governance Architecture, Final Implementation Plan (v4)", checked against branch `upgrade` at `89530cf`.
Verdict: **not ready to freeze yet.** The direction is right: a read-only, evidence-backed projection, kept separate from enforcement. But eight contract gaps would block or corrupt the definition-of-done paths. All eight can be fixed on paper, and none needs a redesign. Close them in Milestone 0, then build in the gated order below. That order differs from v4's phase order.

---

## Part 1: What the repository actually shows

| v4 claim | Repo reality | Effect on the plan |
|---|---|---|
| Migration baseline `0025` | Confirmed (`sql/migrations/0025_delegation_ownership.*`) | OK |
| Gateway reads `MCP_GATEWAY_UPSTREAM_TOKENS` | Confirmed. `upstream_tokens()` re-reads env on **every call**, shape `{account_id: {https_url: token}}` ([gateway.py:26](../common/agent_runtime/gateway.py)) | The identity map must use the same **nested** account→url keys, not flat keys |
| `execution_id` = `uuid4()`, returned as `Mcp-Session-Id` | Confirmed ([policy.py:115](../common/agent_runtime/policy.py)) | OK |
| `evidence_sha256` hashes the full decision record | Confirmed, and `verify_decision()` already recomputes it ([policy.py:340](../common/agent_runtime/policy.py)) | Reuse it for "decision hash resolves" |
| Agent headers never reach upstream | Confirmed. `forward()` builds its own headers ([mcp.py:143](../common/ai_assets/mcp.py)) | The spoofing test is cheap: there is nothing to strip, only reserved names to protect |
| `diff_observation`, Blueprint `check_effective`, agent `check_effective` | All exist | OK |
| Tool attestations can be `DISPUTED` | Confirmed ([blueprints/registry.py:159](../common/blueprints/registry.py)) | OK |
| The eight OIDC groups | Confirmed. No analyst or agent-reviewer group exists | OK |
| Production flag for bypass refusal | `APP_ENV in {staging, production}` is already the convention ([config.py:54](../common/config.py)) | Reuse it, don't add a new flag |
| Identity Center `ExternalIds` mapping | **Not collected.** `_principal()` keeps only name and ID ([identity_center_discovery/handler.py:90](../lambdas/identity_center_discovery/handler.py)) | Phase 1 federated links need a collector change first |
| Identity Center group membership | **Not collected.** Only assignments are collected | The T2 Identity Center group path cannot be built |
| IAM group policies | Collected via `list_groups_for_user` / `list_group_policies` | T2 direct IAM must represent "granted via group" |
| HASH_VERIFIABLE audit sources | No hash chains anywhere. `evidence_sha256` sits in the **same row** it hashes | A self-hash is not tamper evidence (see S3) |
| Owner identity | `owner_sub` only, with a single `OIDC_ISSUER` | The HUMAN subject key must be `(OIDC_ISSUER, sub)` |
| "Large modified-file count from line endings" | Working tree is clean, but **14 files are stored CRLF in the index**, `core.autocrlf=true`, and there is no `.gitattributes` | Phase 0 renormalisation is still needed, as an isolated commit |
| IAM grants are source-pinned | `grant_observations(snapshot_id, grant_id)` is unique and immutable | It already is an edge table (see S1) |

---

## Part 2: Weaknesses

Ranked: **B** = blocker (the DoD is unreachable or wrong without a fix), **S** = significant, **M** = minor or consistency.

### Blockers

**B1. DECLARED edges vs "CURRENT requires DEFINITE" is a contradiction at the heart of T1.**
In V1, `AUTHENTICATES_AS` is always `DECLARED`. If a declared edge is `DEFINITE`, T1 paths come out `CURRENT` on the strength of an unverified declaration, which breaks the plan's own "don't overstate" principle. If it is `POSSIBLE`, no T1 path is ever `CURRENT` in V1: the DoD can't be met and the agent-owner severity is always `UNKNOWN`.
*Fix:* `interpretation` stays `DEFINITE` (the declaration definitely exists). Every path result gains a derived field, `assurance = min(provenance tier over hops)`, with tiers `VERIFIED > COLLECTED|FEDERATED|RUNTIME|ASSESSED > DECLARED`. The API, the owner summary, findings and certification items must all show `assurance: DECLARED`. Certifying a `DECLARED`-assurance path requires an explicit acknowledgement checkbox.

**B2. Federated `iss`+`sub` exact match against `ExternalIds` will not work for common IdPs, and the data isn't collected.**
`ExternalIds.Issuer` is the SCIM provisioning issuer string, not the OIDC `iss` URL. `ExternalIds.Id` is the IdP's SCIM `externalId`, which for Entra ID is the `oid`, while Entra's OIDC `sub` is pairwise per application and never equals it. Okta happens to line up. Entra does not.
*Fix:* (a) Collect `ExternalIds` in `identity_center_discovery`. (b) Replace "exact iss/sub" with an explicit, configured mapping `GOVERNANCE_FEDERATION_MAP = {"<ExternalIds.Issuer>": {"oidc_issuer": "...", "claim": "sub"|"oid"}}`, which is still exact and still bans email. (c) Run a spike against the actual target IdP before the M2 gate. If the spike fails, V1 ships with `DECLARED` links only.

**B3. The T2 Identity Center template is semantically wrong and its data is missing.**
`HUMAN ─SAME_PERSON→ IDC_GROUP` says a group is the same person. Group-based assignment, the dominant Identity Center pattern, needs `IDC_USER ─MEMBER_OF→ IDC_GROUP ─IDC_ASSIGNMENT→ PERMISSION_SET`, and membership isn't collected. IAM has the same problem: users get policies through IAM groups, and `IAM_GROUP` is not a subject type.
*Fix:* Add a `MEMBER_OF` edge (claim type `GRANT`, provenance `COLLECTED`) for Identity Center, using `ListGroupMembershipsForMember`. T2-IdC becomes up to 3 hops. For IAM, add a `via_group` pin on `IAM_GRANT` rather than a new subject type, because the collector already flattens group policies. Until membership is collected, a group-only assignment shows up as an `UNKNOWN` hop, never as a missing path.

**B4. Removal is undefined, so deleted access stays `CURRENT`.**
Status rule 3 only fires when "a newer source pin has a *replacing* edge". If a grant or relationship disappears from a newer snapshot, nothing replaces it, the projection is up to date (no lag), and the edge stays `CURRENT` until a freshness window elapses. Certifiers would then certify access that no longer exists.
*Fix:* Projection contract: when a source pin is **complete** (`evidence_status = COMPLETE` or a successful AI observation), any prior edge from that source scope that is not re-emitted gets `superseded_at` set. When a source pin is **incomplete**, prior edges are left alone and the coverage gap is surfaced as `STALE/source_incomplete`, a new reason.

**B5. `INVOKED` is materialised but has no rebuild trigger.**
Tool invocations are not among the four triggers in §10.5, so `INVOKED` edges would never refresh. Materialising one edge per call also grows without bound.
*Fix:* Don't materialise `INVOKED`. Exercise-history queries read `agent_tool_invocations` joined to `agent_policy_decisions` directly. Both are already append-only.

**B6. Compute-on-read hops have no status or interpretation mapping.**
`ACCOUNTABLE_OWNER` and `DELEGATED` are not stored edges, so the §4.4 precedence (which looks at `superseded_at`, `invalidated_by_ref` and so on) can't apply to them. Expired, revoked, suspended and pending states are all unspecified.
*Fix:* Freeze a mapping table:

| Domain state | Hop status | Reason |
|---|---|---|
| Owner accepted, principal effective | `CURRENT`/`DEFINITE` | |
| Ownership pending (`pending_owner_sub`) | `UNKNOWN` | `owner_pending` |
| Principal suspended or decommissioned | `INVALIDATED` | `principal_<state>` |
| Delegation active and unexpired | `CURRENT`/`DEFINITE` | |
| Delegation expired | `HISTORICAL` | `delegation_expired` |
| Delegation revoked | `INVALIDATED` | `delegation_revoked` |
| Blueprint not effective (`check_effective` false) | `INVALIDATED` | `blueprint_not_effective:<reason>` |

**B7. The permission matrix has no rows for identity-link operations.**
Nobody is authorised to propose, confirm, revoke or dispute `SAME_PERSON` links, which are the most sensitive writes in the design.
*Fix:* Propose and confirm need `GOVERNANCE_ANALYST_GROUP`, by two different `sub`s. Revoke can be done by an analyst or by the linked human. Dispute can be raised by the linked human or an auditor. Every operation writes an immutable `governance_identity_link_events` row.

**B8. Who declares runtime identity is not pinned down, which invites under-declaration.**
"Hash-pinned metadata through the existing configuration source" could mean metadata the MCP server reports about itself. A server that controls its own declaration can claim a low-privilege role and hide its blast radius.
*Fix:* `HOSTED_AS` and `AUTHENTICATES_AS` declarations are accepted only from an admin-authored source (`AGENT_ADMIN_GROUP` API or a signed inventory file), never from server-reported discovery data. Record the declarer's `sub`, and add the declarer to the §14.4 separation-of-duties exclusions.

### Significant

**S1. Materialising everything creates the staleness problem the status model then has to handle.**
`projection_lag`, rebuild triggers, `governance_projection_runs` and the transactional supersession machinery all exist only because edges are copied out of sources that are already immutable and source-pinned (`grant_observations`, AI observations, Blueprint versions). T1 and T2 are anchored queries, one agent or one human at a time, so fan-out is small.
*Recommendation:* Build the read model as **read-time adapters** over the existing tables, emitting the §4 claim fields as constants per edge type. Add only the tables that have no source today: subjects and aliases, identity links and events, runtime-identity declarations, and gateway config events. Materialise only if the M1 performance gate fails. That removes about a third of Phase 3 and the whole `projection_lag` class of bugs. The `relationship_key` and declared→verified supersession rules still apply, inside the runtime-identity declaration table.

**S2. `ROLE_TRUST` can't be `DEFINITE` from the trust policy alone.**
Assuming a role needs both the trust policy and `sts:AssumeRole` in the caller's identity policy. A trust naming `:root`, a wildcard or a condition is only `POSSIBLE`.
*Fix:* `DEFINITE` only when the trust names the exact principal ARN with no conditions **and** an assessed `sts:AssumeRole` grant on the target exists. Otherwise `POSSIBLE`, so a T1+trust path in that case is `NOT_CURRENT` with a reason, as it should be.

**S3. The integrity classes overclaim.**
A row that stores its own hash can be edited and re-hashed, so it is not `HASH_VERIFIABLE`.
*Fix:* `HASH_VERIFIABLE` only where the hash is anchored outside the row: an evidence manifest referenced by an immutable collection receipt. The append-only triggered tables are `APPEND_ONLY`. Everything else is `LOG`. Publish the 14-store mapping as a frozen table in the contract doc, and test it.

**S4. The gateway config event design has concurrency and key-rotation holes.**
- Several API workers or replicas start at once and race on "compare with last event". *Fix:* `UNIQUE(deployment_id, fingerprint)` plus `INSERT … ON CONFLICT DO NOTHING`.
- `deployment_id` is undefined. *Fix:* require `GOVERNANCE_DEPLOYMENT_ID` when `APP_ENV` is staging or production.
- Rotating `GOVERNANCE_CREDENTIAL_REF_KEY` changes every `credential_ref`. That looks like a config change and breaks shared-credential detection across the rotation. *Fix:* store `credential_ref_key_id`, and compare refs only within the same key ID.
- With the key missing, the fingerprint can't see token rotation. *Fix:* the event records `credential_ref_unavailable = true`, and the freshness view shows it.
- `UPSTREAM_IDENTITY` comes from an operator-set env map but is labelled `COLLECTED`. *Fix:* label it `DECLARED`.

**S5. The governance headers have no consumer in V1.**
`ACTS_AS` is deferred and upstream logs are not ingested. The change is small (about 20 lines) and safe, so keep it, but `extra_headers` must not be able to set reserved names (`Authorization`, `Mcp-Session-Id`, `MCP-Protocol-Version`, `Content-Type`, `Host`). Leaking `execution_id` to upstream is acceptable, because `owns_execution` also binds the credential.

**S6. `OWNER_INACTIVE` has no data source.**
The reviewer directory returns `active`, but only for eligible reviewers: a 404 means "not a reviewer", not "inactive". No HR feed exists.
*Fix:* V1 derives `OWNER_INACTIVE` only from a `SOURCE_WITHDRAWN` or revoked `SAME_PERSON` link for the owner's `sub`. Otherwise defer it.

**S7. Findings mix deterministic computation with lifecycle state.**
`first_seen`, `last_seen` and `finding_status` are stateful, and there is no acknowledge or suppress workflow, so findings will become noise.
*Fix:* compute findings on read, deterministically, with `finding_fingerprint = stable_id(type, refs, evidence pins)`. Lifecycle (first seen, acknowledged by, note) goes in a small `governance_finding_state` table keyed by fingerprint. V1 has no suppression, only acknowledgement.

**S8. The investment is out of order with the roadmap gates.**
v4 commits 10–15k lines (including the UI) while Release 1 and 2 gates and buyer validation are still open. Its phase order also builds identity links (Phase 1) before the T1 path, which doesn't need them: T1 needs only ownership, delegation and `PROVIDES_TOOL` (all existing) plus `AUTHENTICATES_AS` (new) plus IAM grants (existing).
*Fix:* reorder so that T1 lands first as a thin vertical slice, followed by a **buyer validation gate** before findings, certification and UI.

**S9. Reserving migration numbers will collide with parallel roadmap work.**
*Fix:* assign the next free number at merge time. Keep the *content* order, not the numbers.

**S10. A declared ARN can silently rebind to a recreated role.**
*Fix:* when a declaration is first resolved, pin the immutable principal ID. If the ARN later resolves to a different principal ID, the hop becomes `UNKNOWN/declared_principal_replaced` rather than following the new role.

**S11. Mutable edge columns conflict with the immutability triggers.**
*Fix:* triggers allow only a NULL→value change of `superseded_at`, `invalidated_by_ref` and `disputed_by_ref`. One active row per `relationship_key` is enforced with a partial unique index `WHERE superseded_at IS NULL`, which works on both SQLite and Postgres, instead of application locking.

**S12. The T2 Identity Center path stops at `PERMISSION_SET` with no severity.**
The collector already fetches permission-set policies (`_permission_set_policy`). *Fix:* add `STATEMENT_MATCH` from the permission set so both T2 forms can carry native severity.

### Minor

- M1. §17 says "six main views" and lists seven.
- M2. The §11.6 depth table omits T2-IdC, which becomes 3 hops after B3.
- M3. `ACTS_AS` should be marked *reserved, not emitted in V1* in the catalogue.
- M4. Freshness windows have no config keys or defaults. Define `GOVERNANCE_FRESHNESS_<SOURCE>_HOURS` with defaults (IAM 24, AI 24, gateway config: none, since it is event-driven).
- M5. "DISPUTED outranks HISTORICAL" means a superseded, disputed attestation shows `DISPUTED` forever in current views. That is probably intended, but write it down.
- M6. Use the existing `canonical_json` / `canonical_hash` helpers for `edges_sha256` and fingerprints. Don't write a new serialiser.
- M7. Owner severity reads should be audit-logged, since they are a deliberate disclosure channel.
- M8. Section numbering: §15 says authorisation is "finalised by Phase 3", but identity-link writes (Phase 1) already need it. See B7.

---

## Part 3: Amended decisions to freeze in M0

| ID | Decision |
|---|---|
| D1 | Read model = read-time adapters. Materialise only on a failed performance gate (S1) |
| D2 | Path results carry `assurance` (B1). `NOT_CURRENT` is unchanged |
| D3 | A complete source pin supersedes omitted edges. An incomplete pin leaves them, with `STALE/source_incomplete` (B4) |
| D4 | Compute-on-read hop status mapping per the B6 table |
| D5 | Federated links via a configured `GOVERNANCE_FEDERATION_MAP`, conditional on the IdP spike (B2) |
| D6 | `MEMBER_OF` edge. IAM `via_group` pin. T2-IdC depth 3 (B3) |
| D7 | Runtime identity declarations come only from admin sources, record the declarer, and pin the principal ID (B8, S10) |
| D8 | Identity-link roles per B7 |
| D9 | `INVOKED` is computed on read (B5). `OWNER_INACTIVE` comes only from link withdrawal (S6) |
| D10 | Integrity classes per S3. Gateway events per S4 |
| D11 | Findings are computed. Lifecycle goes in `governance_finding_state` (S7) |
| D12 | Migration numbers are assigned at merge (S9) |

---

## Part 4: Gated implementation plan

Each milestone is one PR, or a short stack. A gate is **go/no-go**: the next milestone does not start until every check passes in CI on both the SQLite and Postgres jobs.

### Cross-cutting checks (every milestone)

| # | Check | How |
|---|---|---|
| X1 | Full suite green on SQLite | `python -m pytest -q` |
| X2 | Postgres job green, with the new test files added to the `postgres-integration` step | `ci.yml` |
| X3 | Enforcement independence | New `tests/test_governance_boundary.py`: AST scan proving `common/agent_runtime`, `common/agent_identity`, `common/blueprints` and the gateway route import nothing from `common/governance`. A second test runs the gateway's end-to-end tests with `common.governance` made unimportable (`sys.modules` poisoning) |
| X4 | AI independence (FIN-38) | All new tests run with `ENABLE_GENAI=false` (already the CI default) |
| X5 | OpenAPI drift is intentional | `python scripts/export_openapi.py` and diff `frontend/openapi.json`. Any change must be listed in the PR |
| X6 | No secrets at rest | A test greps every new table's rows and every log line for the fixture token values |
| X7 | Migrations | `tests/test_migrations.py` fresh install, rerun, upgrade from the previous head, and the PG concurrent-migration test pass |
| X8 | Account isolation | Each new endpoint gets a two-account fixture test: account B's caller sees zero rows **and** zero counts |

### M0: Baseline and contract freeze (v4 Phase 0)

Tasks
1. Add `.gitattributes` (`* text=auto eol=lf`, plus explicit `binary` for images and lockfiles if needed). Then `git add --renormalize .`, committed **alone**, with a message saying it changes line endings only.
2. Write `docs/unified-governance.md`: the v4 contracts with decisions D1–D12 applied, the frozen edge catalogue (adding `MEMBER_OF`, relabelling `UPSTREAM_IDENTITY` as `DECLARED`, marking `ACTS_AS` reserved), the B6 status mapping and the S3 integrity table.
3. Add `tests/test_governance_boundary.py` (X3).
4. **IdP spike (B2):** with the target IdP, record the actual `ExternalIds.Issuer`/`Id` values and the OIDC claims for 2–3 users. Write the result into the doc.
5. Update `docs/roadmap.md` and `docs/ai-governance-platform-roadmap.md` with the milestone order below.

Gate G0
- [ ] `git ls-files --eol | grep i/crlf` prints nothing.
- [ ] `git diff --ignore-all-space --ignore-cr-at-eol HEAD~1` on the renormalise commit is empty.
- [ ] X1, X2 and X5 pass with zero functional change (OpenAPI byte-identical).
- [ ] Boundary test passes on the current tree.
- [ ] D1–D12 approved by the owner. The spike result is recorded, with D5 marked GO or DECLARED-ONLY.

### M1: T1 vertical slice (runtime identity declarations + agent standing-authority path)

*Why first:* it is the product differentiator, and it needs only one new data source.

Tasks
1. Migration: `governance_subjects` and `governance_subject_aliases` (IAM_ROLE and IAM_USER from published snapshots, keyed by immutable principal ID, with ARN as alias; AGENT_PRINCIPAL; HUMAN keyed by `stable_id(OIDC_ISSUER, sub)`).
2. Migration: `governance_runtime_identity_claims` (`relationship_key`, edge type `HOSTED_AS|AUTHENTICATES_AS`, MCP server asset ID, declared ARN, resolved principal ID pin, provenance, declarer sub, `superseded_at`). Partial unique index on active rows. Triggers enforce the S11 rules.
3. `common/governance/` package: `claims.py` (enums plus the status-precedence function, which takes `now` as a parameter so clock tests need no DB write), `adapters.py` (one function per edge type over the existing tables), and `paths.py` (T1 only, with depth cap 6, fan-out cap and truncation metadata).
4. Admin-only write endpoint for declarations (`AGENT_ADMIN_GROUP`). Read endpoint `GET /governance/paths?template=T1&agent=…`, restricted in M1 to `AUDITOR_GROUP` plus the new `GOVERNANCE_ANALYST_GROUP` (added to startup config validation).
5. Benchmark: extend `scripts/seed_floci_scale.py` or `benchmarks/` to seed N agents × M tools × K grants, and time the T1 query.

Checks (new tests)
- Status precedence: all six orderings; clock-only `CURRENT→STALE` with no write; invalidation beats freshness; dispute beats historical.
- B6 mapping: each row of the table drives its stated hop status.
- B4: a complete newer snapshot omitting a grant makes the path `NOT_CURRENT` with a `HISTORICAL` hop; an incomplete snapshot leaves it, with `STALE/source_incomplete`.
- B1: every T1 result in M1 reports `assurance: DECLARED`.
- S10: a recreated role with the same ARN gives `UNKNOWN/declared_principal_replaced`.
- Declared→verified: one key, two rows, current path picks verified, history shows both (verified inserted by a test-only path in M1).
- Concurrency (PG): two parallel declaration writes for one `relationship_key` leave exactly one active row.
- Truncation: a fan-out above the cap returns `truncated: true` and the path is never marked complete.
- `CONNECTS_TO` alone never yields a T1 path.

Gate G1
- [ ] All checks plus X1–X8 pass.
- [ ] **Performance:** T1 p95 under 300 ms at the agreed scale fixture on Postgres. *If it fails,* materialise only the slowest adapter (expected: `STATEMENT_MATCH`) into `governance_edges` with projection runs, and re-run. That is the only route by which v4's projection tables get built.
- [ ] The demo script prints a full T1 path for a seeded agent with evidence pins that resolve to real source rows.

### M2: Identity bridge and T2 (v4 Phase 1)

Tasks
1. Collector: add `ExternalIds` and group memberships (`ListGroupMembershipsForMember`) to `identity_center_discovery`. Both go through the existing evidence publication, so they arrive in snapshots with receipts.
2. Migration: `governance_identity_links` and `governance_identity_link_events` (immutable).
3. Federated links per D5, re-evaluated after each **complete** publication, with `SOURCE_WITHDRAWN` on disappearance. Declared links use two-person propose/confirm per D8.
4. Endpoints: `GET/POST /governance/identity-links`, `…/{id}/confirm`, `…/{id}/revoke`, `…/{id}/dispute`.
5. Adapters `SAME_PERSON`, `MEMBER_OF`, `IDC_ASSIGNMENT`, IAM `via_group`. Paths: T2-IAM (3 hops) and T2-IdC (3 hops).

Checks
- No email match: identical emails with different external IDs give no link.
- Exact mapping per the federation map, and the wrong claim (`sub` vs `oid`) gives no link.
- Self-confirm is rejected. Confirm by a non-analyst is rejected.
- A failed or incomplete collection never withdraws. A complete one withdraws, and history survives.
- Revoke and dispute flip the T2 hop to `INVALIDATED` and `DISPUTED` respectively.
- A group-only Identity Center assignment gives a 3-hop T2 path, or `UNKNOWN` if membership is not yet collected.

Gate G2
- [ ] Checks plus X1–X8 pass.
- [ ] The Floci integration job collects `ExternalIds` and memberships, or a recorded fixture where Floci lacks the API.
- [ ] **Buyer validation gate:** show T1 and T2 output (JSON or a minimal page) to the design partners. Record go/no-go in `docs/product-validation.md`. **On no-go, stop:** M3–M6 are not started.

### M3: Gateway config events and correlation headers (v4 Phase 2)

Tasks
1. Migration: `gateway_upstream_config` (account, URL, `credential_ref`, `credential_ref_key_id`, declared identity, fingerprint, `deployment_id`, timestamp), with `UNIQUE(deployment_id, fingerprint)`.
2. Lifespan hook in `api/`: compute a fingerprint over `(account, url, credential_ref, key_id, declared identity)` and insert with `ON CONFLICT DO NOTHING`. Require `GOVERNANCE_DEPLOYMENT_ID` in staging and production.
3. `MCP_GATEWAY_UPSTREAM_IDENTITIES`, validated against the same nested account→url keys as the token map, and rejected at startup on any key mismatch.
4. `forward(url, account_id, tool_name, arguments, decision)` and `http_rpc(..., extra_headers=)`, refusing reserved names. Send `X-Governance-Execution` and `X-Governance-Decision`.
5. `UPSTREAM_IDENTITY` adapter (provenance `DECLARED`). Shared-credential detection within one `key_id`.

Checks
- Restarting with the same config writes no new row. A changed token writes exactly one row. Four concurrent startups write one row (PG).
- No raw token appears anywhere (X6). A missing key gives `credential_ref = null` and the `UPSTREAM_IDENTITY` hop is `UNKNOWN`.
- Key rotation does not raise a shared-credential finding across key IDs.
- The test upstream server captures headers: both match the gateway-generated values, and the decision hash recomputes to the stored decision row.
- An agent sending `X-Governance-*` or `Authorization` in its own request changes nothing upstream. `extra_headers={"Authorization": …}` raises.
- A child execution created via handoff carries its own `execution_id`, and `verified_parent_execution_id` links back.
- Existing `tests/test_agent_runtime.py` passes unmodified.

Gate G3
- [ ] Checks plus X1–X8 pass. Gateway p95 latency unchanged within noise on the existing agent runtime tests.

### M4: Findings and freshness (v4 Phase 4, findings and freshness only)

Tasks
1. `common/governance/findings.py`: pure functions over adapters and paths, with the IAM, AI and cross-domain producers from v4 §12.2 (`OWNER_INACTIVE` per D9). Each finding has a fingerprint, native severity and scale, confidence, completeness, evidence pins, `path_ref` and non-current hops.
2. Migration: `governance_finding_state` (fingerprint, first seen, acknowledged by and when, note).
3. `GET /governance/findings`, `GET /governance/findings/{id}` and `GET /governance/freshness` (per source: last complete collection, latest version, window, derived status and reason, credential-ref availability).

Checks
- Determinism: identical inputs give identical findings and fingerprints across two runs and both databases.
- Every evidence pin resolves to a source row (no dangling pins).
- Severities are never merged: a filter by IAM `HIGH` never returns AI-scale findings.
- Freshness distinguishes `source_incomplete`, `freshness_window_elapsed` and (if materialised) `projection_lag`.
- Aggregates: account-B rows never appear in account-A counts (X8), and hidden-hop paths are not counted.

Gate G4
- [ ] Checks plus X1–X8 pass. A reviewer can trace every finding in the demo dataset to source rows by hand.

### M5: Activity union and cross-domain certification (v4 Phase 4 audit and Phase 5)

Tasks
1. `GET /governance/activity`: a read-time union over the 14 stores with source ID, source order key, source timestamp and the frozen integrity class. No global sequence number.
2. Migration: `agent_certification_items` and `agent_certification_decision_events`, plus a read-only union view with `access_reviews`.
3. Item types `AGENT_OWNERSHIP` and `AGENT_DELEGATION`. Decisions route to `delegation.revoke`, `registry.suspend` and the existing IAM remediation flow. No generic adapter.
4. Separation-of-duties exclusions from v4 §14.4, plus the runtime-identity declarer (B8). Path-status-change acknowledgement, and a `DECLARED`-assurance acknowledgement (B1).
5. Bypass: refuse startup when the bypass is enabled and `APP_ENV` is staging or production. Record `sod_bypassed = true`, visible in `reports/export_audit.py`.

Checks
- `access_reviews` schema and `tests/test_campaign_workflow.py` are unchanged and pass.
- Each SoD role is rejected individually. An IAM reviewer without `AGENT_REVIEWER_GROUP` is rejected.
- A certification attempted after the path status changed is rejected until acknowledged.
- A revoke decision calls the existing delegation revoke, and the gateway then denies the call. This is the end-to-end test.
- An audit export reconstructs each activity row from its source reference. Integrity classes match the frozen table.

Gate G5
- [ ] Checks plus X1–X8 pass. Production bypass refusal is shown by a startup test.

### M6: Authorisation matrix completion and UI (v4 Phase 6)

Tasks
1. Complete the v4 §15 matrix for every endpoint, including the `AGENT_REVIEWER_GROUP` item scope and the agent-owner two-field summary (severity over `CURRENT` T1 paths only, plus `assurance`, audit-logged).
2. A role × endpoint test matrix generated from one table, so a new endpoint without a row fails CI.
3. UI, in priority order: Access Path Explorer, Certification Workspace (extending the existing `ReviewWorkspace` patterns), Risk Center, Identity Explorer, Freshness View. **Cut from V1:** Resource Explorer and a separate Activity Timeline. Extend the existing `AuditWorkspace` with the activity union instead.

Checks
- The role × endpoint matrix passes, and hidden-hop paths are withheld whole: no partial path, no count, no hop length.
- The owner sees exactly two fields. Unresolvable ARN or no current path gives `UNKNOWN`.
- Frontend `vitest` and Playwright `e2e/workspaces.spec.ts` pass, extended with one flow per new view.
- Existing reviewer, campaign, remediation and agent flows pass unchanged.

Gate G6 (V1 done)
- [ ] The v4 §23 definition of done is shown in the browser on the demo dataset for T1, T2-IAM and T2-IdC.
- [ ] Each of the §23 distinctions has a named test.
- [ ] Turning the governance package off (X3 poisoning) leaves enforcement and the existing workflows fully working.

### Deferred (unchanged from v4 §22, plus)
- Verified runtime identity and `ACTS_AS`. The headers from M3 are the correlation hook.
- Materialised `governance_edges` and projection runs, unless G1 forces them.
- Finding suppression workflows, the Resource Explorer, and a dedicated Activity Timeline.
- `IAM_GROUP` as a first-class subject.

### Effort, re-estimated

Using compute-on-read (D1) and the V1 cuts: about **4.5–6.5k** new production lines (down from 5.9–9.2k), 400–700 SQL, and 3.5–5k test lines. Most of the saving comes from projection runs, `INVOKED` materialisation and two dropped views. M1 and M2 (the buyer-gated slice) are about 35% of the total.
