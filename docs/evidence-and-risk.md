# Evidence and risk

What a scan proves, what a review is pinned to, and how severity is decided. The current rule version is `policy-risk-v8`.

**The limit behind everything here:** an attached policy or a trust statement is an observed relationship. It does not prove effective access, business need or safe removal. Permission boundaries, SCPs, RCPs, resource policies and session policies are not assessed.

## Collection and publication

Each scan attempt belongs to one account and one source scope. The scopes are IAM users and groups, IAM roles and trust, Identity Center assignments, and the Identity Center directory. Scopes publish separately, so their snapshots are not one moment in AWS.

1. The scan collects every page and document, then checks the account, identities, coverage, hashes, duplicates and counts.
2. It stores a receipt with the pagination proof, counts and a digest. Observations that are never published are not kept.
3. In one transaction it confirms that it is still the newest attempt, then publishes the snapshot, observations and pointer.

- A failed page or check is never published. A missing policy document can be, shown as `MISSING`.
- A scan that finds nothing must still prove that it read every page.
- A newer failed or running attempt keeps the old publication as history, but blocks new campaigns and live remediation.
- An attempt that was overtaken cannot publish later. Recovery starts a new attempt.
- An admin can invalidate a snapshot. That blocks its use without rewriting it.

| Collection | Publication | Meaning |
| --- | --- | --- |
| `RUNNING` | `NOT_PUBLISHED` | No result yet. A crash can leave this state behind |
| `SUCCEEDED` | `CURRENT_PUBLISHED`, `PREVIOUSLY_PUBLISHED` | Published, then possibly replaced |
| `SUCCEEDED` | `SUPERSEDED_BEFORE_PUBLICATION`, `REJECTED` | The receipt exists, but nothing was published |
| `FAILED` | `NOT_PUBLISHED` | Collection or validation failed |
| `UNKNOWN_LEGACY` | `UNKNOWN_LEGACY` | A row from before migration `0012`, which cannot prove its outcome |

## What a review is pinned to

A source manifest binds the account, scope, snapshot, time window, coverage and hash. A review manifest pins that source manifest, plus the grant, observation, attachment, policy version and hash, assessments and rule version.

- A reviewer decides on the pinned snapshot, even after a newer scan or past `MAX_DISCOVERY_AGE_HOURS`, but not once it is invalidated. Removing the grant still needs it to be in the current eligible snapshot.
- A new campaign waits until pending reviews of the same grants are decided.
- A campaign whose snapshot was invalidated can be cancelled. Its pending reviews become `CANCELLED`, and recorded decisions stay.
- A review of an Identity Center group covers the group. It is not split into one review per member; members are collected by the directory scope.

Manifests are hashed with SHA-256 over canonical JSON: sorted keys, UTF-8, ID order for sets and original order for statements. Duplicate keys and IDs are rejected. Do not change existing stable IDs or rebind an old review.

## Assessment

`common/policy_assessment.py` reads each policy statement on its own and keeps every reason. Only `Version: 2012-10-17` documents in a reviewed shape count as fully supported. Anything else is kept as `UNASSESSED`, `UNSUPPORTED` or `PARTIAL`, and never becomes a reassuring `LOW`. `Deny` statements are recorded but not subtracted.

| Field | Meaning |
| --- | --- |
| `risk_severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN`: concern about the policy text, not effective access |
| `assessment_status` | How much of the document the rules could read |
| `assessment_confidence` | Confidence in the rule result, not a probability of access |
| `evidence_completeness` | Coverage of the source and document, missing items and reasons |
| `manual_review_required`, `reason_codes`, `statement_refs`, `unassessed_surfaces` | Why, and exactly where |

| Pattern | Result |
| --- | --- |
| `Allow` on `Action: "*"` and `Resource: "*"`, no restriction | `CRITICAL`, high confidence in the syntax only |
| Wildcard or known sensitive action | `HIGH`; at most partial, medium confidence if the resource or condition is unresolved |
| Known changing action, or a read action on a broad resource (`*` or `?`) | `MEDIUM`, unless a higher pattern applies |
| Narrow read-only syntax in a complete document | `LOW` |
| Broad or external role trust | `HIGH` for the trust text, not proof that the role can be assumed |
| Specific trust in the same account | `MEDIUM` |
| Missing or invalid document, unknown action, unsupported version, or `Deny` only | `UNKNOWN`, manual review |
| A known concern next to an unsupported statement, condition or `Deny` | Severity stays, confidence drops, manual review |

`risk_level` is an older routing field with `HIGH`, `MEDIUM` and `LOW`. Unknown or incomplete evidence routes to `HIGH`. Screens, the API, AI jobs and exports show `risk_severity`, and use `risk_level` only for old records without one.

## Not yet accepted

Nobody has independently checked the severity table and wording against a labelled set of IAM policies. See the [roadmap](roadmap.md).
