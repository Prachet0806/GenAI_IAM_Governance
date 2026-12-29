# Roadmap

The aim: an administrator collects traceable evidence, a reviewer decides one observed grant with its uncertainty visible, and an auditor can rebuild that decision later. AI is optional and never decides.

## Status

| Part | Built | Still open |
| --- | --- | --- |
| AWS access certification (Release 1) | Yes | Acceptance below |
| AI explanations and review Q&A (Release 2) | Yes, off by default | [AI release gate](ai-governance.md#release-gate) and the reviewer study below |
| [Agent governance](agent-governance.md) | Yes, except usage and cost tracking | Real MCP servers; network isolation |
| [Unified governance](unified-governance.md) | Yes, off by default | [Open checks](unified-governance.md#15-open-checks-and-measurements) |

This is a project, not a product for sale. No buyer or reviewer has been interviewed. The project owner waived the buyer check for unified governance on 2026-12-22. That is not evidence of demand, and it relaxes no other gate.

## Release 1 acceptance

All of these at one commit:

- An administrator, a reviewer and an auditor complete the tasks below in staging, with real sign-in and real AWS.
- Accounts are isolated from each other.
- Independent IAM reviewers check the severity rules against a labelled set of policies.
- CI passes, and accessibility is checked with assistive technology.
- The project owner records a go or no-go decision and the unresolved defects.

| Person | Task, with AI off | Correct result |
| --- | --- | --- |
| Administrator | Inspect complete, failed and invalidated scans; compare two snapshots | Separates collected, published and currently usable; names what changed |
| Reviewer | Decide or escalate direct, group, missing-document and invalidated grants | Names the person, source, policy version, statement and what is unknown |
| Auditor | Rebuild a decision from an export | Traces it alone, and says which old proof is missing |

Record completion, time, errors, missed evidence, and what the person thinks the product proves. A quick wrong decision is a failure. If you want to claim value to buyers, first measure the same cases in their current process, and record cost, volume, alternatives and a named pilot owner.

## Release 2 reviewer study

Compare the plain review screen with the screen plus AI help, in a balanced order across reviewers. Before recruiting, fix the minimum improvement, stop conditions, case selection, number of reviewers and power calculation. The measure is time to a **correct, defensible** review. An independent person scores the answers, and approve or revoke quality is scored only when the business need is known. Stop if the plain screen does better.

## Possible later work

None of this is approved.

| Idea | What it would have to prove |
| --- | --- |
| Policy diffs and Access Analyzer findings | Exact versions, and the scope and limits of outside findings; no claim that a replacement is safe |
| Metrics by account and period | Fixed definitions, scope and coverage; repeatable queries |
| More remediation actions | A deterministic check, independent approval, recovery and staging acceptance for each action |
| Compliance drafts | A named framework and period, exceptions and human sign-off |
| Usage and cost tracking for agents | Not designed |

## Rules for changes

- Applied migrations never change. Add the next number, say how old rows behave, and test SQLite and PostgreSQL.
- A new route needs role and account checks, an entry in the frontend proxy's allowlist, regenerated API types, and tests.
- The product must keep working with every AI feature off.
- Report local, CI, staging and provider results separately, each with its commit.
