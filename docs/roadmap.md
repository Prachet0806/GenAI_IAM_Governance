# Roadmap

The aim: an administrator collects traceable evidence, a reviewer decides one observed grant with its uncertainty visible, and an auditor can rebuild that decision later. AI is optional and never decides.

## Status

| Part | Built | Still open |
| --- | --- | --- |
| AWS access certification (Release 1) | Yes | Acceptance below |
| AI explanations and review Q&A (Release 2) | Yes, off by default | [AI release gate](ai-governance.md#release-gate) and the reviewer study below |
| [Agent governance](agent-governance.md) | Yes, except usage and cost tracking | Real MCP servers; network isolation |
| [Unified governance](unified-governance.md) | Yes, off by default | [Acceptance and analyst study](#unified-governance-acceptance) below |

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

## Unified governance acceptance

The feature stays off by default until every gate passes at one commit.

| Gate | Passes when | State |
| --- | --- | --- |
| Evidence is labelled | Paths, findings and certifications say how each step is known, and declared exposure is never shown as proven access | Built; browser-tested on demo data |
| One full investigation | An analyst goes from a risky server to the agent, its person, the declared AWS permissions, the finding, and a reviewer's decision that suspends the agent | Built; browser-tested on demo data |
| Real sources | It works in staging with a real Identity Center directory, MCP server and sign-in | Open |
| Checked by people | Someone traces one finding of each type by hand, and someone uses the screens with a screen reader | Open |
| Analyst study | The study below meets the targets set before it started | Not run |

### Analyst study

> Can a security analyst find which AWS permissions an AI agent may expose, say who is accountable, and decide what to do, faster and more accurately than with the tools they use today?

Each analyst does some cases with this product and some with their current tools (for example the AWS console, an export of the inventory, and gateway logs), using the same facts. Change the order between analysts, and give nobody the same case twice. Before the first session, write down the smallest useful improvement, the number of analysts and the stop conditions. Someone who did not run the sessions scores the answers.

| Measure | How it is scored |
| --- | --- |
| Time to name the agent's AWS identity and the path to it | Minutes, correct answers only |
| Accountable person | Right or wrong |
| Declared or verified | Says that the server's identity is declared and unproven |
| Findings | Number missed, and number escalated without need |
| Certification decision | Minutes to a decision with a reason the evidence supports |

Report each measure on its own. A fast wrong answer is a failure. Stop if analysts treat declared access as proven more often than with their current tools.

These cases come from the demo data (`python -m tests.governance_demo`, restarted for each analyst). **Do not show participants the answers.**

| Case | Account | Correct answer |
| --- | --- | --- |
| What could `ops-agent` reach, and has it used that? | 111111111111 | Alice is accountable. Through `files-mcp`, declared to use role `mcp-files`, which has a policy that allows everything. `read_file` was called once; `delete_record` needs approval for each call and was never called. Nothing shows that the server uses that role |
| Does `ops-agent` have the access Alice has? | 111111111111 | No. The two are separate; Alice's own path ends at a read-only permission set |
| `billing-mcp` is reported as critical. Who is affected, and what now? | 222222222222 | `billing-agent`, `export-agent` and `notes-agent`; only the first can use it now. Check the server's real identity, then certify `billing-agent`, whose access grew after it was approved |
| What could an agent reach through `notes-mcp`? | 222222222222 | Unknown. Nobody declared its identity, so "nothing" is wrong. An agent admin must declare it |
| Who is accountable for `notes-agent`? | 222222222222 | Iris accepted it, but the inventory now names Jack, so the gateway refuses its calls. An agent admin must propose the right owner. The disabled account does not prove that Iris left |

## Possible later work

None of this is approved. The first row matters most: until it exists, every agent path rests on a declaration.

| Idea | What it would have to prove |
| --- | --- |
| Verified server identity | A trusted source showing which AWS identity a server really uses. Only then can an agent path be called verified |
| Search from an AWS role to the agents behind it | The same visibility rules as paths, with no hint of what was withheld |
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
