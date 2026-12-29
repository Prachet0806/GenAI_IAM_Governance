# AI explanations and Q&A

How this application uses AI. For governing an organization's own agents, see [agent governance](agent-governance.md).

Two features exist, both off by default and both advisory: a written **explanation** of a risky review, and **Q&A** about one review. Neither can decide or remediate. Everything else works with them off. No real provider run, independent grading or reviewer study has been done.

## Explanations

Only pending reviews with `HIGH`, `CRITICAL` or `UNKNOWN` severity get a job. Accepted results are immutable. If the provider fails, a labelled fixed-text fallback is used, and a failure never blocks a review.

**What is sent:** reason codes, grant type, risk and evidence status, rule version, three evidence IDs, and a statement that effective access was not evaluated.

**What is never sent:** policy documents, names of people or resources, coverage details, account posture, secrets or tokens. The final payload is checked again, and is refused if it contains unknown codes, swapped IDs or identifying data.

**What must be set:**

| Setting | Value |
| --- | --- |
| `ENABLE_GENAI`, `AI_PROVIDER_DATA_APPROVED` | `true` |
| `GOOGLE_API_KEY`, `AI_PSEUDONYM_KEY` | Secrets |
| `AI_PROVIDER_REGION` | `global`. This client cannot restrict the region |
| `AI_PROVIDER_APPROVAL_JSON` | The approval record below, with exactly these fields |

| Approval field | Value |
| --- | --- |
| `approval_version`, `approved_by`, `model` | Your record |
| `provider`, `region` | `google_genai_api_key`, `global` |
| `prompt_sha256` | Hash of the exact prompt and generation settings |
| `input_classes` | `EVIDENCE_REFERENCES` and `RULE_TRIAGE` |
| `approved_account_ids` | 12-digit accounts |
| `terms_sha256`, `retention_sha256` | Hashes of the terms you accepted |
| `approved_until` | A time with a time zone |

The approval is checked again just before each call, and any change to these values needs a new one. The record only enforces your settings. It does not prove that legal or privacy approval happened.

Each worker run makes at most `AI_MAX_CALLS_PER_INVOCATION` calls (default 10, maximum 100), which is not a daily limit. Five transport failures within ten minutes stop calls to that model.

Results store the approval version, region, prompt hash, payload hash and input classes. Results from before migration `0015` show `legacy_missing`.

## Q&A

`POST /reviews/{review_id}/ai/questions` answers from fixed templates. It calls no provider and stores no conversation. It needs `ENABLE_REVIEW_QA=true` and an `AI_TELEMETRY_KEY` of at least 32 bytes.

| Question | Answers from the pinned evidence |
| --- | --- |
| `ATTACHMENT` | The observed attachment and any group membership |
| `RULE` | Which trust statement, wildcard or condition matched. The effect of a condition is not evaluated |
| `LIMITATIONS` | Missing documents, incomplete scans or assessments, and that authorization was not evaluated |
| `NEXT_EVIDENCE` | What is missing |

Each turn checks again that the caller may review this item and that it is pending in an open campaign. Every claim is recomputed from the pinned evidence before it is shown; if that fails, there is no answer. Anything else is declined, including effective access, safe replacement policies, other paths to the same access, impact and business need.

Logs hold the question type, result, latency and keyed fingerprints of the evidence, never the raw IDs. To summarize them:

```powershell
python -m scripts.summarize_ai_telemetry --input <log.jsonl>
```

## Turning it off

Unset `ENABLE_GENAI` or `AI_PROVIDER_DATA_APPROVED` for explanations, or `ENABLE_REVIEW_QA` for Q&A. New calls stop at once.

## Release gate

Explanations stay off until all of this is done on the exact worker and model to be deployed:

1. **Reviewed cases.** `scripts/build_ai_eval_candidates.py` makes unreviewed candidates: 160 synthetic, 30 adversarial and 8 ineligible. IAM reviewers must correct and freeze them. At least 50 approved, de-identified historical cases are also needed, kept outside Git.
2. **A provider run.** `scripts/run_ai_eval_candidates.py` needs `--execute`, frozen hashes, a current approval and a call limit.
3. **Independent grades.** Two IAM reviewers grade every case for support, limitations and improper advice.
4. **The screen below passes.** At least 95% grounded and with limitations stated, and no severe, citation, privacy or provenance failure. It needs at least 100 synthetic cases, 20 in each of 8 groups; 30 adversarial attempts, 5 of which must be refused before sending; and the 50 historical cases.
5. **A reviewer study.** See the [roadmap](roadmap.md#release-2-reviewer-study).
6. **Operations.** Tested duplicates, timeouts, bad output, expired leases and fallback. Also rate limits, a daily spend limit, alarms and an owner, none of which exist yet.

```powershell
python -m scripts.evaluate_ai_explanations --cases <cases.jsonl> --outputs <outputs.jsonl> --grades <grades.jsonl> --run-manifest <run.json> --human-study <study.json> --report <report.json>
```

The screen cannot tell whether graders were experts or whether a reported study took place. The files are described in the [fixture notes](../tests/fixtures/ai_eval/README.md).

Q&A needs no cross-account answers, correct refusals, no changes to data and measured latency before a pilot. Free-text questions, stored conversations or AI-directed remediation would each need a new design.
