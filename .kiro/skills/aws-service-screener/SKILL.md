---
name: aws-service-screener
description: Scan authorized AWS accounts and perform evidence-backed AWS Well-Architected reviews from live resource results, code, IaC, architecture context, and interviews. Supports AWS China, standalone summaries, full reviews, quick reviews, pillar-scoped reviews, and externally supplied lens manifests with fail-closed coverage validation.
license: Apache-2.0
compatibility: Requires the complete service-screener repository, Python 3.9+ (3.10+ recommended), installed dependencies, AWS credentials for scans, HTTPS access for live WA refresh, and terminal/file tools. Scan mode creates and deletes an empty CloudFormation marker stack. Agent Skills-compatible harnesses may register this skill folder while executing against the repository.
metadata:
  author: comdaze
  version: "2.0"
---

# AWS Service Screener and Well-Architected Review

Use only for accounts, repositories, workloads, and Regions the user is authorized to assess. Treat scan and review outputs as confidential. Never execute remediation without separate approval.

## Route the request

- **scan**: inventory AWS resources and run deterministic checks.
- **summary**: regenerate or interpret `summary-report.md/json` without calling AWS.
- **full review**: evaluate every BP in a frozen live WA corpus.
- **quick review**: evaluate every current WA question, without a BP ledger.
- **pillar review**: evaluate every BP in one or more exact workload pillars.
- **lens review**: evaluate every item in an externally acquired, validated lens manifest.

If the mode is ambiguous and materially changes scope, ask which mode the user wants. “Complete”, “full”, or unqualified “WA review” means full review.

## Scan workflow

1. Establish the profile, account scope, Regions, and optional service subset. Do not broaden scope.
2. Explain that the scanner creates and deletes an empty `ssv2-*` CloudFormation marker stack. Obtain approval unless already authorized.
3. Verify identity without displaying credentials:
   ```bash
   aws sts get-caller-identity --profile PROFILE --region REGION
   ```
4. Run the bundled launcher. macOS defaults to sequential mode:
   ```bash
   python scripts/run_scan.py \
     --profile PROFILE \
     --regions REGION1,REGION2 \
     --acknowledge-empty-marker-stack
   ```
5. Report skipped APIs, permission gaps, and unsupported China features. Never represent an unexecuted check as a pass.

## Summary workflow

Prefer structured output over HTML:

- `summary-report.md`: standalone human summary.
- `summary-report.json`: harness-readable summary and complete human-review ledger.
- `api-full.json`: detailed resource evidence.

Read `references/output-contract.md`. Regenerate locally with:

```bash
python -m utils.SummaryReport adminlte/aws/<account-id>/api-full.json
```

## WA review workflow

Read and follow these references before assessment:

1. `references/security.md`
2. `references/review-workflow.md`
3. `references/evidence-policy.md`
4. `references/risk-and-reporting.md`
5. `references/lens-guidance.md` when mode is `lens`

Prepare a frozen review packet. Live framework refresh is the default; add `--offline` only when live documentation is unavailable and disclose that fact:

```bash
python scripts/wa_review.py prepare \
  --summary-report adminlte/aws/<account-id>/summary-report.json \
  --api-full adminlte/aws/<account-id>/api-full.json \
  --repository /path/to/workload/repository \
  --workload-name WORKLOAD \
  --workload-description DESCRIPTION \
  --business-criticality LEVEL \
  --mode full \
  --output-dir adminlte/aws/<account-id>/wa-review
```

The command writes:

- `review-packet.json`: hashes and frozen review corpus; no resource names.
- `interview-questionnaire.md`: architecture/process/business questions.
- `interview-answers.template.json`: reusable answer input. Copy it to `interview-answers.json`, complete the answers, and rerun `prepare` with `--interview-answers PATH` so user-stated evidence is hash-bound.
- `wa-review.template.json`: exact machine-readable review shape.

Analyze code/IaC only within the declared repository. Use scanner evidence as `Verified live`, repository evidence as `Observed in code/IaC`, and interview answers as `User stated`. Fill every target row in `wa-review.template.json`.

Validate before reporting:

```bash
python scripts/wa_review.py validate \
  --review adminlte/aws/<account-id>/wa-review/wa-review.json \
  --packet adminlte/aws/<account-id>/wa-review/review-packet.json
```

Validation must pass. Missing/extra/duplicate IDs, illegal status, missing evidence, uncovered risk gaps, a risk-matrix mismatch, or `Not Implemented` without explicit negative evidence blocks completion.

Render only after validation:

```bash
python scripts/wa_review.py render \
  --review adminlte/aws/<account-id>/wa-review/wa-review.json \
  --packet adminlte/aws/<account-id>/wa-review/review-packet.json \
  --output adminlte/aws/<account-id>/wa-review/wa-review.md
```

For a full review, return the rendered report inline as the final response as well as saving the files. Do not replace the BP ledger with a summary. A scanner PASS is supporting evidence, not proof that the full BP is implemented.

## Safety and interpretation

- Distinguish failed check types from unique resources and vulnerabilities.
- Rank findings by exposure, exploitability, data sensitivity, business impact, and likelihood, not scanner count alone.
- Use `Cannot Determine` when evidence is absent or ambiguous.
- Record `partition_applicability` on every finding and remediation. For `aws-cn`, only `Verified in target partition` or `Partition-neutral` remediations may enter Do First/Plan.
- Use `Not Implemented` only with explicit negative evidence or an exhaustive negative mechanical check.
- Do not disclose resource names broadly unless the user requests them.
- Do not upload code, reports, or findings to external services.
- Do not run generated CLI, SSM, IaC, policy, deployment, or deletion actions without explicit approval.
