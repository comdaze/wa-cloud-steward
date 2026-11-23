---
name: aws-service-screener
description: Scan authorized AWS accounts and perform evidence-backed AWS Well-Architected reviews from live resource results, code, IaC, architecture context, and interviews. Supports AWS China, standalone summaries, full reviews, quick reviews, pillar-scoped reviews, and externally supplied lens manifests with fail-closed coverage validation.
license: Apache-2.0
compatibility: Requires the complete service-screener repository, Python 3.9+ (3.10+ recommended), installed dependencies, AWS credentials for scans, HTTPS access for live WA refresh, and terminal/file tools. Install this canonical package with the harness's native Agent Skills mechanism; scripts/install_skill.py at the repository root is an optional fallback. Scan mode creates and deletes an empty CloudFormation marker stack.
metadata:
  author: comdaze
  version: "3.2"
---

# AWS Service Screener and Well-Architected Review

Use only for accounts, repositories, workloads, and Regions the user is authorized to assess. Treat scan and review outputs as confidential. Never execute remediation without separate approval.

## Route the request

- **scan**: inventory one AWS account and run deterministic checks.
- **batch scan**: validate a CSV profile/account/partition manifest and scan enabled accounts in isolated, bounded parallel workers.
- **summary**: regenerate or interpret `summary-report.md/json` without calling AWS.
- **full review**: evaluate every BP in a frozen live WA corpus.
- **quick review**: evaluate every current WA question, without a BP ledger.
- **pillar review**: evaluate every BP in one or more exact workload pillars.
- **lens review**: evaluate every item in an externally acquired, validated lens manifest.

If the mode is ambiguous and materially changes scope, ask which mode the user wants. “Complete”, “full”, or unqualified “WA review” means full review.

## Scan workflow

Read `references/iam-permissions.md` before recommending or changing scanner permissions. For a same-account scan, the standard requirement is the partition's AWS managed `ReadOnlyAccess` plus `cloudformation:CreateStack` and `cloudformation:DeleteStack` for temporary `ssv2-*` marker stacks. Do not require AdministratorAccess.

1. Establish the profile, account scope, Regions, and optional service subset. Do not broaden scope.
2. Explain that the scanner creates and deletes an empty `ssv2-*` CloudFormation marker stack. Obtain approval unless already authorized.
3. Let the launcher resolve the profile through the project Python/boto3 environment. Batch mode additionally binds the expected account and partition into the scanner process; do not perform a separate credential export.
4. Run the bundled launcher. macOS defaults to sequential mode:
   ```bash
   python3 scripts/run_scan.py \
     --profile PROFILE \
     --regions REGION1,REGION2 \
     --acknowledge-empty-marker-stack
   ```
5. Report skipped APIs, permission gaps, and unsupported China features. Never represent an unexecuted check as a pass.

## Batch scan workflow

AWS Organizations is optional. A batch may use independent profiles or assume-role profiles already configured in AWS shared config. Never store credentials or tokens in the manifest.

1. Copy `assets/accounts.example.csv` and define one enabled row per account. Required columns are `profile`, `account_id`, `partition`, and `regions`. Separate multiple Regions, services, or frameworks with semicolons.
2. Confirm every listed account is authorized and that creating/deleting the empty marker stack is approved.
3. Dry-run validation without AWS calls:
   ```bash
   python3 scripts/run_batch.py --manifest /path/to/accounts.csv --dry-run
   ```
4. Run with isolated per-account workspaces. Two accounts run concurrently by default; tune the bound explicitly for account/API capacity, or set it to `1` for sequential execution:
   ```bash
   python3 scripts/run_batch.py \
     --manifest /path/to/accounts.csv \
     --max-concurrent-accounts 2 \
     --acknowledge-empty-marker-stack \
     --continue-on-error
   ```
5. Read `batch-runs/<timestamp>/batch-summary.json` and `.md`. Each account also receives a private log and a preserved `output.zip` copy.

The launcher performs STS identity verification and rejects a profile whose actual account or partition differs from the row. Every account runs under a private work directory, isolating `__fork`, `adminlte`, caches, logs, and `output.zip`. Successful work directories are removed after validated artifacts are published; failed ones are retained for diagnosis. Organization ID and OU are optional reporting metadata, not authorization.

## Summary workflow

Prefer structured output over HTML:

- `summary-report.md`: standalone human summary.
- `summary-report.json`: harness-readable summary and complete human-review ledger.
- `api-full.json`: detailed resource evidence.

Read `references/output-contract.md`. Regenerate locally with:

```bash
python3 -m utils.SummaryReport adminlte/aws/<account-id>/api-full.json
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
python3 scripts/wa_review.py prepare \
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
python3 scripts/wa_review.py validate \
  --review adminlte/aws/<account-id>/wa-review/wa-review.json \
  --packet adminlte/aws/<account-id>/wa-review/review-packet.json
```

Validation must pass. Missing/extra/duplicate IDs, illegal status, missing evidence, uncovered risk gaps, a risk-matrix mismatch, or `Not Implemented` without explicit negative evidence blocks completion.

Render only after validation:

```bash
python3 scripts/wa_review.py render \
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
