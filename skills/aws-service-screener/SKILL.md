---
name: aws-service-screener
description: Scan authorized AWS accounts and perform evidence-backed AWS Well-Architected reviews from live resource results, code, IaC, architecture context, and interviews. Supports AWS China, standalone summaries, full reviews, quick reviews, pillar-scoped reviews, and externally supplied lens manifests with fail-closed coverage validation.
license: Apache-2.0
compatibility: Needs the complete service-screener repository, Python 3.10+ with requirements.txt in .venv, Node.js ^20.19.0 || >=22.12.0 with npm for the default Cloudscape UI (optional with --no-cloudscape), AWS CLI v2 recommended, AWS credentials for scans, HTTPS for live WA refresh, and terminal/file tools. Install this package with the harness's Agent Skills mechanism (scripts/install_skill.py is a fallback). Scan mode creates and deletes an empty CloudFormation marker stack.
metadata:
  author: comdaze
  version: "4.5"
---

# AWS Service Screener and Well-Architected Review

Use only for accounts, repositories, workloads, and Regions the user is authorized to assess. Treat scan and review outputs as confidential. Never execute remediation without separate approval.

## Prerequisites

Before the first scan in a session, or whenever a scan fails to start, run the read-only checker and act on its result:

```bash
python3 scripts/check_dependencies.py --profile PROFILE --region REGION
```

- **Python**: 3.10+ in `.venv`, with every package in `requirements.txt` installed. The checker verifies versions with the `.venv` interpreter, runs `pip check`, and confirms the uncompressed botocore Lambda model (`scripts/unzip_botocore_lambda_runtime.py`).
- **Cloudscape**: Node.js `^20.19.0 || >=22.12.0`, npm, and `cloudscape-ui/node_modules` matching `package-lock.json` (`npm ci`). This is needed only when Cloudscape is on, which is the default. Pass `--no-cloudscape` to the checker and the launchers for AdminLTE only.
- **Tools**:
  - AWS CLI v2, recommended for `aws sso login`;
  - git;
  - cfn-lint and cfn-guard, only for validating the organization StackSet template.
- **Network**: add `--network` to test HTTPS access to `docs.aws.amazon.com` (WA refresh) and the npm registry (first Cloudscape build).

Report every `FAIL` item with its printed fix and stop until it is resolved. Do not install or upgrade packages, Python, Node.js, or tools without the user's approval. `WARN` items, such as Python 3.9, may proceed once the user is told.

## Route the request

- **scan**: inventory one AWS account and run deterministic checks.
- **batch scan**: validate a CSV profile/account/partition manifest and scan enabled accounts in isolated, bounded parallel workers.
- **organization scan**: discover accounts in one or more AWS Organizations through one source profile per organization, then scan each member account through a just-in-time, auto-refreshing AssumeRole.
- **summary**: regenerate or interpret `summary-report.md/json` without calling AWS.
- **full review**: evaluate every BP in a frozen live WA corpus.
- **quick review**: evaluate every current WA question, without a BP ledger.
- **pillar review**: evaluate every BP in one or more exact workload pillars.
- **lens review**: evaluate every item in an externally acquired, validated lens manifest.
- **monitoring data**: questions about continuous monitoring results (posture, trend, findings, runs) go to the monitoring MCP tools when the harness has them; read `references/monitoring-mcp.md`.

If the mode is ambiguous and materially changes scope, ask which mode the user wants. “Complete”, “full”, or unqualified “WA review” means full review.

## Permission model

The user chooses the permission model; the skill recommends least privilege but does not require it. Read `references/iam-permissions.md` before recommending or changing scanner permissions. When the user has not said which credentials to use, offer the two models once, with the trade-off, and let the user choose:

- **Recommended (least privilege)**: same-account scans use the partition's AWS managed `ReadOnlyAccess`, two extra reads, and `cloudformation:CreateStack`/`DeleteStack` for temporary `ssv2-*` marker stacks. Organization scans use a minimal Identity Center source permission set and the `ServiceScreenerRole` deployed by StackSets.
- **Existing access**: profiles and roles the customer already has, including AdministratorAccess or `OrganizationAccountAccessRole`. Nothing is deployed. The scanner makes the same read calls and gets the same coverage; the cost is a wider blast radius if the session leaks, and no deny on data reads.

Once the user has chosen, follow that choice. Do not refuse an admin profile, and do not repeat the warning on every step. Never ask the user to grant AdministratorAccess for a scan. Deploying `ServiceScreenerRole`, creating a permission set, or changing a trust policy happens only under the recommended model and only with separate approval.

## Scan workflow

1. Establish the profile, account scope, Regions, and optional service subset. Do not broaden scope.
2. Explain that the scanner creates and deletes an empty `ssv2-*` CloudFormation marker stack. It is excluded from CloudFormation findings. Obtain approval unless already authorized.
3. Let the launcher resolve the profile through the project Python/boto3 environment. Batch mode additionally binds the expected account and partition into the scanner process; do not perform a separate credential export.
4. Run the bundled launcher. macOS defaults to sequential mode:
   ```bash
   python3 scripts/run_scan.py \
     --profile PROFILE \
     --regions REGION1,REGION2 \
     --acknowledge-empty-marker-stack
   ```
   The HTML report defaults to Cloudscape, with AdminLTE kept as `index-legacy.html`. Add `--no-cloudscape` for AdminLTE only, for example when Node.js 20.19+/22.12+ is unavailable. `--beta` only adds GenAI buttons and content enrichment, which fetches AWS content over the internet.
5. The run is published to `reports/<run-id>/<account-id>-<profile>/`, and `reports/latest` points at it. The directory holds `html/index.html` (open directly), `report.zip`, `summary-report.*`, `remediation-report.*`, `api-full.json`, and `scan.log`. Earlier runs are never overwritten. A failed run keeps `.scanner-work/` for diagnosis.
6. Report skipped APIs, permission gaps, and unsupported China features. Never represent an unexecuted check as a pass.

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
5. Read `reports/<run-id>/run-summary.json` and `.md`; `reports/latest` points at the newest run. Each account directory uses the same layout as a single scan.

The launcher performs STS identity verification and rejects a profile whose actual account or partition differs from the row. Every account runs under a private work directory, isolating `__fork`, `adminlte`, caches, logs, and `output.zip`. Successful work directories are removed after validated artifacts are published; failed ones are retained for diagnosis. Organization ID and OU are optional reporting metadata, not authorization.

## Organization scan workflow

Use this when the user wants every account, or selected OUs, of an AWS Organization scanned through one source profile per organization. Read `references/iam-permissions.md` first. Every member account needs a role the source profile can assume, named by `role_name`:

- recommended model: `ServiceScreenerRole`, which `usecases/organization-scan/README.zh-CN.md` deploys with StackSets. Never deploy it without separate approval;
- existing-access model: the customer's role, usually `OrganizationAccountAccessRole`. Organizations creates it only in accounts it created, so invited accounts may fail with AccessDenied, and the management account does not have it by default.

1. Copy `assets/organizations.example.csv`. Use one row per organization. Required columns are `profile` (the source profile), `organization_id`, `partition`, and `regions`. Optional columns:
   - `management_account_id`: verified against Organizations.
   - `role_name`: defaults to `ServiceScreenerRole`; set `OrganizationAccountAccessRole` or another existing role for the existing-access model.
   - `organizational_units`: root or OU IDs; child OUs are included.
   - `include_accounts`, `exclude_accounts`.
   - `management_account`: `exclude` (default) or `assume-role` (only when the role exists there). To scan an excluded management account, add it as an account-batch row with a profile that can read it, for example the existing admin source profile.
   - The same scan-scope columns as batch mode.
2. Log in once per source session (`aws sso login --sso-session NAME` for an Identity Center source) and validate the manifest without AWS calls:
   ```bash
   python3 scripts/run_org_scan.py --manifest /path/to/organizations.csv --dry-run
   ```
3. Show the user the read-only account plan. It calls only STS and Organizations read APIs:
   ```bash
   python3 scripts/run_org_scan.py --manifest /path/to/organizations.csv --discover-only
   ```
4. After the user confirms the account list and the marker-stack behaviour, scan:
   ```bash
   python3 scripts/run_org_scan.py \
     --manifest /path/to/organizations.csv \
     --max-concurrent-accounts 2 \
     --acknowledge-empty-marker-stack \
     --continue-on-error
   ```
5. Read `reports/<run-id>/run-summary.md`. It lists per-organization selected and skipped accounts with reasons. `organization-plan.json` records the frozen account plan.
6. If accounts failed, for example because the source SSO session expired, fix the cause and retry only those accounts. A retry resumes from the retained checkpoint when one exists:
   ```bash
   python3 scripts/run_org_scan.py --resume-batch reports/<run-id> --acknowledge-empty-marker-stack
   ```

The runner does not assume roles up front and writes no STS credentials. Each account worker uses a generated assume-role profile that botocore refreshes before the one-hour role-chaining limit. The generated config is deleted when the run ends. Unknown or inactive `include_accounts` fail the run before any scan starts.

## Summary workflow

Prefer structured output over HTML:

- `summary-report.md` / `summary-report.zh-CN.md`: standalone human summary in English and Chinese. It contains no resource names.
- `run-summary.md`: per-account status, plus a "Which report to read" guide: the WA review (when rendered) for fix order, the remediation report for how to fix each R-ID, the summary report for totals and coverage gaps.
- `remediation-report.md` / `remediation-report.zh-CN.md`: an improvement plan in the Well-Architected Tool format. Per pillar, it lists HRI/MRI best practices with links to official implementation guidance. Under each best practice there is one remediation entry per failed check type, with affected counts by Region. The concrete resources are in an appendix. It contains resource identifiers; share it only with resource owners.
- `summary-report.json` → `coverage_gaps`: checks that could not run (for example, services absent from AWS China). Report them as reduced coverage, never as passes.
- `summary-report.json`: harness-readable summary and complete human-review ledger.
- `api-full.json`: detailed resource evidence.

Read `references/output-contract.md`. Regenerate locally with:

```bash
python3 -m utils.SummaryReport reports/latest/<account-dir>/api-full.json
python3 -m utils.RemediationReport reports/latest/<account-dir>/api-full.json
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
  --summary-report reports/latest/<account-dir>/summary-report.json \
  --api-full reports/latest/<account-dir>/api-full.json \
  --repository /path/to/workload/repository \
  --workload-name WORKLOAD \
  --workload-description DESCRIPTION \
  --business-criticality LEVEL \
  --mode full \
  --output-dir reports/latest/<account-dir>/wa-review
```

The command writes:

- `review-packet.json`: hashes and frozen review corpus; no resource names.
- `interview-questionnaire.md`: architecture/process/business questions.
- `interview-answers.template.json`: reusable answer input. Copy it to `interview-answers.json`, complete the answers, and rerun `prepare` with `--interview-answers PATH` so user-stated evidence is hash-bound.
- `wa-review.template.json`: exact machine-readable review shape.

Analyze code/IaC only within the declared repository. Use scanner evidence as `Verified live`, repository evidence as `Observed in code/IaC`, and interview answers as `User stated`. Fill every target row in `wa-review.template.json`.

Every finding must carry a `remediation` object with three required fields and one optional field:

- `steps`: ordered, concrete actions. Keep 3–5 summary steps and reference the remediation-report entry IDs (`R-xxx`) for per-check fixes; do not copy the remediation report into the review. `prepare` binds the `remediation-report.json` beside the summary report (override with `--remediation-report`), so cite only IDs from that file.
- `verification`: how to prove the fix, for example the scanner check that must pass.
- `rollback`: how to undo the change.
- `references` (optional): `https://` links. For `aws-cn`, cite `docs.amazonaws.cn` pages that confirm China availability.

Write the remediation for the target partition. For example, do not tell an AWS China account to use Bedrock or Cognito user pools.

Validate before reporting:

```bash
python3 scripts/wa_review.py validate \
  --review reports/latest/<account-dir>/wa-review/wa-review.json \
  --packet reports/latest/<account-dir>/wa-review/review-packet.json
```

Validation must pass. Missing/extra/duplicate IDs, illegal status, missing evidence, uncovered risk gaps, a risk-matrix mismatch, `Not Implemented` without explicit negative evidence, or an R-ID that the bound remediation report does not contain blocks completion. Regenerating the remediation report after `prepare` also fails validation, because R-IDs can be renumbered; prepare the review again.

Render only after validation:

```bash
python3 scripts/wa_review.py render \
  --review reports/latest/<account-dir>/wa-review/wa-review.json \
  --packet reports/latest/<account-dir>/wa-review/review-packet.json \
  --output reports/latest/<account-dir>/wa-review/wa-review.md
# also writes wa-review.zh-CN.md beside it; use --language en or zh-CN for one file
```

Rendering links every cited R-ID to its entry in `remediation-report.md` (Chinese review: `remediation-report.zh-CN.md`). It also rebuilds the remediation report Markdown of the same language from its JSON, adding a note at the top that the fix order comes from the review. The two files stay separate: the review sets priorities without resource names, and the remediation report holds the per-issue fixes and resource lists.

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
