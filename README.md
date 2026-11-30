[中文版](./README.zh-CN.md)

# Service Screener for AWS Global and China

Resource scanning, risk summaries, and evidence-backed AWS Well-Architected Reviews for both:

- commercial AWS Regions in the `aws` partition
- AWS China Regions in the `aws-cn` partition: Beijing (`cn-north-1`) and Ningxia (`cn-northwest-1`)

This project tracks [AWS Samples Service Screener v2](https://github.com/aws-samples/service-screener-v2) and adds:

- partition-aware Regions, endpoints, ARNs, and cross-account roles
- single-account and CSV-based multi-account scans
- HTML, Excel, JSON, and standalone Markdown reports
- a live AWS Well-Architected Framework catalog
- Cloud Foundations plus all six WA workload pillars
- architecture, process, and business interview questionnaires
- Full, Quick, Pillar, and Lens review modes
- the `/aws-service-screener` Agent Skill for Kiro and compatible harnesses
- fail-closed coverage, evidence, risk, and AWS China applicability validation

> **Security notice:** Reports contain account IDs, resource names, and unresolved security findings. Keep them in access-controlled storage. Never host them on the public internet.

## Install the Skill first

The repository contains one canonical, vendor-neutral Agent Skills package:

```text
skills/aws-service-screener/
```

Clone the complete repository, then use your harness's native Skill installer or import UI and select that directory. The harness is responsible for copying or registering the package in its own discovery location.

- **Claude Code:** install or register the local `skills/aws-service-screener/` directory with Claude's Skill mechanism.
- **Codex:** use the native Skill installer and point it at the local directory or repository Skill path.
- **WorkBuddy:** use **Upload Skill** or its local Skill import and select the canonical package.
- **Kiro:** install it as a project/user Skill or reference the canonical `SKILL.md` from a custom agent.
- **Other harnesses:** import the same directory when they support the Agent Skills `SKILL.md` format.

The Skill executes repository code, so installing only the Skill while deleting or hiding the repository will not work. The harness needs filesystem and terminal access to the complete checkout.

### Optional fallback installer

If a harness does not provide a convenient native installer, use the repository helper:

```bash
python3 scripts/install_skill.py --target kiro --scope project
python3 scripts/install_skill.py --target claude --scope project
python3 scripts/install_skill.py --target codex --scope project
python3 scripts/install_skill.py --target workbuddy --scope project

# Any other discovery directory
python3 scripts/install_skill.py \
  --target custom \
  --destination /path/to/harness/skills
```

Use `--scope user` for a user-wide installation and `--replace` to update a copy previously installed by this helper. It writes `_install.json` so the copied Skill can resolve the complete repository. The helper defaults are:

| Harness | Project installation | User installation |
|---|---|---|
| Kiro | `.kiro/skills/aws-service-screener` | `~/.kiro/skills/aws-service-screener` |
| Claude Code | `.claude/skills/aws-service-screener` | `~/.claude/skills/aws-service-screener` |
| Codex | `.agents/skills/aws-service-screener` | `~/.agents/skills/aws-service-screener` |
| WorkBuddy | `workbuddy/skills/aws-service-screener` | `~/.workbuddy/skills/aws-service-screener` |

Discovery paths can evolve. Prefer the harness's current native documentation and use `--destination` when its path differs. See [Kiro Skills](https://kiro.dev/docs/skills.md), [Claude Agent Skills](https://platform.claude.com/docs/en/agent-sdk/skills), [Codex Skills](https://developers.openai.com/codex/skills), and [WorkBuddy Skills](https://intl.cloud.tencent.com/ind/document/product/1316/84503).

Restart or open a new harness session after installation. Invoke the Skill by name through that harness's normal interface. For Kiro:

```text
/aws-service-screener
```

Example requests:

```text
Use the bjs profile to scan Beijing and Ningxia. Do not remediate anything.
```

```text
Use accounts.csv to scan every enabled account. Continue after failed rows. Do not remediate anything.
```

```text
Perform a full WA review of the latest scan. Analyze available IaC and use Cannot Determine when evidence is missing.
```

## Run a scan yourself

You do **not** need to install the Agent Skill when you want to run the scanner manually. Complete these steps from a terminal.

### 1. Clone and prepare the environment

```bash
git clone https://github.com/comdaze/service-screener-agent-skill.git
cd service-screener-agent-skill
umask 077

python3 -m venv .venv            # use Python 3.10+, for example python3.12
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python scripts/unzip_botocore_lambda_runtime.py
python3 skills/aws-service-screener/scripts/check_dependencies.py
```

The repository is private, so GitHub authentication must already be configured.

### 2. Prepare an AWS profile

Use a temporary or federated profile whenever possible. The profile must resolve to the account you intend to scan. Do not put credentials in this repository or in a batch CSV.

```bash
aws configure list-profiles
aws sts get-caller-identity --profile PROFILE --region REGION
```

For AWS China, the returned ARN must start with `arn:aws-cn:`. For commercial AWS, it starts with `arn:aws:`.

### 3. Grant scanner permissions

The role behind the profile needs:

- the partition's AWS managed `ReadOnlyAccess` policy
- `cloudformation:CreateStack`
- `cloudformation:DeleteStack`

AdministratorAccess is not required. The two CloudFormation actions manage only the scanner's temporary empty `ssv2-*` marker stack. This is the recommended least-privilege setup; an existing broader role, including AdministratorAccess, also works if you prefer it. See [AWS permissions](#aws-permissions).

### 4. Run the scan

AWS China, Beijing and Ningxia:

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile PROFILE \
  --regions cn-north-1,cn-northwest-1 \
  --acknowledge-empty-marker-stack
```

Commercial AWS example:

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile PROFILE \
  --regions us-east-1,us-west-2 \
  --acknowledge-empty-marker-stack
```

The launcher uses `.venv` automatically. On macOS it selects sequential mode to avoid process-pool stalls. A full account can take tens of minutes or longer.

### 5. Read the reports

Every run gets its own directory under `reports/`, and `reports/latest` points at the newest run. Earlier runs are never overwritten. `<account-dir>` is `<account-id>-<profile>`:

```text
reports/latest/run-summary.md
reports/latest/<account-dir>/html/index.html
reports/latest/<account-dir>/summary-report.md
reports/latest/<account-dir>/remediation-report.zh-CN.md
```

The end of `run-summary.md` explains what each report is for. To remediate, start with `wa-review/wa-review.md` when a Well-Architected review exists: it sets the fix order, and each R-ID it cites links to the fix and resource list in `remediation-report.md`. Without a review, work through the remediation report pillar by pillar, high risk issues (HRI) first.

Open the HTML report locally:

```bash
open reports/latest/<account-dir>/html/index.html       # macOS
xdg-open reports/latest/<account-dir>/html/index.html   # Linux desktop
```

Do not upload the report to a public website. The temporary marker stack is deleted automatically; if deletion fails, the scan exits with an error and identifies the stack in its log. CloudFormation checks skip marker stacks, and warn when they find more than one, which means earlier scans left theirs behind.

## Contents

- [Run a scan yourself](#run-a-scan-yourself)
- [How it works](#how-it-works)
- [Installation](#installation)
- [AWS permissions](#aws-permissions)
- [Single-account scans](#single-account-scans)
- [Multi-account batch scans](#multi-account-batch-scans)
- [Report outputs](#report-outputs)
- [Well-Architected Reviews](#well-architected-reviews)
- [Agent Skill](#agent-skill)
- [Common options](#common-options)
- [Limitations and interpretation](#limitations-and-interpretation)
- [Development and validation](#development-and-validation)

## How it works

The project contains two complementary systems.

### Service Screener

Service Screener calls AWS `Describe`, `Get`, and `List` APIs to inventory resources and run deterministic configuration checks. Use it to:

- inspect live AWS accounts
- repeat scans on a schedule
- identify affected resources
- compare posture before and after remediation
- provide `Verified live` evidence to a WA Review

### Well-Architected Review

The review workflow combines scanner results, source code, IaC, architecture descriptions, and interview answers. It evaluates every item in a frozen current WA corpus and produces:

- one supported status for every Question and BP
- architecture, process, and business evidence gaps
- Impact × Likelihood risk ratings
- cross-pillar trade-offs
- an Eisenhower-prioritized remediation plan

A scanner `PASS` is supporting evidence. It does not prove that the complete WA best practice is implemented.

## Installation

### Prerequisites

| Component | Needed for | Version |
|---|---|---|
| macOS or Linux, including EC2 | Everything. AWS China has no CloudShell. | Windows is untested |
| Python | Scanner and skill launchers | 3.10 or later. 3.9 still runs, but boto3 stopped supporting it on 2026-04-29 |
| Python packages in `requirements.txt` | Scanner | See the table below |
| Node.js and npm | Cloudscape UI, on by default | Node `^20.19.0 \|\| >=22.12.0` (see `cloudscape-ui/.nvmrc`). Not needed with `--no-cloudscape` |
| AWS CLI v2 | `aws sso login`, StackSet deployment script | Recommended |
| git | Cloning and updating the repository | Any recent version |
| cfn-lint, cfn-guard | Only for validating the organization StackSet template | cfn-lint 1.61.0, cfn-guard 3.3.0 (tested) |
| AWS credentials | Scans | A shared-config profile per account. AWS China needs separate `aws-cn` credentials |

Python packages (`requirements.txt`):

| Package | Used by |
|---|---|
| `boto3` (≥1.35) | All AWS API calls |
| `packaging` | Engine version comparisons (ElastiCache) |
| `XlsxWriter`, `openpyxl` | `workItem.xlsx` and the Findings page |
| `requests` | Service checks that call public endpoints |
| `multiprocess` | Process pool on macOS |
| `python-dateutil` | IAM credential age checks |
| `feedparser`, `bleach` | Content enrichment (`--beta`) |
| `simple-term-menu` | `scripts/organizationAccountsInit.py` account picker |
| `netaddr` | Declared upstream; not imported by the current code |
| `pytest`, `hypothesis`, `beautifulsoup4` | Tests only |

Cloudscape packages (`cloudscape-ui/package-lock.json`, installed with `npm ci`):
- React 18 and `react-router-dom`;
- `@cloudscape-design/components` and `@cloudscape-design/global-styles`;
- `recharts`;
- Vite 8 and `vite-plugin-singlefile`, which build the single-file report.

Vite's native bundler binding installs only on the supported Node versions above.

Network access:
- the AWS service endpoints of the scanned partition;
- `docs.aws.amazon.com` for the WA catalog drift check and live WA reviews;
- the npm registry for the first Cloudscape build. In mainland China, `npm config set registry https://registry.npmmirror.com` can help.

### Check prerequisites

`scripts/check_dependencies.py` checks everything above without installing or changing anything. It runs with any Python 3.8+, and inspects packages with the project `.venv` interpreter, which is the one the launchers use:

```bash
python3 skills/aws-service-screener/scripts/check_dependencies.py
python3 skills/aws-service-screener/scripts/check_dependencies.py --profile bjs --region cn-north-1 --network
python3 skills/aws-service-screener/scripts/check_dependencies.py --no-cloudscape   # Node.js becomes optional
python3 skills/aws-service-screener/scripts/check_dependencies.py --build-cloudscape --json
```

Each failed or warning item prints the fix command. The script exits with status 1 when a required check fails. `--profile` only calls STS `GetCallerIdentity`, and `--network` only sends HTTPS GET requests to the two public hosts above.

### Install Python dependencies

```bash
git clone https://github.com/comdaze/service-screener-agent-skill.git
cd service-screener-agent-skill

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python scripts/unzip_botocore_lambda_runtime.py
```

The repository is private, so configure GitHub SSH or HTTPS authentication before cloning.

### Cloudscape UI

The skill launchers generate Cloudscape by default, and the AdminLTE report is always generated beside it as `index-legacy.html`. The scanner installs and builds the frontend automatically; to prepare it in advance:

```bash
cd cloudscape-ui
npm ci
npm run build
cd ..
```

If Node.js is missing or the build fails, the scan still succeeds with AdminLTE as `index.html`, and the run summary flags the missing Cloudscape UI. Use `--no-cloudscape` (or `cloudscape=false` in a manifest) to skip the build.

## AWS permissions

### Existing reports and WA Reviews

The following local operations require no AWS IAM permissions:

- regenerate a standalone summary
- prepare a Full, Quick, Pillar, or Lens Review from existing scan files
- validate or render a completed WA Review

A live WA catalog refresh only needs outbound HTTPS access to public `docs.aws.amazon.com` documentation.

### Scan one account

Recommended: a dedicated temporary or federated role with the permissions below. This is best practice, not a requirement. An existing role with broader permissions, including `AdministratorAccess`, also works: the scanner makes the same read calls either way, and a broader role only widens what a leaked session could do.

Attach the partition's AWS managed `ReadOnlyAccess` policy:

```text
AWS China:    arn:aws-cn:iam::aws:policy/ReadOnlyAccess
Commercial:   arn:aws:iam::aws:policy/ReadOnlyAccess
```

Add only these write actions for the temporary empty CloudFormation marker stack:

```text
cloudformation:CreateStack
cloudformation:DeleteStack
```

The scanner creates an empty stack named `ssv2-*` for audit history. Its template creates no resources. The scanner requests deletion in a `finally` block and returns failure if the DeleteStack API call fails.

Some checks can remain unavailable because of:

- a missing API in the target Region
- an AWS China service or feature difference
- Support Plan restrictions
- an SCP, permissions boundary, or explicit Deny

Treat these cases as reduced coverage. Do not grant administrator access merely to make checks appear successful.

See:

```text
skills/aws-service-screener/references/iam-permissions.md
```

### Cross-account access

An assume-role profile should follow these rules:

- the source principal can call `sts:AssumeRole` only on the named scanner role
- the target role trusts only the intended source principal
- use an ExternalId when appropriate
- attach `ReadOnlyAccess` plus marker-stack permissions to the target role
- never allow `sts:AssumeRole` on `*`
- never store access keys, secret keys, session tokens, passwords, or ExternalIds in the batch CSV

## Single-account scans

The Skill launcher selects the project virtual environment and defaults to sequential execution on macOS to avoid process-pool stalls.

### Scan all default services in Beijing and Ningxia

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --acknowledge-empty-marker-stack
```

### Scan selected services

```bash
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --services ec2,s3,iam,rds,lambda \
  --frameworks WA \
  --acknowledge-empty-marker-stack
```

### HTML UI options

Cloudscape is on by default. `--beta` is a separate switch: it adds the GenAI buttons on AdminLTE service pages and content enrichment, which fetches AWS best-practice content during the scan.

```bash
# AdminLTE only, no Node.js build
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --no-cloudscape \
  --acknowledge-empty-marker-stack

# Cloudscape plus beta features
python3 skills/aws-service-screener/scripts/run_scan.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --beta \
  --acknowledge-empty-marker-stack
```

When you run `python main.py` directly, Cloudscape follows `--beta` as it does upstream, unless you pass `--cloudscape 1` or `--cloudscape 0`.

### Run the scanner directly

```bash
source .venv/bin/activate
python -u main.py \
  --profile bjs \
  --regions cn-north-1,cn-northwest-1 \
  --resume 0 \
  --sequential 1
```

Direct runs use the same global scan lock as Skill and batch runs.

## Multi-account batch scans

AWS Organizations is optional. Each row can use either:

- a direct AWS profile for one account
- an assume-role profile already configured in `~/.aws/config`

Organizations becomes useful at scale for account/OU inventory, StackSets-based role deployment, and centralized security governance. It is not required to execute the batch.

To create the least-privilege `ServiceScreenerRole` across target OUs in an AWS China Organization, use the [Organizations StackSets deployment guide](./usecases/organization-scan/README.zh-CN.md). It includes a plan-only-by-default deployment script, automatic coverage for new accounts, update, verification, rollback, and troubleshooting procedures.

An Identity Center role assuming a target role is role chaining, so each target session is limited to one hour. The [organization scan](#organization-scans) runner assumes just in time per account through refreshable credentials. The legacy `--crossAccounts 1` path caches fixed STS credentials and is not suitable when queue time or one account scan can exceed one hour.

### Create the manifest

```bash
cp skills/aws-service-screener/assets/accounts.example.csv accounts.csv
chmod 600 accounts.csv
```

| Column | Required | Purpose |
|---|---:|---|
| `enabled` | No | Whether to execute the row |
| `profile` | Yes | AWS shared-config or assume-role profile |
| `account_id` | Yes | Expected 12-digit account ID |
| `partition` | Yes | `aws` or `aws-cn` |
| `regions` | Yes | Semicolon-separated Regions |
| `services` | No | `DEFAULT` or semicolon-separated services |
| `frameworks` | No | `DEFAULT`, `WA`, or other configured frameworks |
| `beta` | No | GenAI buttons and content enrichment (default `false`) |
| `cloudscape` | No | Generate the Cloudscape UI (default `true`) |
| `disable_custom_pages` | No | Whether to skip TA/COH and custom pages |
| `worker_counts` | No | Worker count within one account scan |
| `output_name` | No | Unique batch output directory name |
| `organization_id` | No | Reporting metadata only |
| `organizational_unit` | No | Reporting metadata only |
| `notes` | No | Operator notes |

Example:

```csv
enabled,profile,account_id,partition,regions,services,frameworks,beta,disable_custom_pages,worker_counts,output_name,organization_id,organizational_unit,notes
true,bjs-prod,111122223333,aws-cn,cn-north-1;cn-northwest-1,DEFAULT,DEFAULT,false,false,4,china-prod,o-example,ou-example-prod,Production account
true,bjs-dev,444455556666,aws-cn,cn-north-1;cn-northwest-1,ec2;s3;iam;lambda,WA,false,true,2,china-dev,o-example,ou-example-dev,Development account
```

The parser allows only documented columns and rejects common credential columns.

### Validate without AWS calls

```bash
python3 skills/aws-service-screener/scripts/run_batch.py \
  --manifest ./accounts.csv \
  --dry-run
```

### Run the batch

```bash
python3 skills/aws-service-screener/scripts/run_batch.py \
  --manifest ./accounts.csv \
  --max-concurrent-accounts 2 \
  --acknowledge-empty-marker-stack \
  --continue-on-error
```

Two account scans run concurrently by default. Set `--max-concurrent-accounts` to match local CPU/memory and AWS API capacity, or set it to `1` for sequential execution.

The launcher:

1. resolves each profile through the project boto3 environment
2. verifies the actual STS account and ARN partition
3. binds the expected account and partition into the scanner process
4. gives each account a private workspace for `__fork`, reports, caches, logs, and `output.zip`, deleted after success
5. runs up to `--max-concurrent-accounts` account rows at once
6. validates the account and Regions in the generated summary
7. publishes an account report only after validation succeeds

Output layout, shared by single-account, batch, and organization runs:

```text
reports/
├── latest -> <run-id>
└── <run-id>/
    ├── run-summary.json / run-summary.md
    ├── organization-plan.json            # organization runs only
    └── <output-name>/                    # single scans: <account-id>-<profile>
        ├── html/index.html               # extracted HTML report; open directly
        ├── report.zip                    # the same report for sharing
        ├── summary-report.json / .md / .zh-CN.md
        ├── remediation-report.json / .md / .zh-CN.md
        ├── api-full.json
        ├── scan.log
        └── wa-review/                    # created by wa_review.py
```

Run IDs include microseconds and a random suffix. Reusing an explicit `--output-dir` is rejected. Run directories are `0700`; files are `0600`. A failed account keeps its `.scanner-work/` directory for diagnosis and resume.

## Organization scans

An organization scan uses one source profile per AWS Organization, normally an Identity Center permission set in the management or delegated-administrator account. The runner discovers accounts through Organizations, then assumes the member role (`role_name`, default `ServiceScreenerRole`) in each member account only when that account's worker starts.

Choose one of two permission models:

- **Recommended (least privilege)**: deploy `ServiceScreenerRole` and use a minimal source permission set, as described below.
- **Existing access**: if the organization already uses an admin permission set in the management account and `OrganizationAccountAccessRole` in member accounts, set `role_name=OrganizationAccountAccessRole` and use that admin profile as the source. Nothing is deployed. Organizations creates that role only in accounts it created, so invited accounts may fail with AccessDenied, and the management account does not have it by default.

Prerequisites for the recommended model:

- Every member account has `ServiceScreenerRole`. The [Organizations StackSets deployment guide](./usecases/organization-scan/README.zh-CN.md) deploys it.
- The source permission set needs these permissions and nothing more:
  - `organizations:DescribeOrganization` and `organizations:ListAccounts`.
  - `organizations:ListParents` when filtering by OU.
  - `sts:AssumeRole` on the member `ServiceScreenerRole`.

```bash
cp skills/aws-service-screener/assets/organizations.example.csv organizations.csv
chmod 600 organizations.csv
```

| Column | Required | Purpose |
|---|---:|---|
| `profile` | Yes | Source profile for the organization |
| `organization_id` | Yes | Expected organization, verified with `DescribeOrganization` |
| `partition` | Yes | `aws` or `aws-cn` |
| `regions` | Yes | Semicolon-separated Regions |
| `management_account_id` | No | Expected management account, verified when set |
| `role_name` | No | Member role name, default `ServiceScreenerRole`; for example `OrganizationAccountAccessRole` with existing access |
| `organizational_units` | No | Root or OU IDs including child OUs; empty means the whole organization |
| `include_accounts` | No | Scan only these accounts. Unknown or non-ACTIVE accounts fail the run |
| `exclude_accounts` | No | Accounts to skip |
| `management_account` | No | `exclude` (default) or `assume-role` |
| `services`, `frameworks`, `beta`, `cloudscape`, `disable_custom_pages`, `worker_counts` | No | Same as the account manifest |
| `output_prefix` | No | Prefix for account output directories, default the organization ID |

The management account is excluded by default because neither service-managed StackSets nor Organizations put a member role there. If you deploy the same role there separately, use `management_account=assume-role`. You can also scan it as a normal account-batch row with its own profile: a read-only permission set, or the existing admin source profile.

```bash
aws sso login --sso-session org-a

# Validate only; no AWS calls
python3 skills/aws-service-screener/scripts/run_org_scan.py --manifest ./organizations.csv --dry-run

# Read-only STS and Organizations calls; prints accounts to scan and to skip
python3 skills/aws-service-screener/scripts/run_org_scan.py --manifest ./organizations.csv --discover-only

# Scan
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --manifest ./organizations.csv \
  --max-concurrent-accounts 2 \
  --acknowledge-empty-marker-stack \
  --continue-on-error
```

For each account, the runner writes a generated assume-role profile with `source_profile`, `role_arn`, and `duration_seconds = 3600`. The profiles go into a private temporary copy of your AWS config. That copy contains no credential values and is deleted when the run ends. Botocore resolves each profile into refreshable AssumeRole credentials, so:

- queued accounts never start with an expired session;
- one account scan longer than an hour renews its role session before expiry, as long as the source Identity Center session is valid.

The batch directory also contains these files:

- `organization-plan.json`: the frozen account plan, with skip reasons.
- `run-summary.md`: per-organization totals and the accounts to retry.

After fixing a failure, for example with a new `aws sso login`, retry only the accounts that did not succeed. Accounts with a retained checkpoint resume from it:

```bash
python3 skills/aws-service-screener/scripts/run_org_scan.py \
  --resume-batch reports/<run-id> \
  --acknowledge-empty-marker-stack
```

## Report outputs

The skill launchers (`run_scan.py`, `run_batch.py`, `run_org_scan.py`) publish each account to `reports/<run-id>/<account-dir>/` using the layout under [Run the batch](#run-the-batch). The HTML pages are in `html/aws/<account-id>/`. The report files below are also copied into the account directory. Running `python main.py` directly keeps the upstream behaviour and writes `adminlte/aws/<account-id>/` and `output.zip`.

| File | Purpose |
|---|---|
| `index.html` | HTML report entry point |
| `<service>.html` | Service-level findings |
| `WA.html` | Current WA catalog and automated evidence mapping |
| `workItem.xlsx` | Excel work items |
| `api-full.json` | Detailed checks and affected-resource evidence |
| `summary-report.md` | Standalone human-readable summary |
| `summary-report.zh-CN.md` | The same summary with Chinese headings and labels; check titles stay in English |
| `remediation-report.md` / `.zh-CN.md` | Improvement plan in the AWS Well-Architected Tool format: per pillar, HRI/MRI best practices with links to official implementation guidance. Under each, one remediation entry per failed check type (issue, change impact, command template, affected counts by Region). Affected resources are in an appendix. Contains resource identifiers |
| `summary-report.json` | Stable harness-readable summary, including `coverage_gaps` for checks that could not run |
| `report-ui.json` | Which HTML UIs were generated (Cloudscape and/or AdminLTE) |
| `slow_checks.log` | Slow check diagnostics |
| `error.txt` | Non-fatal internal errors, when present |

The standalone summary does not copy resource names into top-level findings. Detailed names remain in `api-full.json`.

After successful Summary/WA generation, permissions are:

```text
reports/<run-id>/          0700
account report files       0600
wa-review/*                0600
```

Files created before Summary generation can inherit the shell umask if a scan is interrupted. Use `umask 077` before sensitive scans. Batch outputs and completed Summary/WA artifacts enforce owner-only permissions again.

Open the HTML report:

```bash
open reports/latest/<account-dir>/html/index.html       # macOS
xdg-open reports/latest/<account-dir>/html/index.html   # Linux desktop
```

Regenerate the summary and remediation reports without AWS access:

```bash
source .venv/bin/activate
python -m utils.SummaryReport reports/latest/<account-dir>/api-full.json
python -m utils.RemediationReport reports/latest/<account-dir>/api-full.json
```

## Well-Architected Reviews

| Mode | Coverage |
|---|---|
| `full` | Every Question and BP in the frozen corpus |
| `quick` | Every Question, without a BP ledger |
| `pillar` | Every Question and BP in exact selected pillars |
| `lens` | Every item in an externally acquired and validated lens manifest |

The default path downloads and freezes the official live TOC:

```text
https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json
```

Offline mode can use only the repository's validated catalog:

```text
frameworks/WA/catalog.json
```

### Prepare a Full Review

```bash
python3 skills/aws-service-screener/scripts/wa_review.py prepare \
  --summary-report reports/latest/<account-dir>/summary-report.json \
  --api-full reports/latest/<account-dir>/api-full.json \
  --repository /path/to/workload/repository \
  --workload-name "Workload name" \
  --workload-description "Business purpose and architecture scope" \
  --business-criticality high \
  --mode full \
  --output-dir reports/latest/<account-dir>/wa-review
```

Generated artifacts:

```text
wa-review/
├── corpus-source.json
├── review-packet.json
├── interview-questionnaire.md
├── interview-answers.template.json
└── wa-review.template.json
```

### Bind completed interview answers

Repeat every original scope argument when preparing a new packet:

```bash
cp reports/latest/<account-dir>/wa-review/interview-answers.template.json \
   reports/latest/<account-dir>/wa-review/interview-answers.json
chmod 600 reports/latest/<account-dir>/wa-review/interview-answers.json

python3 skills/aws-service-screener/scripts/wa_review.py prepare \
  --summary-report reports/latest/<account-dir>/summary-report.json \
  --api-full reports/latest/<account-dir>/api-full.json \
  --repository /path/to/workload/repository \
  --interview-answers reports/latest/<account-dir>/wa-review/interview-answers.json \
  --workload-name "Workload name" \
  --workload-description "Business purpose and architecture scope" \
  --business-criticality high \
  --mode full \
  --output-dir reports/latest/<account-dir>/wa-review
```

### Status and evidence rules

Each Question and BP uses exactly one status:

```text
Implemented
Partially Implemented
Not Implemented
Not Applicable
Cannot Determine
```

Allowed evidence provenance:

```text
Verified live
Observed in code/IaC
User stated
Not observed within declared scope
Cannot determine
```

The validator requires:

- `Cannot Determine` when evidence is absent or inconclusive
- explicit negative evidence for `Not Implemented`
- valid frozen repository paths and line ranges for code evidence
- existing service/check IDs for scanner evidence
- a bound non-empty answer for interview evidence
- Question status and risk consistent with BP rollups
- every risk-bearing BP covered by a matching Finding
- an Impact × Likelihood risk result
- AWS China remediation marked `Verified in target partition` or `Partition-neutral`

### Validate and render

After an authorized harness fills `wa-review.json`:

```bash
python3 skills/aws-service-screener/scripts/wa_review.py validate \
  --review reports/latest/<account-dir>/wa-review/wa-review.json \
  --packet reports/latest/<account-dir>/wa-review/review-packet.json

python3 skills/aws-service-screener/scripts/wa_review.py render \
  --review reports/latest/<account-dir>/wa-review/wa-review.json \
  --packet reports/latest/<account-dir>/wa-review/review-packet.json \
  --output reports/latest/<account-dir>/wa-review/wa-review.md
# Also writes wa-review.zh-CN.md; each finding lists remediation steps, verification, and rollback
```

Each R-ID in the review renders as a link to its remediation report entry. Rendering also rebuilds the remediation report Markdown of the same language from `remediation-report.json`, with a note at the top that the fix order comes from the review. The two reports stay separate: the review sets priorities without resource names, and the remediation report holds the per-issue fixes and resource lists.

Validation fails on:

- missing, duplicate, extra, or non-canonical IDs
- a reduced frozen corpus
- a modified bundled catalog or external lens manifest
- unsupported status, risk, or evidence values
- invented scanner checks, code lines, or interview answers
- inconsistent Question, BP, or Finding status
- uncovered risk-bearing BPs
- risk-matrix mismatches
- remediation not validated for the target partition
- R-IDs missing from the bound remediation report, or a remediation report regenerated after `prepare` (its R-IDs may have changed)

## Agent Skill

Canonical Skill location:

```text
skills/aws-service-screener/
```

The repository root is not itself a universal discovery location. Run `scripts/install_skill.py` as shown at the beginning of this README, then restart the selected harness. The installed copy records the repository path and routes requests to scan, batch, summary, or review workflows. It never applies remediation without separate approval.

The Skill package follows the Agent Skills `SKILL.md` layout, while each harness keeps its own discovery directory. The complete repository remains the runtime dependency.

## Common options

### Services and frameworks

```bash
python main.py --regions cn-north-1 --services s3
python main.py --regions cn-north-1,cn-northwest-1 --services rds,iam
# Commercial aws partition only; use explicit Regions for aws-cn
python main.py --regions ALL --services ALL

# AWS China
python main.py --profile bjs --regions cn-north-1,cn-northwest-1 --services ALL
python main.py --regions cn-north-1 --frameworks WA
```

The current default service list is defined in `utils/ArguParser.py`.

### Tag filtering

```bash
python main.py \
  --regions cn-north-1 \
  --tags 'env=prod%department=platform,security'
```

### Suppressions

```bash
python main.py \
  --regions cn-north-1 \
  --services s3 \
  --suppress_file ./suppressions.json
```

Example:

```json
{
  "metadata": {
    "version": "1.0",
    "description": "Approved exceptions"
  },
  "suppressions": [
    {
      "service": "s3",
      "rule": "BucketReplication"
    },
    {
      "service": "s3",
      "rule": "BucketVersioning",
      "resource_id": ["Bucket::example-name"],
      "reason": "Documented exception with expiry"
    }
  ]
}
```

See [Suppressions](./docs/Suppressions.md).

### Disable custom pages

```bash
python main.py \
  --regions cn-north-1 \
  --services ec2,s3,rds \
  --disable-custom-pages 1
```

This skips Trusted Advisor, Cost Optimization Hub, Findings aggregation, and Modernize pages. It is useful for quick checks and CI.

### Resume an interrupted scan

```bash
# Resume only when the scope matches the checkpoint
python main.py --regions cn-north-1 --services sagemaker --resume 1

# Force a fresh scan
python main.py --regions cn-north-1 --services sagemaker --resume 0
```

Without `--resume`, the scanner asks interactively when it finds a matching incomplete checkpoint. Background and batch jobs should use an explicit `0` or `1`.

### Concurrency

```bash
# Parallelism between independent accounts (default: 2)
python3 skills/aws-service-screener/scripts/run_batch.py \
  --manifest ./accounts.csv \
  --max-concurrent-accounts 4 \
  --acknowledge-empty-marker-stack

# Parallelism between services inside one account
python main.py --regions cn-north-1 --workerCounts 4
python main.py --regions cn-north-1 --sequential 1
```

`--max-concurrent-accounts` controls account-level concurrency. Each account uses a private workspace, so its intermediate evidence and report archive cannot overwrite another account's output. `workerCounts` separately controls service-level concurrency within one account. Their combined value determines local resource use and AWS API request volume.

## Limitations and interpretation

- Service Screener is guidance, not a compliance certification or exploit validation tool.
- Finding counts represent failed check types or check-resource references, not unique vulnerabilities.
- One resource can appear in several findings.
- A scanner `PASS` does not prove a complete WA BP.
- Choose AWS-owned, AWS-managed, or customer-managed keys from data classification and authorization requirements. “No CMK” does not always mean “unencrypted.”
- Do not apply Multi-AZ, cross-Region replication, MFA Delete, Object Lock, 365-day log retention, Lambda DLQ/tracing, or Arm64 mechanically to every resource.
- Account scans cannot infer workload boundaries, business criticality, RTO/RPO, cost targets, or risk acceptance.
- AWS China service/API availability differs from commercial AWS. Unexecuted checks must be reported as reduced coverage.
- In AWS China, checks for services the partition does not offer appear under **Coverage gaps** in `summary-report.md`, not as findings. Examples are Amazon Bedrock (control plane), Cognito user pools, Amazon Macie, and Route 53 Domains.
- AWS China cost pages:
  - Trusted Advisor needs a Business or Enterprise Support plan.
  - Cost Optimization Hub is not offered in the China Regions, so it is always reported as a coverage gap.
  - Use Cost Explorer rightsizing and Savings Plans recommendations, and Compute Optimizer, instead.
- CLI, SSM, IaC, and policy recommendations require owner approval, testing, monitoring, and rollback.

## Troubleshooting

### Scan stalls on macOS

Use the Skill launcher or run sequentially:

```bash
python main.py --regions cn-north-1 --sequential 1
```

### Scan lock conflict

“Another Service Screener process” means another scan owns the same working directory. Direct scans still use the repository root by default and therefore remain mutually exclusive. Batch accounts use private working directories and can run concurrently. Wait for the conflicting scan to finish, or give an authorized standalone scan a distinct `--work-dir`; do not delete the lock file.

### Profile resolves to the wrong account

Batch scans verify Account and partition before marker-stack creation. Correct `~/.aws/config` or the CSV row; do not bypass verification.

### Marker-stack deletion fails

The scan returns failure. Check `cloudformation:DeleteStack`, inspect CloudFormation events, and remove only confirmed empty `ssv2-*` scanner stacks.

### An API is unavailable in AWS China

Inspect the scan log. Region unavailability, disabled service features, and IAM denial are different conditions. Do not use administrator access to hide availability differences.

## Development and validation

Run Python tests:

```bash
source .venv/bin/activate
python -m pytest -q
```

Validate Framework and Reporter mappings:

```bash
python scripts/validate_frameworks.py
python scripts/validate_reporter.py
```

Refresh the WA catalog:

```bash
python -m frameworks.WA.catalog
```

Build and test Cloudscape:

```bash
cd cloudscape-ui
npm ci
npm run test:run
npm run build
```

The upstream synchronization baseline and exclusions are documented in [UPSTREAM.md](./UPSTREAM.md).

## Security, contribution, and license

- Read [DISCLAIMER](./docs/DISCLAIMER.md) before use.
- See [CONTRIBUTING.md](./CONTRIBUTING.md) for contribution and security-reporting guidance.
- See [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md).
- See [DevelopmentGuide.md](./docs/DevelopmentGuide.md).
- License: Apache-2.0.
