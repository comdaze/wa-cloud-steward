# Service Screener

An open source guidance tool for the AWS environment. Click [here](https://d3si63niga8mq9.cloudfront.net/961319563195/index.html) for sample report.

***Important note***: *The generated report has to be hosted locally and MUST NOT be internet accessible*

This fork tracks the upstream scanner and scheduler infrastructure while supporting both the global `aws` partition and the China `aws-cn` partition. It selects partition-specific global regions and ARN prefixes at runtime.

The legacy `WAFS` framework is intentionally excluded. The replacement `WA` module is generated from the current AWS Well-Architected Framework documentation and includes Cloud Foundations plus all Cloud Workloads pillars. It does not require the Well-Architected Tool API, which is unavailable in the China partition. Agent and summarizer use cases are outside the scope of this version.

## 🎉 NEW: Enhanced Beta Features (v2.5.0-beta)

**Enable beta features with `--beta 1`!**

### Latest Beta Features:
- **🆕 AWS Cloudscape Design System UI**: Modern React-based interface
  - Self-contained single HTML file (~2.7MB with embedded React and data)
  - Enhanced GuardDuty reporting with interactive charts
  - Cross-service findings aggregation with advanced filtering
  - Interactive modernization recommendations (Sankey diagrams)
  - Trusted Advisor integration with pillar-based organization
  - Framework compliance reporting with visualizations
  - Built on AWS Cloudscape Design System (designed for accessibility)
  - Mobile responsive design

- **🔧 API Buttons**: Interactive API call functionality in service pages

### Standard Features (Always Enabled):
- **⚡ Concurrent Mode**: Parallel check execution for better performance (use `--sequential` to disable)
- **📊 Enhanced TA Data**: Advanced Trusted Advisor data generation
- **🔍 Comprehensive Scanning**: All AWS services with Well-Architected best practices

Enable beta features with: `--beta 1` (legacy AdminLTE remains default for backward compatibility)

## Overview
Service Screener is a tool that runs automated checks on AWS environments and provides recommendations based on AWS and community best practices. 

AWS customers can use this tool on their own environments and use the recommendations to improve the Security, Reliability, Operational Excellence, Performance Efficiency and Cost Optimisation at the service level. 

This tool aims to complement the [AWS Well Architected Tool](https://aws.amazon.com/well-architected-tool/). 

## How does it work?
Service Screener can run in AWS CloudShell in global regions. AWS China does not provide CloudShell, so run it from a local workstation or an EC2 instance with Python and AWS credentials. In both partitions, it uses read-only `describe`, `get`, and `list` API calls to inspect the environment.

## How much does it cost?
Running this tool is free as it is covered under the AWS Free Tier. If you have exceeded the free tier limits, each run will cost less than $0.01.

## Prerequisites
1. Please review the [DISCLAIMER](./docs/DISCLAIMER.md) before proceeding. 
2. You must have an existing AWS Account.
3. You must have an IAM User with sufficient read permissions. Here is a sample [policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html). Additionally, the IAM User must also have the following permissions:
   - AWSCloudShellFullAccess
   - cloudformation:CreateStack
   - cloudformation:DeleteStack

4. (Optional) If you need to run cross-account operations, additional permissions are required:
   - iam:SetSecurityTokenServicePreferences

### Why CloudFormation Permissions Are Required

Service Screener creates a temporary, empty CloudFormation stack during each run for audit and compliance purposes. This stack:

- **Contains no actual resources** - It's an empty "marker" stack that incurs no cost
- **Provides audit trail** - Creates a record in CloudFormation history of when Service Screener was executed
- **Enables compliance tracking** - Allows organizations to track security assessment activities
- **Supports partner integrations** - Enables tracking for AWS Partner evaluations (MPE)

The stack is automatically created at the start of each run with a unique name (format: `ssv2-xxxxxxxxxxxx`) and is automatically deleted when the assessment completes. The stack remains visible in CloudFormation history (when viewing "Deleted" stacks) for audit purposes. This approach leverages AWS's built-in audit capabilities without requiring additional logging infrastructure.

## Installing service-screener V2
1. [Log in to your AWS account](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#start-session) using the IAM User with sufficient permissions described above. 
2. Launch [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#launch-region-shell) in any region. 
3. In the AWS CloudShell terminal, run this script to update python version to 3.13:
  ``` bash
   sudo yum install python3.13 -y
   ```
4. In the same CloudShell terminal, run this script to install the dependencies:
   ``` bash
   cd /tmp
   python3.13 -m venv .
   source bin/activate
   python3.13 -m pip install --upgrade pip
   rm -rf service-screener-cn
   git clone https://github.com/comdaze/service-screener-cn.git
   cd service-screener-cn
   pip install -r requirements.txt
   python3.13 scripts/unzip_botocore_lambda_runtime.py
   
   # Build Cloudscape UI (required for --beta 1 mode)
   cd cloudscape-ui
   npm install
   npm run build
   cd ..
   
   alias screener='python3 $(pwd)/main.py'
   ```

   **Note:** AWS CloudShell comes with Node.js pre-installed. The Cloudscape UI build takes approximately 30-60 seconds.
   
   **Important:** If you skip the Cloudscape UI build step, the `--beta 1` flag will still work but will only generate the legacy AdminLTE UI. To use the new Cloudscape UI features, you must complete the build step above.

### AWS China installation

Run the same repository from a local workstation or an EC2 instance in Beijing or Ningxia. Configure an `aws-cn` profile first, then install with the available Python 3 runtime:

```bash
git clone https://github.com/comdaze/service-screener-cn.git
cd service-screener-cn
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python scripts/unzip_botocore_lambda_runtime.py
alias screener='python $(pwd)/main.py'
```

Scan both China regions with:

```bash
screener --profile your-china-profile --regions cn-north-1,cn-northwest-1
```

The default framework list includes `WA`, whose committed catalog comes from the public framework documentation. Refresh and validate it with `python -m frameworks.WA.catalog` when updating the repository.

5. (Recommended for large accounts or long scans) CloudShell vends credentials through a local proxy that can get overwhelmed under sustained load, causing a scan to fail with `CredentialRetrievalError`. Export static credentials once before running Service Screener to avoid depending on that proxy for the rest of the scan:
   ``` bash
   eval "$(aws configure export-credentials --format env)"
   ```
   **Note:** These exported credentials expire with your CloudShell session token (typically 1-3 hours). If a scan runs longer than that, re-run this command and restart the scan.

## Using Service Screener
When running Service Screener, you will need to specify the regions and services you would like it to run on. For the full list of services currently supported, please see "SERVICES_IDENTIFIER_MAPPING" in [Config.py](./utils/Config.py).

We recommend running it in all regions where you have workloads deployed in. Adjust the commands below to suit your needs then copy and paste it into CloudShell to run Service Screener. 

**Example 1: (Recommended) Run in the Singapore region, check all services with NEW Cloudscape UI enabled**
``` bash
screener --regions ap-southeast-1 --beta 1
``` 

**Example 1a: Run in the Singapore region, check all services with legacy AdminLTE UI**
``` bash
screener --regions ap-southeast-1
```

**Example 2: Run in the Singapore region, check only Amazon S3**
``` bash
screener --regions ap-southeast-1 --services s3
```

**Example 3: Run in the Singapore & North Virginia regions, check all services**
``` bash
screener --regions ap-southeast-1,us-east-1
```

**Example 4: Run in the Singapore & North Virginia regions, check RDS and IAM**
``` bash
screener --regions ap-southeast-1,us-east-1 --services rds,iam
```

**Example 5: Run in the Singapore region, filter resources based on tags (e.g: Name=env Values=prod and Name=department Values=hr,coe)**
``` bash
screener --regions ap-southeast-1 --tags env=prod%department=hr,coe
```

**Example 6: Run in all regions and all services**
``` bash
screener --regions ALL
```

**Example 7: Run with suppression file to ignore specific findings**
``` bash
screener --regions us-east-1 --services s3 --suppress_file ./suppressions.json
```

## Performance Options

### Disable Custom Pages
For faster scans focused on core AWS service analysis, you can disable custom pages processing:

``` bash
screener --regions ap-southeast-1 --services ec2,s3,rds --disable-custom-pages 1
```

This skips processing of:
- **Cost Optimization Hub (COH)** - AWS cost optimization recommendations
- **Trusted Advisor (TA)** - TA check results and pillar organization  
- **Findings aggregation** - Cross-service findings analysis
- **Modernize recommendations** - Modernization pathway analysis

**Performance benefits:**
- **Time savings:** ~2-3 minutes per scan
- **Faster execution:** Focuses only on core service security checks
- **Reduced API calls:** Skips COH, TA, and aggregation APIs

**Use cases:**
- CI/CD pipeline integration where speed is critical
- Quick security validation checks
- Development and testing environments
- Core service analysis without additional insights

**Example: Fast security scan**
``` bash
screener --regions us-east-1 --services ec2,iam,s3 --disable-custom-pages 1 --beta 1
```

## Resuming an Interrupted Scan

If a scan crashes partway through (e.g. a CloudShell credential hiccup, a network blip), you don't have to restart from scratch. Service Screener checkpoints completed resources to disk as it goes.

Just re-run the same command. If Service Screener finds an incomplete scan matching the same `--services`/`--regions`/`--filters`/accounts, it will ask:
``` text
Found an incomplete scan matching this request:
  services: sagemaker
  regions:  ap-southeast-1
  accounts: default
  started:  2026-09-23T06:08:40+00:00
Resume from where it left off? [y/n]:
```
- `y` — skips everything already completed, only scans what's left.
- `n` — discards the checkpoint and scans everything again.

You can skip the prompt with an explicit flag:
``` bash
# Force resume; fails loudly if this command's scope doesn't match the checkpoint
screener --regions ap-southeast-1 --services sagemaker --resume 1

# Force a fresh scan, ignoring any checkpoint
screener --regions ap-southeast-1 --services sagemaker --resume 0
```

If a leftover checkpoint exists but doesn't match the current command (different services/regions), Service Screener won't prompt — it just discards it and starts fresh, since resuming would resume the wrong scan.

**Current scope:** the check-skip half of checkpointing (don't re-run rule logic for an already-scanned resource) works for every service automatically. The API-call-skip half (don't re-fetch resource detail either) is wired into 20 services: sagemaker, sns, kms, acm, kinesis, firehose, secretsmanager, eventbridge, emr, eks, stepfunctions, athena, iam, cognito, bedrock, backup, wafv2, ecs, route53, codebuild.

For the remaining services, either their list call already returns full detail in one shot (ec2, rds, and most others — nothing extra to skip, `Evaluator.run()`'s check-skip is the whole win) or wiring the API-call-skip was investigated and deliberately not done, because it would risk silently wrong or missing findings rather than just wasted API calls — dynamodb and opensearch have driver-level calls outside any gateable check method, sqs's per-queue call feeds a cross-queue DLQ computation, and inspector has no per-resource enumeration to gate at all.

## Other parameters

### Suppression File
To suppress specific findings, create a JSON file with the suppressions and use the `--suppress-file` parameter:

```json
{
 "metadata": {
   "version": "1.0",
   "description": "Your suppression description"
 },
 "suppressions": [
   {
     "service": "s3",
     "rule": "BucketReplication"
   },
   {
     "service": "s3",
     "rule": "BucketVersioning",
     "resource_id": ["Bucket::my-bucket-name"]
   }
 ]
}
```

For more details, see the [suppressions documentation](./docs/Suppressions.md).

### Migration Evaluation ID
For AWS Partners conducting migration evaluations:
```json
{
    "mpe": {
        "id": "aaaa-1111-cccc"
    }
}
```

Usage:

``` bash
screener --regions ap-southeast-1 --others '{"mpe": {"id": "aaaa-1111-cccc"}}'
```

### Well-Architected Tool Integration
To create a workload and milestone in the Well-Architected Tool:
``` json
{
    "WA": {
        "region": "ap-southeast-1",
        "reportName": "SS_Report",
        "newMileStone": 1
    }
}
```

Parameters:

- `region`: The region where the Well-Architected workload will be created
- `reportName`: Name of the workload (use existing name to update)
- `newMileStone`:
   - Set to 1 to create a new milestone each time (Recommended)
   - Set to 0 to create a milestone only if none exists

Usage:

``` bash
screener --regions ap-southeast-1 --beta 1 --others '{"WA": {"region": "ap-southeast-1", "reportName": "SS_Report", "newMileStone": 1}}'
```

### Combining Parameters
You can combine both MPE and WA parameters:

``` json
{
    "WA": {
        "region": "ap-southeast-1",
        "reportName": "SS_Report",
        "newMileStone": 1
    },
    "mpe": {
        "id": "aaaa-1111-cccc"
    }
}
```

Usage:

``` bash
screener --regions ap-southeast-1 --others '{"WA": {"region": "ap-southeast-1", "reportName": "SS_Report", "newMileStone": 1}, "mpe": {"id": "aaaa-1111-cccc"}}'
```

## Downloading the report
The output is generated as a ~/service-screener-v2/output.zip file. 
You can [download the file](https://docs.aws.amazon.com/cloudshell/latest/userguide/working-with-cloudshell.html#files-storage) in the CloudShell console by clicking the *Download file* button under the *Actions* menu on the top right of the CloudShell console. 

Once downloaded, unzip the file and open 'index.html' in your browser. You should see a page like [this](https://dev.d11el1twchxpia.amplifyapp.com/961319563195/index.html).

The new Cloudscape UI (enabled with `--beta 1`) includes:
- **GuardDuty Special Handling** - Dedicated charts, settings, and grouped findings
- **Cross-Service Findings** - Aggregated findings across all services with advanced filtering
- **Modernization Recommendations** - Interactive Sankey diagrams showing modernization pathways
- **Trusted Advisor Integration** - TA check results with pillar-based organization

Ensure that you can see the service(s) run on listed on the left pane.
You can navigate to the service(s) listed to see detailed findings on each service. 


## Using the report 
The report provides you an easy-to-navigate dashboard of the various best-practice checks that were run. 

Use the left navigation bar to explore the checks for each service. Expand each check to read the description, find out which resources were highlighted, and get recommendations on how to remediate the findings.  

Besides the HTML report, each AWS account folder contains machine- and human-readable outputs:

- `api-raw.json`: Raw findings, when the selected mode produces it.
- `api-full.json`: Full service findings and affected-resource evidence.
- `summary-report.md`: Standalone summary with finding distribution, service hotspots, WA evidence status, and the complete human-review ledger.
- `summary-report.json`: Stable harness-readable form of the same summary. It intentionally omits resource names from its top-level finding summaries.

The WA human-review ledger lists every current Cloud Foundations and Well-Architected Framework best practice. Each row identifies whether automated evidence exists and whether architecture, process, or business interviews are still required. Automated evidence is partial and must not be treated as proof that a complete best practice is implemented.

To regenerate the standalone summaries from an existing scan without calling AWS:

```bash
python -m utils.SummaryReport adminlte/aws/<account-id>/api-full.json
```

## Agent Skill

The repository includes an Agent Skills-compatible package at `.kiro/skills/aws-service-screener/`. Kiro discovers it as `/aws-service-screener`. Other compatible harnesses must install or clone the complete repository, then register this skill folder; the launchers intentionally call the repository's scanner and `utils.WAReview` implementation rather than duplicating runtime code inside the skill package.

The single skill supports:

- authorized global and AWS China single-account and CSV batch scans
- standalone report summaries
- full WA reviews covering every frozen BP
- quick question-level reviews
- exact pillar-scoped reviews
- externally acquired WA Lens manifests
- architecture, process, and business interview questionnaires
- fail-closed review validation and deterministic Markdown rendering

The scan role normally needs the partition's AWS managed `ReadOnlyAccess` policy plus `cloudformation:CreateStack` and `cloudformation:DeleteStack` for the temporary empty `ssv2-*` marker stack. AdministratorAccess is not required. See `.kiro/skills/aws-service-screener/references/iam-permissions.md`.

Batch scans use `.kiro/skills/aws-service-screener/assets/accounts.example.csv` as the manifest template. AWS Organizations is optional; each row can use an independent or assume-role AWS profile. The launcher verifies the actual STS account and partition before running and scans rows sequentially because the scanner shares working output paths:

```bash
python3 .kiro/skills/aws-service-screener/scripts/run_batch.py \
  --manifest /path/to/accounts.csv \
  --acknowledge-empty-marker-stack \
  --continue-on-error
```

Prepare a full review from an existing scan:

```bash
python3 .kiro/skills/aws-service-screener/scripts/wa_review.py prepare \
  --summary-report adminlte/aws/<account-id>/summary-report.json \
  --api-full adminlte/aws/<account-id>/api-full.json \
  --repository /path/to/workload/repository \
  --workload-name "Workload name" \
  --business-criticality high \
  --mode full \
  --output-dir adminlte/aws/<account-id>/wa-review
```

After an authorized harness fills `wa-review.json`, validate and render it:

```bash
python3 .kiro/skills/aws-service-screener/scripts/wa_review.py validate \
  --review adminlte/aws/<account-id>/wa-review/wa-review.json \
  --packet adminlte/aws/<account-id>/wa-review/review-packet.json

python3 .kiro/skills/aws-service-screener/scripts/wa_review.py render \
  --review adminlte/aws/<account-id>/wa-review/wa-review.json \
  --packet adminlte/aws/<account-id>/wa-review/review-packet.json \
  --output adminlte/aws/<account-id>/wa-review/wa-review.md
```

The validator rejects incomplete coverage, invented IDs, unsupported status values, missing evidence, risk-matrix mismatches, uncovered BP gaps, and `Not Implemented` judgments without explicit negative evidence. The skill never applies remediation automatically.

## Contributing to service-screener
We encourage public contributions! Please review [CONTRIBUTING](./CONTRIBUTING.md) for details on our code of conduct and development process.

## Development Guide
A comprehensive development guide is available at [Development Guide](./docs/DevelopmentGuide.md).

## Contact
Please review [CONTRIBUTING](./CONTRIBUTING.md) to raise any issues. 

## Security
See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License
This project is licensed under the Apache-2.0 License.

