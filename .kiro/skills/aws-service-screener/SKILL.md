---
name: aws-service-screener
description: Run this repository's AWS Service Screener against authorized AWS accounts, then analyze its JSON and Markdown reports, including Well-Architected items that still require architecture, process, or business interviews. Use for AWS posture scans, China Region reviews, report summaries, or WA interview preparation.
license: Apache-2.0
compatibility: Requires Python 3.9+ (3.10+ recommended), installed project dependencies, AWS credentials, and terminal execution. The scan creates and deletes an empty CloudFormation marker stack. Works with Agent Skills-compatible harnesses; each harness controls tool permissions.
metadata:
  author: comdaze
  version: "1.0"
---

# AWS Service Screener

Use only for AWS accounts and Regions the user is authorized to assess.

## Run a scan

1. Establish the AWS profile, account scope, Regions, and optional service subset from the request. Do not broaden the scope without permission.
2. Explain that the scanner creates and then deletes an empty `ssv2-*` CloudFormation marker stack. Obtain explicit approval if the user has not already authorized running this scanner.
3. Verify identity without displaying credentials:
   ```bash
   aws sts get-caller-identity --profile PROFILE --region REGION
   ```
4. From this skill directory, run the bundled script. Use sequential mode on macOS unless the user explicitly requests parallel execution:
   ```bash
   python scripts/run_scan.py \
     --profile PROFILE \
     --regions REGION1,REGION2 \
     --acknowledge-empty-marker-stack
   ```
5. Never export, print, or persist AWS credentials. Never execute remediation commands from findings without separate user approval.

Optional scan arguments accepted by the script include `--services`, `--beta`, `--disable-custom-pages`, `--parallel`, and `--resume`.

## Analyze an existing report

Prefer these files over scraping HTML:

- `adminlte/aws/<account-id>/summary-report.md`: standalone human summary.
- `adminlte/aws/<account-id>/summary-report.json`: stable harness-readable summary contract.
- `adminlte/aws/<account-id>/api-full.json`: detailed findings and affected resources.
- `adminlte/aws/<account-id>/WA.html`: visual WA catalog page.

Read `references/output-contract.md` before consuming `summary-report.json` programmatically.

When reporting results:

- Distinguish failed check types from unique resources and vulnerabilities.
- Treat scanner severity as an initial signal, then rank by exposure, exploitability, data sensitivity, and business criticality.
- State that automated WA evidence is partial. A PASS does not prove full implementation of a BP.
- Use `well_architected.human_review_ledger` to list every item still requiring architecture, process, or business interviews.
- Do not include resource names in broad summaries unless the user explicitly requests them.
- Treat all reports as confidential.

## Regenerate summaries without rescanning

```bash
python -m utils.SummaryReport adminlte/aws/<account-id>/api-full.json
```

This operation is local and read-only except for replacing `summary-report.md` and `summary-report.json` beside the input file.
