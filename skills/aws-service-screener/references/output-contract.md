# Summary output contract

`summary-report.json` uses schema `service-screener.summary.v1`.

## Stable top-level fields

- `schema_version`: contract version.
- `generated_at`: UTC generation time.
- `confidentiality`: handling notice.
- `scan`: account, Regions, service/resource/rule totals, exceptions, and suppressions.
- `finding_profile`: failed check counts by scanner severity and WA category.
- `top_findings`: prioritized check-level signals. It contains counts, not resource names.
- `services`: per-service inventory and severity counts.
- `well_architected`: catalog provenance, automated evidence status, and human review requirements.
- `coverage_gaps`: checks that could not run, grouped by service, check, and reason, with their Regions. The usual cause is a service or feature absent from the partition, such as Bedrock or Cognito user pools in AWS China. Gaps are neither passes nor failures.
- `limitations`: interpretation constraints.

The same data is rendered twice: `summary-report.md` in English and `summary-report.zh-CN.md` in Chinese. The Chinese file translates headings, labels, enums, and fixed notes. Scanner check titles, WA BP titles, and coverage-gap reasons stay in their original English.

## Remediation report

`remediation-report.json` uses schema `service-screener.remediation-report.v2`. It is written beside the summary at scan time, and you can regenerate it with `python3 -m utils.RemediationReport <api-full.json>`. The report follows the AWS Well-Architected Tool improvement plan:

- `risk_summary`: per pillar, the number of best practices that are HRI (risk level High), MRI (Medium), or low risk, plus issue types and affected references.
- `improvement_plan[]`: one item per affected best practice, ordered by pillar (OPS, SEC, REL, PERF, COST, SUS, then Cloud Foundations) and then by risk. Each item has its `bp_url` to the official implementation guidance and the `entry_ids` of the issue types filed under it.
- `catalog`: the WA catalog retrieval times used for the risk levels.
- One `entries[]` item per failed check type, meaning one rule on one service. Each item has `bp_ids`, ordered by risk, with `primary_bp` first, and also:
  - `id` (`R-001`, ...), sorted by severity and then affected count;
  - the issue text;
  - `change_impact`: downtime, performance impact, additional cost, and testing required, each `yes`, `no`, `maybe`, or `unknown`;
  - `command_template` and `command_risk` when the rule defines a command;
  - `documentation` links;
  - `affected_count` and `affected_by_region`.
- `affected_resources[]` holds each resource with its Region, observed value, and resolved command. The Markdown renders these rows only in Appendix A, so the main body has one remediation entry per issue type.
- `coverage_gaps` is repeated as Appendix B.

`remediation-report.md` is English and `remediation-report.zh-CN.md` is Chinese. Both contain resource identifiers, so handle them as confidential.

## Well-Architected review ledger

`well_architected.human_review_ledger` contains one row for every BP in the bundled current catalog:

- `bp_id`, `title`, `url`
- `question_id`, `question_title`
- `area`, `area_type`
- `automated_evidence`: `PASS`, `FAIL`, or `NO_AUTOMATED_EVIDENCE`
- `review_requirement`: `MANUAL_ASSESSMENT` or `VALIDATE_AUTOMATED_EVIDENCE`
- `interview_domains`: one or more of `Architecture`, `Process`, and `Business`

Automated evidence is intentionally treated as partial. Harnesses must not convert `PASS` directly into a claim that the complete BP is implemented.

## Detailed resource evidence

`api-evaluation.json` (schema_version 1) records, per service, Region and resource, which check IDs ran (`evaluated`), which raised (`not_evaluated`), whether the result is `unknown`, and whether the Region's resource inventory was complete (`inventory_complete`). The continuous-monitoring stack uses it to tell a fixed finding from one that was not evaluated. It contains resource identifiers.

Resource names remain in `api-full.json` rather than the standalone summary. Treat that file as confidential and disclose individual resource identifiers only when needed by an authorized operator.

## Batch scan manifest and outputs

Use `assets/accounts.example.csv`. Required columns:

- `profile`: AWS shared-config profile or assume-role profile name
- `account_id`: expected 12-digit account
- `partition`: `aws` or `aws-cn`
- `regions`: semicolon-separated Regions

Optional columns include `enabled`, `services`, `frameworks`, `beta` (GenAI buttons and content enrichment, default false), `cloudscape` (default true), `disable_custom_pages`, `worker_counts`, `output_name`, `organization_id`, `organizational_unit`, and `notes`. Credential and external-ID columns are rejected.

## Run directories

Single-account (`run_scan.py`), batch (`run_batch.py`), and organization (`run_org_scan.py`) runs publish to `reports/<run-id>/`. `reports/latest` is a symlink to the newest run. `--output-dir` overrides the location.

- `run-summary.json` uses schema `service-screener.run-summary.v1`. It has one result per account: status, `account_dir`, `html_index`, `archive`, report paths, `report_ui`, and the error and retained workspace on failure. `execution.source` is `single`, `manifest`, or `organization`.
- `run-summary.md` is the human-readable version. It ends with a "Which report to read" guide for the files in each account directory.
- `organization-plan.json` is written for organization runs only.
- Each `<account-dir>/` contains:
  - `html/`: the extracted report, opened through `html/index.html`;
  - `report.zip`;
  - `summary-report.*` and `remediation-report.*`;
  - `api-full.json` and `scan.log`;
  - `wa-review/`, once a review has been prepared.
- Directories are `0700` and files are `0600`.

Every profile is verified against the expected STS account and partition before scanning. Accounts run in parallel up to `--max-concurrent-accounts`.

## WA review artifacts

A `wa-review` run uses these versioned contracts:

- `review-packet.json` — `service-screener.wa-review-packet.v1`; binds scan inputs, target partition, scanner limitations, repository evidence inventory, selected mode, corpus provenance, question/BP IDs, and SHA-256 digests. `inputs.remediation_report` binds the `remediation-report.json` whose R-IDs the review cites; it is `null` when no remediation report was found. It does not copy resource names from `api-full.json`.
- `interview-questionnaire.md` — one section per target question, labeled with Architecture, Process, and Business interview domains.
- `interview-answers.template.json` — reusable structured interview input.
- `wa-review.template.json` / `wa-review.json` — `service-screener.wa-review.v1`; contains scorecard, question assessments, BP assessments, findings, architecture, trade-offs, priorities, remediation, and next steps.
- `wa-review.md` and `wa-review.zh-CN.md` — deterministic English and Chinese renderings of a review that passed validation. The architecture is a Mermaid block, and the full BP ledger is Appendix A. Every finding lists its remediation steps, verification, rollback, and references. The Chinese file translates labels and enums; narrative text appears as the reviewer wrote it. Each R-ID that the remediation report contains becomes a relative link to its entry (`../remediation-report.md#r-029`, or `remediation-report.zh-CN.md` from the Chinese file). Code blocks and inline code are not linked.
- Rendering also rebuilds `remediation-report.md` / `remediation-report.zh-CN.md`, for the rendered languages, from `remediation-report.json`, adding a note that links back to the review. Regenerating the remediation report with `python3 -m utils.RemediationReport` removes the note and prints a warning when `wa-review/` exists.

The validator requires exact target-set coverage. Full, pillar, and lens modes require every frozen BP and every frozen question. Quick mode requires every frozen question. It rejects unsupported statuses, missing risk for gaps, risk on indeterminate rows, risk-matrix mismatches, uncovered gaps, incomplete priorities, `Not Implemented` without explicit negative evidence, R-IDs that the bound remediation report does not contain, and a bound remediation report that changed after `prepare`.
