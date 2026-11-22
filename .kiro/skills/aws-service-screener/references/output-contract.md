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
- `limitations`: interpretation constraints.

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

Resource names remain in `api-full.json` rather than the standalone summary. Treat that file as confidential and disclose individual resource identifiers only when needed by an authorized operator.

## Batch scan manifest and outputs

Use `assets/accounts.example.csv`. Required columns:

- `profile`: AWS shared-config profile or assume-role profile name
- `account_id`: expected 12-digit account
- `partition`: `aws` or `aws-cn`
- `regions`: semicolon-separated Regions

Optional columns include `enabled`, `services`, `frameworks`, `beta`, `disable_custom_pages`, `worker_counts`, `output_name`, `organization_id`, `organizational_unit`, and `notes`. Credential and external-ID columns are rejected.

Batch output uses schema `service-screener.batch-summary.v1`:

- `batch-summary.json` and `batch-summary.md`
- one owner-only log per account row
- one preserved report ZIP per successful account row

Rows execute sequentially. Every profile is verified against the declared STS account and partition before scanning.

## WA review artifacts

A `wa-review` run uses these versioned contracts:

- `review-packet.json` — `service-screener.wa-review-packet.v1`; binds scan inputs, target partition, scanner limitations, repository evidence inventory, selected mode, corpus provenance, question/BP IDs, and SHA-256 digests. It does not copy resource names from `api-full.json`.
- `interview-questionnaire.md` — one section per target question, labeled with Architecture, Process, and Business interview domains.
- `interview-answers.template.json` — reusable structured interview input.
- `wa-review.template.json` / `wa-review.json` — `service-screener.wa-review.v1`; contains scorecard, question assessments, BP assessments, findings, architecture, trade-offs, priorities, remediation, and next steps.
- `wa-review.md` — deterministic rendering of a review that passed validation.

The validator requires exact target-set coverage. Full, pillar, and lens modes require every frozen BP and every frozen question. Quick mode requires every frozen question. It rejects unsupported statuses, missing risk for gaps, risk on indeterminate rows, risk-matrix mismatches, uncovered gaps, incomplete priorities, and `Not Implemented` without explicit negative evidence.
