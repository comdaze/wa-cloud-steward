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
