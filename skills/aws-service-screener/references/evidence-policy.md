# Evidence and status policy

## Allowed provenance

- `Verified live`: confirmed by the bound Service Screener result or another authorized live API query.
- `Observed in code/IaC`: directly observed in a cited repository file and line.
- `User stated`: supplied in an interview or architecture description without independent verification.
- `Not observed within declared scope`: the supplied scope does not address the practice; this is not proof of absence.
- `Cannot determine`: evidence is ambiguous, conflicting, unavailable, or unsupported in the target partition.

## Status rules

- `Implemented`: evidence demonstrates the complete BP, not only one mechanical sub-check.
- `Partially Implemented`: at least one meaningful control exists, but evidence shows a gap or incomplete coverage.
- `Not Implemented`: explicit negative live/code/user evidence or an exhaustive mechanical check proves absence. Set `explicit_negative: true` on supporting evidence.
- `Not Applicable`: the workload boundary and architecture establish that the practice does not apply. Explain why.
- `Cannot Determine`: required evidence is absent or inconclusive.

Only Partially Implemented and Not Implemented rows receive a risk level. Implemented, Not Applicable, and Cannot Determine rows use `risk: null`.

## Scanner evidence

- Scanner `FAIL` is strong evidence of a configuration gap but may still be workload-dependent.
- Scanner `PASS` is supporting evidence only. It cannot prove process, organizational, business, or full architectural implementation.
- A missing scanner finding is not automatically a pass unless the check was exhaustive, successfully executed, and maps completely to the BP.
- Unsupported or denied APIs reduce coverage; they do not create passes or failures.
- Counts can overlap. A failed-check count is not a count of unique vulnerabilities or unique resources.

## Citation requirements

Evidence detail must identify a reference frozen into `review-packet.json`:

- `api-full.json: service/check-id` where the service/check pair exists in the packet evidence index
- `summary-report.json: BP-ID` or a stable section such as `scan`, `finding_profile`, `top_findings`, `services`, or `well_architected`
- `path/to/file.py:42` where the relative path and line exist in the frozen repository inventory
- `interview-answers.json: QUESTION-ID` where the bound interview answer is non-empty

The validator resolves these references and rejects invented check IDs, files, line numbers, or interview answers. It re-derives the evidence index from the hash-bound `summary-report.json` and `api-full.json`, and re-inventories the declared repository, so editing `scope.evidence_index` or `scope.repository` in the packet fails validation. Keep the declared repository available and unchanged until the review is validated; if it changed, run `prepare` again. Never include secret values. Cite only their type and location.
