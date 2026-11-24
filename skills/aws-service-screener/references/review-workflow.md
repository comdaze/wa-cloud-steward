# Well-Architected review workflow

## Modes

- `full`: every frozen question and BP; complete BP ledger.
- `quick`: every frozen question; no BP ledger.
- `pillar`: every question and BP in exact selected workload pillars. Cloud Foundations is selected only by a full review, not as a pillar alias.
- `lens`: every item in a separately acquired and validated lens manifest.

## Gate 1 — Scope and discovery

Record:

- workload name, purpose, owner, environment, criticality, account, Regions
- workload boundary and excluded resources
- code/IaC/deployment/monitoring packages
- business goals, data classification, RTO/RPO, cost constraints

Inspect relevant CDK, CloudFormation, Terraform, SAM/Serverless, CI/CD, monitoring, deployment, and application files inside the declared repository. Identify entry points, data flows, trust boundaries, synchronous/asynchronous calls, retries, timeouts, scaling, data stores, authentication, logging, metrics, and tracing.

Produce a Mermaid architecture diagram (`flowchart`) in `report.architecture.mermaid`; it renders in GitHub and common Markdown previews without Java. Mark inferred relationships and unknown boundaries explicitly. Do not infer a single workload architecture from an account inventory when the account hosts several unrelated systems.

## Gate 2 — Freeze corpus and evidence

Run `scripts/wa_review.py prepare`. The packet binds `api-full.json`, `summary-report.json`, the `remediation-report.json` beside it, the catalog or lens manifest, and discovered IaC paths by SHA-256. Cite remediation entries only by the R-IDs in that bound remediation report.

Live WA refresh is the default. Use `--offline` only after live retrieval fails or the user asks for an offline review. Disclose cached source date and digest.

Do not assess until the packet contains a non-empty, unique question set and, except in quick mode, a non-empty canonical BP set.

## Gate 3 — Interviews

Use `interview-questionnaire.md` and, when available, `interview-answers.template.json`.

- Architecture: components, dependencies, data flows, trust boundaries, scaling, failure modes, and IaC.
- Process: ownership, runbooks, controls, review cadence, tests, exceptions, incidents, and evidence records.
- Business: customer outcomes, criticality, data class, compliance, risk acceptance, budget, RTO, and RPO.

A non-interactive review may proceed without answers, but every unsupported judgment must be `Cannot Determine`.

## Gate 4 — Evaluate

For each target area, use a separate scoped pass when the harness supports parallel workers. Every pass receives only its frozen IDs and relevant evidence. Do not use search to invent or replace IDs.

Fill every row in `wa-review.template.json` with exactly one supported status. Consolidated findings may reference several `bp_ids`; every Partially Implemented or Not Implemented target must be covered by at least one finding.

## Gate 5 — Risk and trade-offs

Apply the matrix in `risk-and-reporting.md`. Correlate scanner signals before assigning Critical. Public exposure alone is not proof of sensitive-data impact; a vulnerability alone is not proof of reachability.

Identify security/performance, reliability/cost, observability/cost, and sustainability/migration trade-offs.

## Gate 6 — Validate and render

Run `validate`; fix every error and repeat until it passes. Then run `render`.

Full and pillar reviews must contain every target BP in the rendered ledger. Quick mode must contain every target question. Never deliver an incomplete report as complete.

The final response for a requested review includes the rendered Markdown inline. Files are durable artifacts, not a substitute for the requested report.
