# Risk and reporting

## Risk matrix

| Impact | Likelihood | Risk |
|---|---|---|
| Severe | High | Critical |
| Severe | Medium | High |
| Severe | Low | High |
| Moderate | High | High |
| Moderate | Medium | Medium |
| Moderate | Low | Medium |
| Minor | High | Medium |
| Minor | Medium | Low |
| Minor | Low | Low |

Impact meanings:

- Severe: full outage, material data loss, account compromise, or regulatory breach.
- Moderate: degradation or compromise limited to a workload or user subset.
- Minor: localized operational or financial impact.

Likelihood meanings:

- High: common path under current operation or directly exposed control.
- Medium: plausible under normal faults or realistic attacker behavior.
- Low: requires uncommon preconditions.

Do not manufacture Critical findings. Require evidence of both Severe impact and High likelihood. If workload criticality, data sensitivity, or reachability is unknown, lower confidence or use Cannot Determine rather than assuming the worst.

## Required review structure

The renderer produces:

1. Confidentiality banner
2. Coverage audit and corpus provenance
3. Executive summary
4. Mermaid architecture overview (`report.architecture.mermaid`; legacy `plantuml` is still accepted)
5. Pillar/area scorecard
6. Every target question: one table of rated questions; `Cannot Determine` questions are listed on one line
7. Best practices with gaps and the findings that cover them (full, pillar, and lens modes)
8. Critical/High, Medium, and Low findings
9. Cross-pillar trade-offs
10. Eisenhower prioritization
11. Phased remediation plan
12. Next steps
13. Appendix A: every target BP for full, pillar, and lens modes

## Findings

A finding may consolidate several related questions and BPs. It must include:

- stable finding ID and title
- status
- one or more question/BP references
- evidence with provenance
- description
- Impact, Likelihood, and matrix-derived Risk
- recommendation and effort
- `remediation`, an object with:
  - `steps`: ordered, concrete actions (console path, CLI, or IaC change), at least one. When the review is based on a scan, keep 3–5 summary steps and reference the remediation-report entry IDs (for example `R-029–R-037`) instead of repeating every check; the remediation report already holds per-issue fixes, command templates, and the resource list, and the rendered review links each cited R-ID to its entry
  - `verification`: how to prove the fix worked, for example the scanner check that must pass
  - `rollback`: how to undo the change safely
  - `references` (optional): `https://` documentation links; for `aws-cn`, prefer `docs.amazonaws.cn` pages that confirm China availability
- partition applicability: `Verified in target partition`, `Partition-neutral`, `Unavailable in target partition`, or `Requires verification`

Every Partially Implemented or Not Implemented target must be referenced by a finding whose status matches and whose risk is at least as high. Every finding must appear exactly once in Do First, Plan, Delegate, or Defer. For `aws-cn`, a remediation row is valid only when the action is verified in the target partition or is partition-neutral.

## Remediation

Every Do First or Plan finding needs a remediation row with:

- `phase`: `quick_win`, `foundation`, `strategic`, `delegate`, or `deferred`
- action
- SMART goal
- owner
- effort

Validation fails closed when a finding lacks remediation steps, verification, or rollback.

Recommendations are proposals. Validation and rendering never authorize execution.
