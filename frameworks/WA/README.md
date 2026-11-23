# AWS Well-Architected Framework module

This module replaces the legacy security-only framework with a complete catalog generated from the current AWS Well-Architected Framework documentation. It is documentation-driven and does not call the Well-Architected Tool API, so the same report generation path works in global AWS partitions and in the `aws-cn` partition.

The catalog models Cloud Foundations separately from the six Well-Architected workload pillars. The committed `catalog.json` records every published framework area, question, best practice, canonical ID, title, and documentation URL. `map.json` adapts that catalog to the Service Screener framework renderer. A best practice with no entry in `check-mappings.json` remains visible and is reported as `Not available`; it is never treated as a successful automated check.

Each best practice also records `risk_level` (`High`, `Medium`, or `Low`), read from the "Level of risk exposed if this best practice is not established" statement on its official page. The AWS Well-Architected Tool, which AWS China does not offer, reports a missing High practice as a high risk issue (HRI) and a missing Medium practice as a medium risk issue (MRI). `utils/RemediationReport.py` applies the same rule. A page without a published level invalidates the catalog.

`check-mappings.json` maps scanner checks to best practices. The remediation report files each failed check under its mapped best practice; when a check maps to several, it uses the highest-risk one.

## Keeping the catalog current

- `.github/workflows/wa-catalog-drift.yml` runs every Monday and on changes under `frameworks/WA/`. It runs `python frameworks/WA/catalog.py --check`, which compares the committed catalog with the live documentation. The check covers the TOC digest, areas, questions, best-practice titles, URLs, and risk levels, and it flags mappings that point at retired IDs. The job fails on any drift.
- `wa_review.py prepare` refreshes the live TOC by default and freezes it with its SHA-256 digest in the review packet. Use `--offline` only when the documentation cannot be reached.
- Scan reports show the catalog's `retrieved_at` time.

When the drift check fails, refresh both generated files from the live HTTPS table of contents:

```bash
python -m frameworks.WA.catalog
python scripts/validate_frameworks.py
pytest -q
```

The synchronizer validates canonical IDs, uniqueness, relationships, minimum corpus size, pillar coverage, and source provenance before replacing either generated file.
