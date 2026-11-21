# AWS Well-Architected Framework module

This module replaces the legacy security-only framework with a complete catalog generated from the current AWS Well-Architected Framework documentation. It is documentation-driven and does not call the Well-Architected Tool API, so the same report generation path works in global AWS partitions and in the `aws-cn` partition.

The catalog models Cloud Foundations separately from the six Well-Architected workload pillars. The committed `catalog.json` records every published framework area, question, best practice, canonical ID, title, and documentation URL. `map.json` adapts that catalog to the Service Screener framework renderer. A best practice with no entry in `check-mappings.json` remains visible and is reported as `Not available`; it is never treated as a successful automated check.

Refresh both generated files from the live HTTPS table of contents:

```bash
python -m frameworks.WA.catalog
python scripts/validate_frameworks.py
pytest -q
```

The synchronizer validates canonical IDs, uniqueness, relationships, minimum corpus size, pillar coverage, and source provenance before replacing either generated file.
