# Lens review guidance

Lens mode requires an external manifest because lens catalogs differ by publication and availability. Acquire the requested lens from its official AWS documentation over HTTPS and reduce it to JSON before assessment.

Required manifest shape:

```json
{
  "valid": true,
  "validation_errors": [],
  "name": "Lens name",
  "source": {
    "url": "https://docs.aws.amazon.com/...",
    "retrieved_at": "UTC timestamp",
    "sha256": "64-character source digest"
  },
  "counts": {"areas": 1, "questions": 1, "best_practices": 1},
  "areas": [
    {"area_id": "lens", "area_name": "Lens area", "area_type": "lens"}
  ],
  "questions": [
    {
      "question_id": "LENS01",
      "question_title": "Question",
      "area_id": "lens",
      "interview_domains": ["Architecture", "Process"]
    }
  ],
  "best_practices": [
    {
      "bp_id": "LENS01-BP01",
      "bp_title": "Best practice",
      "question_id": "LENS01",
      "area_id": "lens",
      "interview_domains": ["Architecture", "Process"]
    }
  ]
}
```

The manifest must use canonical `PREFIX##-BP##` IDs, unique question/BP IDs, valid parent relationships, source provenance, and complete coverage of the named lens. Do not use semantic-search result snippets as the manifest.

Run prepare with:

```bash
python scripts/wa_review.py prepare \
  --mode lens \
  --lens-manifest /path/to/lens-manifest.json \
  --summary-report ... \
  --api-full ... \
  --output-dir ...
```

Do not imply that a lens review also covers the complete base framework. Run separate packets when both are requested.
