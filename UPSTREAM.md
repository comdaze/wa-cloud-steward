# Upstream synchronization

The scanner and scheduler infrastructure are synchronized from:

- Repository: `https://github.com/aws-samples/service-screener-v2`
- Branch: `main`
- Commit: `4ba3146a7593b72ce740dadccb1e05ae599e43e7`
- Commit subject: `Merge pull request #274 from inrsta/fix/athena-managed-query-results-encryption`

Intentional exclusions:

- `frameworks/WAFS`: replaced by the documentation-driven `frameworks/WA` module.
- `q-dev`, `usecases/mcp`, and `usecases/wa-summarizer`: agent, MCP, and summarizer development is outside the current scope.

China compatibility is maintained locally through partition-aware session/global-region selection, partition-aware cross-account role ARNs, and partition-aware scheduler infrastructure. Future upstream refreshes must preserve those adaptations and regenerate the WA catalog with `python -m frameworks.WA.catalog`.
