# Requirements: scan-side evaluation record and `--suppress-file`

Item: https://github.com/comdaze/service-screener-agent-skill/issues/1
Source design: `docs/design/monitoring-phase1.zh-CN.md` section 13 step 1 (scan side only), sections 5.2 (line 211), 7 and 11.1.

## Problem

`api-full.json` lists only failed results, so a consumer cannot tell a check that passed from a check that did not run (`docs/design/monitoring-phase1.zh-CN.md:213`). The later ingest stage needs that distinction to mark a finding `resolved` only when its check ran (`docs/design/monitoring-phase1.zh-CN.md:253`, section 5.4). Separately, `main.py` accepts `--suppress_file` (`utils/ArguParser.py:94`) but the skill launcher `skills/aws-service-screener/scripts/run_scan.py` and the batch command builder `run_batch.build_scan_command` (`run_batch.py:367-392`) cannot pass it on.

## Outcome

1. Every scan writes `api-evaluation.json` beside `api-full.json`, recording per resource which checks ran, which did not, and per service and Region whether the resource listing was complete.
2. `run_scan.py --suppress-file <path>` reaches `main.py --suppress_file`, directly and through `run_batch.build_scan_command`.

## Scope

In scope: `services/Evaluator.py`, `Screener.py`, `main.py` result collection, `utils/OutputGenerator.py` file writing, `run_scan.py`, `run_batch.py` (`build_scan_command` and the published file list), tests, `docs/Suppressions.md` and `skills/aws-service-screener/references/output-contract.md`.

Out of scope (stated by the item):
- No `usecases/monitoring/` CDK, Lambda or Batch code.
- No deployment, no scan of a real account.
- No change to MON-12 (done in `df39ac6`).
- No `--suppress-file` option on `run_batch.py` or `run_org_scan.py`.
- The suppression file format is unchanged (`utils/SuppressionsManager.py`).

## Requirements

### R1. Evaluation file is written

`api-evaluation.json` is written to the account HTML folder next to `api-full.json` on every successful scan, and is included in `output.zip`.

Acceptance criteria:
1. After a scan the file exists in `adminlte/aws/<account_id>/` and parses as JSON.
2. Top level has `schema_version` (integer `1`), `account_id` (string equal to `api-full.json` `__metadata` account) and `services`.
3. `services` is keyed by lowercase service name, then by Region as in `api-raw.json`; each Region entry has `inventory_complete` (boolean) and `resources` (object).
4. A service that scanned no resources in a Region still has the Region entry with `resources: {}`.
5. When the file cannot be written, the scan fails with a message naming `api-evaluation.json`. It does not finish silently without the file.

### R2. Resource key equals the `api-full.json` key

Each key under `resources` is the identical string that the service's `advise()` returns as the resource identifier (for example `EC2::i-0123`).

Acceptance criteria:
1. For a fixture scan, the set of keys under `resources` for a service and Region equals the set of resource identifiers in `api-raw.json` for the same service and Region.
2. A resource whose driver recorded no evaluation data appears with `"unknown": true` and empty `evaluated` and `not_evaluated`. It is never omitted and never reported as evaluated.

### R3. Per-resource evaluation record

Each resource entry is `{"evaluated": [...], "not_evaluated": [...], "unknown": <bool>}`. The lists hold check IDs from the service's reporter file (`services/<service>/<service>.reporter.json` plus `general.reporter.json`).

Acceptance criteria:
1. A `_check*` method that returns without raising adds the check IDs given by `checkIdsWrittenBy` to `evaluated`.
2. A `_check*` method that raises adds its `checkIdsWrittenBy` IDs to `not_evaluated`.
3. With check A passing on resource X and check B raising on resource Y of the same driver class, the file lists A in `evaluated` for X, and B in `not_evaluated` for Y and not in `evaluated` for Y.
4. When `checkIdsWrittenBy` returns an empty list for any executed method of the resource, `unknown` is `true` for that resource. This includes the case where the method raised.
5. A check ID that appears in both lists is kept only in `not_evaluated`.
6. A method excluded by a `service::rule` selection (`Evaluator.run` `filteredMethods`) appears in neither list.
7. When `instanceReachableFromAttributes(self)` is true for a resource, `unknown` is `true` and both lists are empty for that resource.
8. Both lists are sorted and contain no duplicates.

### R4. Resumed resources

A resource restored from a checkpoint is recorded as fully evaluated.

Acceptance criteria:
1. A resource restored from `Checkpoint.getCached` has the same `evaluated` list that a fresh successful run of the same methods would produce, and an empty `not_evaluated`.
2. `unknown` for a restored resource follows R3.4 and R3.7 as for a fresh run.
3. A resource with failed methods is not checkpointed (unchanged behavior, `services/Evaluator.py:560`), so it is re-run and re-recorded on resume.

### R5. Inventory completeness

`inventory_complete` is `true` for a service and Region only when no AWS API call made for that service in that Region failed and `advise()` returned normally.

Acceptance criteria:
1. A Region where every API call succeeded has `inventory_complete: true`.
2. A Region where any API call returned an error response (including `AccessDenied` and an error on a later page) has `inventory_complete: false`.
3. A Region where `advise()` raised `ClientError`, `EndpointConnectionError` or another `BotoCoreError` (`Screener.py:108-139`) has `inventory_complete: false`.
4. A service that is unavailable in the partition (a China-partition coverage gap recorded through `ServiceAvailability.record_unavailable_endpoint`) has `inventory_complete: false` for that Region.
5. A partial failure never turns a `false` back to `true` within the same service and Region.
6. No code path calls a global endpoint to make a China-partition gap read as complete.

### R6. Global services

Global services (`Config.GLOBAL_SERVICES`) are recorded under the single Region key `GLOBAL`, matching `api-raw.json`.

Acceptance criteria:
1. A global service has exactly one Region entry, `GLOBAL`.
2. Its `inventory_complete` follows R5 using the Region the scanner used for the global endpoint.

### R7. Existing outputs unchanged

Acceptance criteria:
1. `api-full.json`, `api-raw.json`, the summary reports and the remediation reports have the same content as before this change for the same scan input.
2. `coverage_gaps` is unchanged.
3. `collect_fork_results` (`main.py:101`) ignores the new per-service evaluation file and does not raise on it.
4. The existing per-driver `getInfo()` consumers (`Screener.py:98-104`, `Service.advise` implementations) work with the extra key.

### R8. Evaluation file is published by the batch launcher

Acceptance criteria:
1. A batch or published scan copies `api-evaluation.json` into `reports/<run-id>/<account>/` with mode `0600`, like `api-full.json` (`run_batch.py:76-80`, `run_batch.py:556-559`).
2. The per-account result record has an `api_evaluation` path when the file was published.
3. A scan that produced no evaluation file is not reported as failed by the publisher on that ground alone (the scanner already fails under R1.5).

### R9. `--suppress-file` on `run_scan.py`

Acceptance criteria:
1. `run_scan.py --suppress-file <path>` is accepted. Without it, `main.py` is invoked exactly as before.
2. With it, the `main.py` command contains `--suppress_file <absolute path>`.
3. A relative path is resolved against the caller's working directory, before `run_scan.py` changes the working directory to the scanner work directory (`run_scan.py:224-225`).
4. A path that does not exist or is not a regular file makes `run_scan.py` exit with an error naming the option, before any scan starts, in both normal and `--dry-run` modes. The scan never proceeds with suppression silently dropped (the `main.py` behavior at `utils/SuppressionsManager.py:35-37` warns and continues).
5. `~` in the path is expanded.
6. The path is passed as one argv element. No shell is involved.
7. The `Command:` line printed by `run_scan.py` (`run_scan.py:219`) shows the option, so the scan log records which file applied.

### R10. `--suppress-file` through the batch command builder

Acceptance criteria:
1. A row with `suppress_file` set yields `--suppress-file <value>` in `build_scan_command`. A row without the key, or with an empty value, yields the same command as before.
2. `run_published_scan` (`run_scan.py:92`) carries `args.suppress_file` into the `row` it builds (`run_scan.py:110-116`), already absolute (R9.3).
3. `run_account` still runs the child with `cwd=str(root)` (`run_batch.py:531`), and the file is found there because the value is absolute.
4. `load_manifest` rows and `run_org_scan.py` do not gain a `suppress_file` field. A manifest column named `suppress_file` is not read.

### R11. Suppression file contents stay out of the repository outputs

Acceptance criteria:
1. The suppression file is not copied into `reports/<run-id>/` or `output.zip` by this change.
2. The existing disclosure in `api-full.json` `__metadata.suppressions` still lists the suppressions that were applied.

### R12. Documentation

Acceptance criteria:
1. `docs/Suppressions.md` documents `run_scan.py --suppress-file`, relative-path resolution and the missing-file error.
2. `skills/aws-service-screener/references/output-contract.md` documents `api-evaluation.json` and its fields.
3. `skills/aws-service-screener/SKILL.md` is changed only if the launcher option list there needs the new option, and does not copy product rules.

### R13. Tests

Acceptance criteria:
1. Tests for R1 to R6 and the evaluation items in section 11.1 of the design document: method success on one resource and failure on another; empty `checkIdsWrittenBy` gives `unknown`; checkpoint-restored resource is evaluated; listing failure gives `inventory_complete: false`.
2. Tests for R9 and R10: command shape with and without the option, relative-path resolution, missing-file error, `run_published_scan` row.
3. Tests run offline: no AWS credentials, no network, no account scan.
4. `tests/test_driver_results_convention.py` still passes.
5. If `frameworks/` maps or reporter JSON are not changed, `scripts/validate_frameworks.py` and `scripts/validate_reporter.py` are not required.

### R14. Security

Acceptance criteria:
1. `--suppress-file` accepts a path only. Its content is parsed by the existing `SuppressionsManager`, unchanged.
2. The option never makes `run_scan.py` read the file's content for anything other than the existence check in R9.4.
3. The value cannot be read as an option by the child (an absolute path always starts with `/`; a path resolving to a name beginning with `-` is made absolute first).
4. The resolved path is not echoed anywhere except the `Command:` line (R9.7) and the error text of R9.4.

## Unchanged behavior to protect

- Scan with no `--suppress-file` produces the same `main.py` argv as before.
- Partition handling in `run_batch.derive_partition` and the China-partition behavior of services are untouched.
- Failed check methods still produce `ServiceAvailability.record_gap` entries with the same fields (`services/Evaluator.py:546-554`).
- Checkpoint contents and format (`Checkpoint.markDone` arguments) are unchanged.

## Not verified yet

- That every service's `advise()` identifier equals its `api-full.json` resource key (`docs/design/monitoring-phase1.zh-CN.md:444`). Design section "Resource key" gives the check; the test in R2.1 is the gate.
- Cost of running `checkIdsWrittenBy` for every successful method of every resource (the design document lists only the resource-key and inventory questions, lines 444-445). Design section "Performance" requires a measurement before merge.
