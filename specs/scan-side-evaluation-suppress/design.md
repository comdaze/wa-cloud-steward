# Design: scan-side evaluation record and `--suppress-file`

Requirements: `specs/scan-side-evaluation-suppress/requirements.md` (R1 to R14).
Item: https://github.com/comdaze/service-screener-agent-skill/issues/1

## Approach

Two independent changes in one PR.

1. **Evaluation record.** `Evaluator.run` computes a per-resource record and exposes it through `getInfo()`. `Screener.scanByService` reads it from the same loop that builds the resource identifiers, so the key is the one `api-raw.json` uses. A small tracker records whether listing succeeded per service and Region. Each service process writes `__fork/<service>.evaluation.json`. `main.py` merges these files, and `Screener.generateScreenerOutput` writes `api-evaluation.json`.
2. **`--suppress-file`.** `run_scan.py` accepts the option, resolves it to an absolute path, and appends `--suppress_file <abs>` to the `main.py` command. `run_batch.build_scan_command` appends `--suppress-file <abs>` when the row has it. `run_published_scan` puts it in the row.

## Resource key (answers the open question at design doc line 444)

The Evaluator does not know the key. The Service builds it: `services/ec2/Ec2.py:613` `objs[f"EC2::{instanceData['InstanceId']}"] = obj.getInfo()`. `Screener.scanByService` iterates `resp.items()` and stores `arr[identifier] = obj['results']` (`Screener.py:98-104`), and `arr` becomes the `api-raw.json` entry for that service and Region (`Screener.py:105`). So the evaluation is carried on the `getInfo()` dict and read in that loop as `evaluation[identifier] = obj.get('evaluation')`. Both files then share the key by construction. Test R2.1 asserts the equality on a fixture. The design doc's fallback ("record in the Service layer") is not needed.

Drivers that do not return an `Evaluator.getInfo()` dict have no `evaluation` entry; the loop records `unknown: true` for them (R2.2). `tests/test_scan_accuracy.py:71` and `tests/test_apigateway_cloudwatch_checks.py:112` define fake `getInfo()` returning two keys, so `.get('evaluation')` is required rather than indexing.

## Design-for-reuse check

| Need | Existing mechanism | Decision |
|---|---|---|
| Which check IDs a method writes | `checkIdsWrittenBy` and `instanceReachableFromAttributes` (`services/Evaluator.py:359`, `314`), already used for failed methods at `Evaluator.py:547-554` | Reuse unchanged, for successful methods too. |
| Failed methods list | `failedMethods` in `Evaluator.run` (`Evaluator.py:473`) | Reuse. `not_evaluated` is derived from it; `evaluated` from the other filtered methods. |
| Per-service output through `__fork` and merge in `main.py` | `<service>.coverage.json` written at `Screener.py:178` and read by `collect_coverage_gaps` (`main.py:129-140`) | Reuse the pattern with `<service>.evaluation.json` and `collect_evaluation()`. |
| Region-level "could not run" signal | `ServiceAvailability.record_gap` and `record_unavailable_endpoint` (`utils/ServiceAvailability.py:63-86`) | Not reused as the signal: a failed-check gap and a listing failure share the same record and cannot be told apart without parsing `reason`. The tracker below is called next to `record_unavailable_endpoint` and the three `except` branches in `Screener.py:108-139`. Rejected reuse option: infer from gaps without a `checks` key. Endpoint gaps are recorded with a `checks` list at some sites, so the inference misses them. |
| Per-service listing hook | None. Services call boto clients directly in `advise()` (112 `objs[...]` assignment sites under `services/`). A per-service edit is rejected as too wide. | New: one botocore event handler on the session. |
| Docs/contracts | `skills/aws-service-screener/references/output-contract.md` | Extend. |

## Components

### 1. `services/Evaluator.py`

- Extract the method selection at `Evaluator.py:464-484` into `_selectedMethods(self, serviceName)` returning `(methods, filteredMethods)`. `run` and the checkpoint branch both call it.
- Add `self.evaluation = {'evaluated': [], 'not_evaluated': [], 'unknown': False}` in `init()` (`Evaluator.py:415`).
- New `_recordEvaluation(self, service, filteredMethods, failedMethods)`:
  - `aliased = instanceReachableFromAttributes(self)` once per call. If `aliased`, set `unknown=True`, keep both lists empty, return.
  - For each method in `filteredMethods`: `ids = checkIdsWrittenBy(type(self), method, service)`. If `ids == []`, set `unknown=True`. If the method is in `failedMethods`, add `ids` to `not_evaluated`, otherwise to `evaluated`.
  - `evaluated -= not_evaluated`; store both sorted (R3.5, R3.8).
- Call it at the end of the normal path, before `Checkpoint.markDone` at `Evaluator.py:560`. In the checkpoint branch (`Evaluator.py:453-471`) call it with `failedMethods=[]` before the early `return`. A resumed resource thus follows the same classification as a fresh success (R4).
- `getInfo()` (`Evaluator.py:587`) returns `{'results': ..., 'info': ..., 'evaluation': self.evaluation}`.
- `Checkpoint.markDone` arguments are unchanged (`self.results`, `self.InventoryInfo`), so checkpoint files keep their format.
- Method selection in the sequential branch iterates `methods` and filters inline (`Evaluator.py:497-499`); `filteredMethods` is the same set, so `_recordEvaluation` uses `filteredMethods` for both modes.

### 2. `utils/InventoryTracker.py` (new)

Module-level state guarded by a `threading.Lock`. Each pool worker is its own process (`main.py:552` `Pool`; in sequential mode `main.py:549` calls `scanByService` in the main process, one service at a time), and a worker scans one service at a time (`Screener.scanByService`), so module state is per service.

- `begin()` clears the flag.
- `mark_incomplete()` sets it.
- `complete()` returns `not flag`.
- `attach(session)` registers two handlers on `session.events`:
  - `after-call`: if `parsed.get('Error')` and the operation name starts with `List` or `Describe`, call `mark_incomplete()`. `after-call` is emitted after retries, so a throttle that later succeeded does not count.
  - `after-call-error`: for any operation, call `mark_incomplete()` (transport failure, no parsed response).
- `attach` is called where the session is created: `Screener.py:37` (per-worker session), `main.py:384` and `main.py:387`.

The operation-name filter is the compromise for R5.2. Calls such as Compute Optimizer `GetEC2InstanceRecommendations` return `OptInRequiredException` in ordinary accounts. Counting them would leave `ec2` incomplete in most accounts and disable `resource_gone` resolution everywhere. Counting only `List*`/`Describe*` errors matches the design doc ("calls that list resources", line 235) and errs toward `false` only for enumeration calls. See open question 2.

Call sites that set the flag directly:
- `Screener.py:108-139`, the three `except` branches (`ClientError`, `EndpointConnectionError`, `BotoCoreError`), next to the existing `record_gap`.
- `ServiceAvailability.record_unavailable_endpoint` (`utils/ServiceAvailability.py:83`): the partition lacks the endpoint, so the listing for that feature did not run. China-partition coverage gaps therefore read as incomplete and are never worked around with a global endpoint (R5.6).

### 3. `Screener.scanByService` (`Screener.py:34`)

- Per Region, call `InventoryTracker.begin()` before `serv = ServiceClass(reg)` (`Screener.py:77`).
- In the identifier loop (`Screener.py:98-104`), also build `evaluation[identifier] = obj.get('evaluation') or UNKNOWN`.
- After `advise()` returns or raises, build the Region record `{'inventory_complete': InventoryTracker.complete(), 'resources': evaluation}`. On the three exception branches the record is `inventory_complete: false`, `resources: {}`.
- Keep a dict `evaluationByRegion[region]`, keyed with the same `region` value used for `contexts[service[0]][region]` (`GLOBAL` for global services, R6).
- Write `__fork/<service>.evaluation.json` next to `<service>.coverage.json` (`Screener.py:178`) with the lowercase service name.
- The global-resources branch at `Screener.py:151-157` builds `garr` from `Config.get(globalKey)`. Entries there carry the same `getInfo()` dicts, so the same `.get('evaluation')` is applied. The adjacent line `contexts[service[0]]['GLOBAL'] = arr` assigns `arr`, not `garr` (existing behavior, left unchanged and not touched by this item). The evaluation for `GLOBAL` follows the `contexts` behavior so that keys match `api-raw.json` (R2.1); a fixture test covers a global service.

### 4. `main.py`

- `collect_fork_results` (`main.py:101-127`) splits file names on `.`; a name like `ec2.evaluation.json` has `f[1] == 'evaluation'` and would fall through to the `else` branch and fail on the four-value unpack at `main.py:120`. Add `elif f[1] == "evaluation": continue` next to the `coverage` branch (R7.3).
- New `collect_evaluation()`, same shape as `collect_coverage_gaps` (`main.py:129-140`), returns `{service: {region: record}}`.
- After `Config.set('COVERAGE_GAPS', collect_coverage_gaps())` (`main.py:583`) add `Config.set('EVALUATION', collect_evaluation())`.

### 5. Writing the file

`utils/EvaluationFile.py` (new): `write_evaluation_file(html_folder, account_id, evaluation)` writes `api-evaluation.json` with `schema_version: 1`. It is called from `Screener.generateScreenerOutput` right after `api-raw.json` is written (`Screener.py:230`), which runs before both writers (primary `OutputGenerator`, and the `legacy-fallback` path at `Screener.py:374`), so the file exists on either path. `account_id` comes from `Config.get('stsInfo')['Account']`, the same source as `scanMetadata(...)` (`Screener.py:373`). A write error (`OSError`) propagates: the scan fails with a message naming the file (R1.5). Services selected in the scan but absent from `EVALUATION` (for example a worker that crashed) are not invented.

The file lands in `HTML_ACCOUNT_FOLDER_FULLPATH`, so `output.zip` includes it with no extra step (R1.1).

### 6. `run_batch.py`

- `PUBLISHED_REPORT_FILES` (`run_batch.py:76-80`) gains `'api-evaluation.json'`. `run_account` copies each listed file that exists with `secure_copy` (mode `0600`) and records it (`run_batch.py:556-559`). Add `'api_evaluation': published.get('api-evaluation.json')` to the result dict (`run_batch.py:571`).
- `build_scan_command` (`run_batch.py:367-392`): add `if row.get('suppress_file'): command.extend(['--suppress-file', str(row['suppress_file'])])`, placed with the other optional flags. `.get` keeps rows from `load_manifest` and `run_org_scan.py` working with no new field (R10.4).
- The header comment at `run_batch.py:14` lists published files; add `api-evaluation.json`.

### 7. `run_scan.py`

- `parser.add_argument('--suppress-file', help=...)` next to `--disable-custom-pages` (`run_scan.py:157`).
- After `parse_args`, before the `--work-dir` handling: if the option is set, `path = Path(args.suppress_file).expanduser().resolve()`; `if not path.is_file(): parser.error('--suppress-file: not a file: <path>')`; store `args.suppress_file = str(path)`. This runs for `--dry-run` too (R9.4). Resolution happens in the caller's cwd, before `subprocess.run(..., cwd=str(work_directory))` (`run_scan.py:224-225`), which is why relative paths work (R9.3).
- Command assembly (`run_scan.py:194-215`): `if args.suppress_file: command.extend(['--suppress_file', args.suppress_file])`. `main.py` accepts the underscore spelling (`utils/ArguParser.py:94`).
- `run_published_scan` row (`run_scan.py:110-116`) gains `'suppress_file': args.suppress_file or ''`. The child `run_scan.py` started by `run_account` receives it via `build_scan_command` as an absolute path; `cwd=str(root)` at `run_batch.py:531` does not matter.
- `MON-12` code paths and `run_org_scan.py` are not edited.

### 8. Docs

`docs/Suppressions.md`: add the `run_scan.py --suppress-file` usage, absolute/relative resolution, error on missing file. `skills/aws-service-screener/references/output-contract.md`: add the `api-evaluation.json` schema. `SKILL.md` is read for product rules (not copied) and changed only if its option list names launcher flags.

## Evaluation file schema

```json
{
  "schema_version": 1,
  "account_id": "111122223333",
  "services": {
    "ec2": {
      "us-east-1": {
        "inventory_complete": true,
        "resources": {
          "EC2::i-0123": {"evaluated": ["EBSEncryptionByDefault"], "not_evaluated": [], "unknown": false}
        }
      }
    }
  }
}
```

## Error handling

| Condition | Behavior |
|---|---|
| `checkIdsWrittenBy` returns `[]` | `unknown: true` for the resource; ingest keeps state (design doc 5.4 rule 3). |
| Driver has no `evaluation` in `getInfo()` | Resource recorded `unknown: true`. |
| `advise()` raises | Region `inventory_complete: false`, `resources: {}`, existing `record_gap` unchanged. |
| `List*`/`Describe*` error or transport error | Region `inventory_complete: false`. |
| `api-evaluation.json` write fails | Scan exits non-zero naming the file. |
| `--suppress-file` path missing, a directory, or unreadable | `run_scan.py` exits 2 (argparse error) before scanning. |
| Suppression file has bad JSON | Unchanged: `SuppressionsManager.load_suppressions` warns. Open question 3. |

## Requirement coverage

| Requirement | Where |
|---|---|
| R1 | Components 4, 5 |
| R2 | "Resource key"; Component 3 |
| R3, R4 | Component 1 |
| R5, R6 | Components 2, 3 |
| R7 | Components 1, 4 (extra key and `continue` branch); no change to `OutputGenerator` content |
| R8 | Component 6 |
| R9 | Component 7 |
| R10 | Components 6, 7 |
| R11 | Components 6, 7: no copy of the suppression file, `PUBLISHED_REPORT_FILES` lists fixed names |
| R12 | Component 8 |
| R13 | Testing |
| R14 | Component 7: absolute path, `argv` list, no shell, no content read |

## Testing

All offline, no credentials, no network. New file `tests/test_evaluation_record.py` and additions to `tests/test_batch_scan_manifest.py` and `tests/test_report_locations.py` (both already call `build_scan_command`: `test_batch_scan_manifest.py:84`, `test_report_locations.py:69`).

Evaluation record:
- A fake `Evaluator` subclass with `_checkA` writing `self.results['A']` and `_checkB` raising: resource X (both succeed) and resource Y (B raises) give the lists in R3.3. Needs a stub reporter file or `reporterCheckIds` monkeypatched, as `tests/test_driver_results_convention.py` does.
- A method whose results key is built at run time: `unknown: true`.
- Checkpoint: stub `Checkpoint.isDone`/`getCached`; restored resource gets `evaluated` equal to the fresh success.
- Aliased instance (`self.alias = self.results`): `unknown: true`, empty lists.
- `service::rule` selection: unselected methods in neither list.
- `InventoryTracker`: a stubbed botocore client (`botocore.stub.Stubber`) returning an error on `ListX` pagination page 2 gives `inventory_complete: false`; an error on a `Get*` operation does not; a retried throttle that then succeeds does not. A `Stubber` raising a connection error exercises `after-call-error`; the test asserts the installed botocore version emits that event and fails loudly if not.
- `ServiceAvailability.record_unavailable_endpoint` sets the flag.
- Resource-key equality: run `scanByService`-equivalent loop with a fake service; keys of `evaluation` equal keys of `arr`.
- `collect_fork_results` ignores `*.evaluation.json`; `collect_evaluation` merges two services.
- `write_evaluation_file` output matches the schema; unwritable folder raises.

Launcher:
- `build_scan_command` with and without `suppress_file` (same argv as before when absent).
- `run_scan.main` with `--dry-run`: relative path resolved against a `tmp_path` cwd and printed absolute; missing path exits 2; directory exits 2; no option leaves the command unchanged.
- `run_published_scan` row contains the absolute path (monkeypatch `batch.run_account`).
- `PUBLISHED_REPORT_FILES` publishes `api-evaluation.json` with mode `0600`.

Existing gates: `python3 -m pytest tests`, `tests/test_driver_results_convention.py`. `scripts/validate_frameworks.py` and `scripts/validate_reporter.py` are not triggered because no framework map or reporter JSON changes. No real scan runs; the design doc's "one real scan" (section 13 step 1) is a human step on an authorized account and is not part of this PR.

## Performance

`checkIdsWrittenBy` is an AST analysis (`Evaluator.py:359-380`) and today runs only for failed methods. After this change it runs for every selected method of every resource. A scan of about 7000 resources (design doc 5.7) with tens of methods per driver would repeat the same analysis many times. The design caches the result per `(driverClass, methodName, service)` in a module dict (the key does not depend on the instance). `instanceReachableFromAttributes` is per instance and bounded by `_MAX_REFERENCE_NODES`; it is called once per resource. A test asserts the analysis runs once per key for repeated resources.

## Security

- `--suppress-file` takes a path. Its value reaches `main.py` as one argv element via `subprocess.run` with a list (`run_scan.py:224`, `run_batch.py:529`). No shell.
- The absolute path begins with `/`, so the child cannot read it as an option (R14.3).
- A caller can hide findings by pointing at a permissive file. That authority already exists with `main.py --suppress_file`; this change exposes it on the launcher and the batch builder only. The disclosure of applied suppressions in `api-full.json` `__metadata.suppressions` (`utils/OutputGenerator.py:28`) stays, so a report shows what was hidden (R11.2).
- The suppression file is not copied into `reports/` and no new output includes its content.
- `run_batch.py` and `run_org_scan.py` read no new manifest field, so manifest-supplied paths cannot reach the option (R10.4).
- Instance rules respected: no scan, no AWS credentials, no `logs/` or `reports/` content committed.

## Open questions

1. **Resource key coverage.** The key equality is by construction for every service that returns identifiers from `advise()`. The fixture test covers one regional and one global service. Whether any service builds `api-full.json` rows from something other than `advise()` identifiers is not verified for all services. Decision needed from eng: accept the fixture test as the gate, or add a test that iterates all services with stub clients.
2. **Inventory precision.** The `List*`/`Describe*` filter is a heuristic. Recommended: ship it and record the first real-account result in the PR that adds ingest. Alternative: count every API error (simpler, but opt-in errors such as Compute Optimizer's make most services incomplete). A wrong `false` delays a `resource_gone` resolution; a wrong `true` could resolve a finding for a resource that still exists. Reversible by a later ordinary change.
3. **Missing suppress file inside `main.py`.** `SuppressionsManager.load_suppressions` warns and continues when the file is absent or invalid (`utils/SuppressionsManager.py:35-37`). `run_scan.py` checks existence only. A malformed file still scans unsuppressed. Recommended: leave as is, because the monitoring stage generates the file. Alternative: make `main.py` exit when `--suppress_file` is given and loading fails; that changes behavior of the existing direct CLI and is outside this item.
4. **Security review.** Triage marked Security `notable` for the path handling. The reviewer decides whether the existence check and absolute-path rule in Components 7 are sufficient, or whether the path must also be confined to a directory.
5. **Resumed scans and the tracker.** `inventory_complete` for a resumed scan reflects only the calls made in the resumed process; resources restored from the checkpoint make no listing call. If the resumed run lists nothing that fails, it reports `true`. Whether a resumed scan's inventory should be forced `false` is undecided. Recommended: leave as is; `registerItems` (`services/Service.py:87-94`) still lists resources before filtering, so the listing calls do happen.
