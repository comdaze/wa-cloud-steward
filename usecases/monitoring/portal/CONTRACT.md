# Portal contract (backend <-> frontend <-> CDK)

Source of truth for the three implementers. Design: docs/design/monitoring-phase3.zh-CN.md.

## HTTP API (all JSON unless noted; prefix `/api/v1`)

Errors: `{"error": "<code>", "message": "<text>"}` with 400/401/403/404/409/429/501/503.
Lists: `{"items": [...], "next_cursor": "<opaque>"|null}`; query `cursor`, `limit` (default 50, max 200).
Every non-GET request needs header `X-CSRF-Token` (value from `/me`), `Content-Type: application/json`, same-origin.
401 on any API call means "go to `/saml/login?next=<relative path>`".

| Endpoint | Method | Role | Body / query | Response |
|---|---|---|---|---|
| `/me` | GET | any | | `{user_id, display_name, roles:[viewer|operator|approver|admin], permissions:[<perm>], csrf_token, agent_enabled:false}` |
| `/plans`, `/plans/{id}` | GET | viewer | | plan items as stored in Plans table |
| `/plans` | POST | operator | plan JSON | `{plan}` (revision assigned) ; 400 `{error:"invalid_plan", fields:{<path>:<msg>}}` |
| `/plans/{id}` | PUT | operator | plan JSON incl. `revision` | `{plan}` ; 409 `revision_conflict` |
| `/plans/{id}` | DELETE | operator | | `{deleted:true}` |
| `/plans/{id}/runs` | POST | operator | | `{run: <dispatcher response>}` |
| `/plans/{id}/sync` | GET | viewer | | `{schedule_state: str\|null, last_error: str\|null}` |
| `/runs` | GET | viewer | `plan_id` | items: run records |
| `/runs/{id}` | GET | viewer | | `{run, accounts:[{account_id,status,counts,error}]}` |
| `/runs/{id}/retry` | POST | operator | | `{run}` |
| `/posture` | GET | viewer | `plan_id`, `scope` (ORG, OU#.., ACCT#..) | `{point: <trend point>\|null}` |
| `/trend` | GET | viewer | `plan_id`,`scope`,`since`,`until`,`cursor` | items: trend points `{started_at, run_id, counts:{open,new,resolved,suppressed,...,by_severity,by_service,by_category}, partial, annotations, accounts}` |
| `/accounts`, `/accounts/{id}` | GET | viewer | | items `{account_id, ancestors, left_org, last_run}` ; detail `{account, exceptions, recent_runs}` |
| `/findings` | GET | viewer | `account_id` OR `service`+`check_id`; `status`,`severity`,`region` | items finding STATE rows |
| `/findings/{id}` | GET | viewer | | `{finding, observations:[{run_id,outcome,run_started_at,reason}]}` |
| `/findings/export` | POST | viewer | same filters as body | `{name, rows, download_path}` ; then GET download_path (text/csv) |
| `/exports/{name}` | GET | viewer (own export only) | | text/csv attachment |
| `/reports/{run}/{account}/{name}` | GET | viewer (`scan.log`: operator) | name in ACCOUNT_ARTIFACTS or `html` | raw file; `html` = sandboxed index.html of report.zip |
| `/reports/{run}/trend-summary.{json|md}` | GET | viewer | | raw file |
| `/exceptions` | GET | viewer | `account_id`,`status` | items |
| `/exceptions` | POST | operator | `{account_id,service,check_id,resource_id?,reason,expires_at}` | `{exception}` |
| `/exceptions/{id}/decision` | POST | approver | `{approve: bool}` | `{exception}` ; 403 `self_approval` |
| `/settings/roles` | GET/PUT | admin | `{viewer:[gid],operator:[gid],approver:[gid],admin:[gid]}` | same + `names:{gid:name}` |
| `/settings/channels` | GET | admin | | `{items:[{name,type,configured:true}]}` |
| `/settings/channels` | POST | admin | `{name,type,url,secret?}` | `{name,type,configured:true}` |
| `/settings/channels/{name}` | DELETE | admin | | `{deleted:true}` |
| `/settings/channels/{name}/test` | POST | admin | | `{sent:[...], failed:[...]}` |
| `/audit` | GET | approver, admin | `actor`,`session_id`,`since`,`until`,`cursor` | `{items:[{time,event,actor,phase,result,target,...,unknown_result?}], incomplete:bool, session_users_conflict:bool, next_cursor}` |
| `/agent/*` | any | any | | 501 `{error:"not_implemented"}` |

Non-API: `/healthz` (GET, no auth), `/saml/login?next=`, `/saml/acs`, `/saml/metadata`, `POST /saml/logout`,
`/` and any other non-`/api` path serve the SPA (`index.html`, static files from `STATIC_DIR`).
The sandbox report iframe src: `/api/v1/reports/{run}/{account}/html`.

Permissions in `/me.permissions` (frontend hides controls by them):
`view`, `export`, `scan_log`, `plans_write`, `runs_trigger`, `exceptions_submit`, `exceptions_decide`, `audit_view`, `settings_write`.

## Container environment (backend reads; CDK sets)

Phase-1 names: `PLANS_TABLE RUNS_TABLE FINDINGS_TABLE TREND_TABLE EXCEPTIONS_TABLE BUCKET KMS_KEY_ARN PARTITION ACCOUNT_ID ALLOWED_EMAIL_DOMAINS ORGANIZATION_ID`
Lambda: `DISPATCHER_FUNCTION ALERT_FUNCTION`; `PLAN_SYNC_DLQ_URL`; `SCHEDULE_GROUP` (= `ServiceScreenerMonitor`).
Portal: `PORTAL_DOMAIN_NAME PORTAL_PORT(8080) STATIC_DIR(/app/static)`
`IDENTITY_STORE_ID IDENTITY_STORE_REGION IDP_METADATA_SECRET_ARN SP_KEY_SECRET_ARN`
`SESSIONS_TABLE AUDIT_TABLE SETTINGS_TABLE`
`SESSION_IDLE_MINUTES(30) SESSION_ABSOLUTE_MINUTES(480) ROLE_MAPPING_OVERRIDE(false)`
`VIEWER_GROUP_IDS OPERATOR_GROUP_IDS APPROVER_GROUP_IDS ADMIN_GROUP_IDS` (comma lists, initial values)
`WEBHOOK_SECRET_PREFIX` (default `service-screener-monitor/webhook/`)
Table keys: Sessions `pk` (S), TTL attr `ttl`; Audit PK `pk` (`DAY#yyyy-mm-dd`) SK `sk`, GSI `ByActor` (`actor`,`time`), GSI `BySession` (`mcp_session_id`,`time`), TTL `ttl`; Settings `key` (S).
Task role name is fixed: `ServiceScreenerPortalTask` (must be listed in phase-1 CONFIG_WRITER_ARNS and REPORT_READER_ARNS, and in the KMS key policy of phase 1, because the phase-1 bucket policy and table policies deny everyone else).

## Lambdas (code owned by backend, infra by CDK)
- `portal/lambda/audit_ingest/handler.py`: env `AUDIT_TABLE`; triggered by S3 ObjectCreated on the CloudTrail bucket (`MCP_TRAIL_BUCKET`, parameter, imported bucket) and by a CloudWatch Logs subscription filter on `MCP_RUNTIME_LOG_GROUP` (optional parameter). Needs `s3:GetObject` on the trail bucket, `dynamodb:PutItem` on Audit.
- `portal/lambda/audit_reconcile/handler.py`: env `AUDIT_TABLE`; hourly EventBridge rule; needs `dynamodb:Query`, `PutItem` on Audit.
- Both import `portal_audit` from `portal/lambda/_shared` -> CDK stages `portal/backend/portal/audit_core.py` (pure module, only boto3) next to the handler; handlers do `from audit_core import ...`.
- Portal stage CDK env (app.py): `MONITORING_STAGE=portal` + env vars named exactly like the stack parameters in design 3.1/9 upper-snake-cased: `PORTAL_VPC_ID PORTAL_SUBNET_IDS PORTAL_ALLOWED_CIDRS PORTAL_DOMAIN_NAME PORTAL_CERTIFICATE_ARN IDENTITY_STORE_ID IDENTITY_STORE_REGION IDP_METADATA_SECRET_ARN PORTAL_IMAGE (by digest) CREATE_VPC_ENDPOINTS ENABLE_ALB_ACCESS_LOGS PORTAL_DESIRED_COUNT PORTAL_ABSOLUTE_TIMEOUT_MINUTES ROLE_MAPPING_OVERRIDE MCP_TRAIL_BUCKET MCP_RUNTIME_LOG_GROUP` plus phase-1 outputs `PLANS_TABLE_NAME RUNS_TABLE_NAME FINDINGS_TABLE_NAME TREND_TABLE_NAME EXCEPTIONS_TABLE_NAME BUCKET_NAME DISPATCHER_FUNCTION_NAME ALERT_FUNCTION_NAME PLAN_SYNC_DLQ_URL KMS_KEY_ARN`.

## Additional container env (added later)
`EXPORT_BUCKET` (portal-owned bucket, 1-day lifecycle on `exports/`), `MCP_AUDIT_ENABLED` (`true` iff MCP_TRAIL_BUCKET is set), `ALERT_FUNCTION` is also invoked synchronously (RequestResponse) for test messages, `IDC_ACCESS_PORTAL_URL` (optional), `PORTAL_ALLOWED_EMAIL_DOMAINS` not needed (use ALLOWED_EMAIL_DOMAINS), `CURSOR_KEY_SECRET_ARN` = the SP key secret ARN (cursor HMAC key is derived from it).
Task role additionally needs `secretsmanager:ListSecrets` (resource `*`, list names only), `sqs:ReceiveMessage` on the PlanSync DLQ, `scheduler:GetSchedule`.
The two Lambdas: handler entry `handler.handler`; ingest env `AUDIT_TABLE`, `MCP_AUDIT_BUCKET_PREFIX` optional; reconcile env `AUDIT_TABLE`.
`WA_CATALOG_PATH` (default `/app/wa-catalog.json`, baked into the image): Well-Architected catalog used to check that a cited `bp_id` exists; without it, ids seen on findings STATE rows are used.
`PORTAL_ALLOW_HTTP=true` adds a port 80 listener and ingress (test only; login stays on HTTPS); `PORTAL_PUBLIC_TASKS=true` gives Fargate tasks a public IP (test VPCs without NAT; default false).
`PORTAL_INTERNET_FACING=true` makes the ALB internet-facing (default false); restrict `PORTAL_ALLOWED_CIDRS` to your own public IP/32 when using it.
`PORTAL_LISTENERS_ENABLED=false` temporarily removes both listeners so the ALB can be replaced without the target group being attached to two load balancers.
`PORTAL_VPC_ENDPOINT_SERVICES` / `PORTAL_GATEWAY_ENDPOINT_SERVICES` override the endpoint lists when the VPC already has some (empty = defaults).
`PORTAL_TASK_SECURITY_GROUP_ID` reuses a stable task security group (so an existing Secrets Manager endpoint can authorize it); the stack adds ALB ingress/egress rules to it.
