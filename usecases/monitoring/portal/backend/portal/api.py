"""JSON API under /api/v1 (design 5). Every route declares the permission it needs (4.4)."""

import csv
import io
import json
import re
from datetime import timedelta

from boto3.dynamodb.conditions import Attr
from fastapi import APIRouter, Body, Depends, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from monitor import exceptions as exc
from monitor import plans as plan_rules
from monitor.common import ACCOUNT_PATTERN, PLAN_ID_PATTERN, RUN_ID_PATTERN, utc_now
from monitor.store import to_dynamo, to_plain

from . import audit_core, queries, reports
from .audit import AuditUnavailable, serialize
from .channels import ChannelError
from .config import ROLES
from .cursors import BadCursor, query_hash
from .roles import PERMISSIONS

GROUP_ID = re.compile(r'^[A-Za-z0-9-]{1,64}$')
FINDING_ID = re.compile(r'^[0-9a-f]{64}$')
SCOPE = re.compile(r'^(ORG|OU#[A-Za-z0-9-]{1,40}|ACCT#\d{12})$')
EXPORT_NAME = re.compile(r'^[0-9TZ.-]{10,40}\.csv$')
SEVERITIES = ('H', 'M', 'L', 'I', '?')
FINDING_STATUSES = ('open', 'resolved', 'suppressed', 'out_of_scope')
CSV_COLUMNS = ('account_id', 'region', 'service', 'check_id', 'resource', 'severity', 'status', 'first_seen_at',
               'last_seen_at', 'resolved_at', 'finding_id')
SPECIAL = ('=', '+', '-', '@', '\t', '\r')


def mount(app, deps, principal, ApiError):
    router = APIRouter(prefix='/api/v1')
    settings, store = deps.settings, deps.store

    def need(permission):
        allowed = PERMISSIONS[permission]

        def dependency(user=Depends(principal)):
            if not set(allowed) & set(user.roles):
                raise ApiError(403, 'forbidden', 'your role does not allow this')
            return user
        return dependency

    # ---- helpers ----
    def decode_cursor(raw, *query):
        try:
            return deps.cursors.decode(raw, query_hash(*query))
        except BadCursor as error:
            raise ApiError(400, 'bad_cursor', str(error))

    def page(items, position, *query):
        return {'items': items, 'next_cursor': deps.cursors.encode(position, query_hash(*query))}

    def body_of(payload):
        if not isinstance(payload, dict):
            raise ApiError(400, 'invalid_request', 'JSON object expected')
        return payload

    def cancelled(error):
        codes = [r.get('Code') for r in getattr(error, 'response', {}).get('CancellationReasons', [])]
        return 'ConditionalCheckFailed' in codes

    def audited_write(event, user, target, operations, details=None, conflict='conflict'):
        """intent -> one transaction with the config write and the result record (7.1)."""
        try:
            event_id = deps.audit.intent(event, user.ctx, target, details)
        except AuditUnavailable:
            raise ApiError(503, 'audit_unavailable', 'the audit log is unavailable; nothing was changed')
        try:
            deps.audit.transact(event, event_id, user.ctx, operations, target, details)
        except Exception as error:
            if cancelled(error):
                raise ApiError(409, conflict, 'the record changed or already exists')
            raise
        return event_id

    def audited_call(event, user, target, call, details=None):
        """intent -> external call -> result (7.1, non-DynamoDB operations)."""
        try:
            event_id = deps.audit.intent(event, user.ctx, target, details)
        except AuditUnavailable:
            raise ApiError(503, 'audit_unavailable', 'the audit log is unavailable; nothing was done')
        try:
            value = call()
        except Exception as error:
            deps.audit.result(event, event_id, user.ctx, ok=False, target=target)
            if isinstance(error, ChannelError):
                raise
            raise ApiError(502, 'operation_failed', type(error).__name__)
        deps.audit.result(event, event_id, user.ctx, ok=True, target=target, details=details)
        return value

    def table(name):
        return getattr(store, name).name

    # ---- me ----
    @router.get('/me')
    def me(user=Depends(principal)):
        return {'user_id': user.user_id, 'display_name': user.display_name, 'roles': user.roles,
                'permissions': user.permissions, 'csrf_token': user.csrf, 'agent_enabled': False}

    # ---- plans ----
    def plan_fields(message):
        match = re.match(r'^([A-Za-z_][\w.\[\]]*)\b', message)
        return {match.group(1) if match else 'plan': message}

    def validated(plan):
        try:
            return plan_rules.validate_plan(plan, settings.region, settings.allowed_email_domains,
                                            webhook_exists=deps.channels.exists)
        except plan_rules.InvalidPlan as error:
            raise ApiError(400, 'invalid_plan', str(error), fields=plan_fields(str(error)))

    @router.get('/plans')
    def list_plans(user=Depends(need('view'))):
        return {'items': sorted(store.list_plans(), key=lambda p: p['plan_id']), 'next_cursor': None}

    @router.get('/plans/{plan_id}')
    def get_plan(plan_id: str, user=Depends(need('view'))):
        plan = store.get_plan(plan_id) if PLAN_ID_PATTERN.fullmatch(plan_id) else None
        if plan is None:
            raise ApiError(404, 'not_found', 'plan not found')
        return {'plan': plan}

    @router.post('/plans')
    def create_plan(payload=Body(...), user=Depends(need('plans_write'))):
        plan = validated(dict(body_of(payload), revision=1))
        operation = {'Put': {'TableName': table('plans'), 'Item': serialize(to_dynamo(plan)),
                             'ConditionExpression': 'attribute_not_exists(plan_id)'}}
        audited_write('plan_create', user, plan['plan_id'], [operation], {'revision': 1})
        return {'plan': plan}

    @router.put('/plans/{plan_id}')
    def update_plan(plan_id: str, payload=Body(...), user=Depends(need('plans_write'))):
        payload = body_of(payload)
        current = store.get_plan(plan_id) if PLAN_ID_PATTERN.fullmatch(plan_id) else None
        if current is None:
            raise ApiError(404, 'not_found', 'plan not found')
        if payload.get('plan_id') != plan_id:
            raise ApiError(400, 'invalid_plan', 'plan_id in the body must match the URL', fields={'plan_id': 'mismatch'})
        if payload.get('revision') != current['revision']:
            raise ApiError(409, 'revision_conflict', 'the plan was changed by someone else', revision=current['revision'])
        plan = validated(dict(payload, revision=current['revision'] + 1))
        names = {'#r': 'revision'}
        operation = {'Put': {'TableName': table('plans'), 'Item': serialize(to_dynamo(plan)),
                             'ConditionExpression': '#r = :r', 'ExpressionAttributeNames': names,
                             'ExpressionAttributeValues': serialize({':r': current['revision']})}}
        changed = sorted(k for k in set(plan) | set(current) if plan.get(k) != current.get(k) and k != 'revision')
        audited_write('plan_update', user, plan_id, [operation],
                      {'from_revision': current['revision'], 'to_revision': plan['revision'], 'changed': changed},
                      conflict='revision_conflict')
        return {'plan': plan}

    @router.delete('/plans/{plan_id}')
    def delete_plan(plan_id: str, user=Depends(need('plans_write'))):
        if PLAN_ID_PATTERN.fullmatch(plan_id) is None or store.get_plan(plan_id) is None:
            raise ApiError(404, 'not_found', 'plan not found')
        operation = {'Delete': {'TableName': table('plans'), 'Key': serialize({'plan_id': plan_id}),
                                'ConditionExpression': 'attribute_exists(plan_id)'}}
        audited_write('plan_delete', user, plan_id, [operation])
        return {'deleted': True}

    def invoke_dispatcher(payload):
        response = deps.lambda_client.invoke(FunctionName=settings.dispatcher_function,
                                             Payload=json.dumps(payload).encode('utf-8'))
        data = response['Payload'].read()
        if response.get('FunctionError'):
            raise RuntimeError('dispatcher error')
        return json.loads(data.decode('utf-8') or 'null')

    @router.post('/plans/{plan_id}/runs')
    def trigger_run(plan_id: str, user=Depends(need('runs_trigger'))):
        if PLAN_ID_PATTERN.fullmatch(plan_id) is None or store.get_plan(plan_id) is None:
            raise ApiError(404, 'not_found', 'plan not found')
        run = audited_call('run_trigger', user, plan_id, lambda: invoke_dispatcher(
            {'plan_id': plan_id, 'trigger': 'manual'}))
        return {'run': run}

    @router.post('/runs/{run_id}/retry')
    def retry_run(run_id: str, user=Depends(need('runs_trigger'))):
        run = store.get_run(run_id) if RUN_ID_PATTERN.fullmatch(run_id) else None
        if run is None:
            raise ApiError(404, 'not_found', 'run not found')
        result = audited_call('run_retry', user, run_id, lambda: invoke_dispatcher(
            {'plan_id': run['plan_id'], 'trigger': 'retry', 'retry_of': run_id}), {'plan_id': run['plan_id']})
        return {'run': result}

    @router.get('/plans/{plan_id}/sync')
    def plan_sync(plan_id: str, user=Depends(need('view'))):
        if PLAN_ID_PATTERN.fullmatch(plan_id) is None:
            raise ApiError(404, 'not_found', 'plan not found')
        state = last_error = None
        try:
            state = deps.scheduler.get_schedule(Name='plan-' + plan_id, GroupName=settings.schedule_group)['State']
        except Exception as error:
            if getattr(error, 'response', {}).get('Error', {}).get('Code') != 'ResourceNotFoundException':
                last_error = 'schedule state unavailable'
        if settings.plan_sync_dlq_url:
            try:  # peek: visibility timeout 0 leaves the messages in the queue
                messages = deps.sqs.receive_message(QueueUrl=settings.plan_sync_dlq_url, MaxNumberOfMessages=10,
                                                    VisibilityTimeout=0, WaitTimeSeconds=0).get('Messages', [])
                for message in messages:
                    if plan_id in message.get('Body', ''):
                        last_error = 'PlanSync failed for this plan (see the PlanSync dead-letter queue)'
            except Exception:
                last_error = last_error or 'dead-letter queue unavailable'
        return {'schedule_state': state, 'last_error': last_error}

    # ---- runs, posture, trend, accounts ----
    @router.get('/runs')
    def list_runs(plan_id: str, cursor: str = None, user=Depends(need('view'))):
        if PLAN_ID_PATTERN.fullmatch(plan_id) is None:
            raise ApiError(400, 'invalid_request', 'plan_id is invalid')
        items, position = queries.runs(store, plan_id, decode_cursor(cursor, 'runs', plan_id))
        return page(items, position, 'runs', plan_id)

    @router.get('/runs/{run_id}')
    def get_run(run_id: str, user=Depends(need('view'))):
        run, accounts = queries.run_detail(store, run_id) if RUN_ID_PATTERN.fullmatch(run_id) else (None, [])
        if run is None:
            raise ApiError(404, 'not_found', 'run not found')
        return {'run': run, 'accounts': accounts}

    def scope_of(value):
        if not SCOPE.fullmatch(value or ''):
            raise ApiError(400, 'invalid_request', 'scope must be ORG, OU#<id> or ACCT#<12 digits>')
        return value

    def plan_of(value):
        if not PLAN_ID_PATTERN.fullmatch(value or ''):
            raise ApiError(400, 'invalid_request', 'plan_id is invalid')
        return value

    @router.get('/posture')
    def posture(plan_id: str, scope: str = 'ORG', user=Depends(need('view'))):
        return {'point': queries.posture(store, plan_of(plan_id), scope_of(scope))}

    @router.get('/trend')
    def trend(plan_id: str, scope: str = 'ORG', since: str = None, until: str = None, cursor: str = None,
              user=Depends(need('view'))):
        points = queries.trend(store, plan_of(plan_id), scope_of(scope), since, until)
        offset = decode_cursor(cursor, 'trend', plan_id, scope, since, until) or 0
        window = points[offset:offset + queries.MAX_LIMIT]
        more = offset + len(window) if offset + len(window) < len(points) else None
        return page(window, more, 'trend', plan_id, scope, since, until)

    @router.get('/accounts')
    def accounts(user=Depends(need('view'))):
        return {'items': queries.accounts(store), 'next_cursor': None}

    @router.get('/accounts/{account_id}')
    def account(account_id: str, user=Depends(need('view'))):
        if ACCOUNT_PATTERN.fullmatch(account_id) is None:
            raise ApiError(404, 'not_found', 'account not found')
        entry = store.registry().get(account_id)
        if entry is None:
            raise ApiError(404, 'not_found', 'account not found')
        recent = []
        for plan in sorted(store.list_plans(), key=lambda p: p['plan_id'])[:3]:
            for run in queries.runs(store, plan['plan_id'])[0][:3]:
                result = store.account_results(run['run_id']).get(account_id)
                if result:
                    recent.append(dict(result, run_id=run['run_id'], plan_id=plan['plan_id'],
                                       started_at=run.get('started_at')))
        return {'account': dict(entry, account_id=account_id),
                'exceptions': [e for e in store.list_exceptions() if e.get('account_id') == account_id],
                'recent_runs': sorted(recent, key=lambda r: r.get('started_at') or '', reverse=True)}

    # ---- findings ----
    def finding_query(source):
        account_id, service, check_id = source.get('account_id'), source.get('service'), source.get('check_id')
        if bool(account_id) == bool(service and check_id):
            raise ApiError(400, 'invalid_request', 'give account_id, or service and check_id')
        if account_id and ACCOUNT_PATTERN.fullmatch(account_id) is None:
            raise ApiError(400, 'invalid_request', 'account_id is invalid')
        if service and (not re.fullmatch(r'^[a-z0-9]{1,40}$', service) or not re.fullmatch(r'^[A-Za-z0-9_.-]{1,128}$', check_id)):
            raise ApiError(400, 'invalid_request', 'service or check_id is invalid')
        filters = {k: source.get(k) for k in ('status', 'severity', 'region') if source.get(k)}
        if filters.get('status') and filters['status'] not in FINDING_STATUSES:
            raise ApiError(400, 'invalid_request', 'status is invalid')
        if filters.get('severity') and filters['severity'] not in SEVERITIES:
            raise ApiError(400, 'invalid_request', 'severity is invalid')
        if filters.get('region') and not re.fullmatch(r'^[a-z]{2}(-[a-z]+)+-\d+$', filters['region']):
            raise ApiError(400, 'invalid_request', 'region is invalid')
        return account_id, service, check_id, filters

    @router.get('/findings')
    def list_findings(request: Request, cursor: str = None, limit: int = 50, user=Depends(need('view'))):
        params = dict(request.query_params)
        account_id, service, check_id, filters = finding_query(params)
        key = ('findings', account_id, service, check_id, sorted(filters.items()))
        items, position = queries.findings(store, account_id, service, check_id, filters, decode_cursor(cursor, *key),
                                           queries.clamp(limit))
        return page(items, position, *key)

    @router.get('/findings/{finding_id}')
    def finding(finding_id: str, user=Depends(need('view'))):
        state, observations = queries.finding_history(store, finding_id) if FINDING_ID.fullmatch(finding_id) else (None, [])
        if state is None:
            raise ApiError(404, 'not_found', 'finding not found')
        return {'finding': state, 'observations': observations}

    def csv_cell(value):
        text = '' if value is None else str(value)
        return "'" + text if text.startswith(SPECIAL) else text

    @router.post('/findings/export')
    def export_findings(payload=Body(...), user=Depends(need('export'))):
        account_id, service, check_id, filters = finding_query(body_of(payload))
        try:
            event_id = deps.audit.intent('export', user.ctx, account_id or '{}/{}'.format(service, check_id),
                                         {'filters': filters})
        except AuditUnavailable:
            raise ApiError(503, 'audit_unavailable', 'the audit log is unavailable; nothing was exported')
        out, rows, position = io.StringIO(), 0, None
        writer = csv.writer(out)
        writer.writerow(CSV_COLUMNS)
        while rows < settings.export_max_rows:
            items, position = queries.findings(store, account_id, service, check_id, filters, position, queries.MAX_LIMIT)
            for item in items[:settings.export_max_rows - rows]:
                writer.writerow([csv_cell(item.get(column)) for column in CSV_COLUMNS])
                rows += 1
            if not position or not items:
                break
        name = utc_now().strftime('%Y%m%dT%H%M%S.%fZ') + '.csv'
        deps.s3.put_object(Bucket=settings.export_bucket, Key='exports/{}/{}'.format(user.user_id, name),
                           Body=out.getvalue().encode('utf-8'), ContentType='text/csv; charset=utf-8',
                           ServerSideEncryption='AES256')
        return {'name': name, 'rows': rows, 'download_path': '/api/v1/exports/' + name, 'event_id': event_id}

    @router.get('/exports/{name}')
    def download_export(name: str, user=Depends(need('export'))):
        if EXPORT_NAME.fullmatch(name) is None:
            raise ApiError(404, 'not_found', 'export not found')
        try:
            body, _ = reports.open_object(deps.s3, settings.export_bucket, 'exports/{}/{}'.format(user.user_id, name))
        except reports.ReportError:
            raise ApiError(404, 'not_found', 'export not found or expired')
        return StreamingResponse(reports.iter_stream(body), media_type='text/csv; charset=utf-8',
                                 headers={'Content-Disposition': 'attachment; filename="findings-{}"'.format(name)})

    # ---- reports ----
    def serve(user, key, name, html=False):
        try:
            event_id = deps.audit.intent('report_download', user.ctx, key, {'file': name})
        except AuditUnavailable:
            raise ApiError(503, 'audit_unavailable', 'the audit log is unavailable')
        del event_id  # read events only write an intent (7.1)
        try:
            if html:
                stream, length = reports.open_html(deps.s3, store.bucket, key)
                headers = {'Content-Security-Policy': reports.REPORT_HTML_CSP, 'Content-Disposition': 'inline',
                           'Cache-Control': 'private, no-store'}
                return StreamingResponse(stream, media_type='text/html; charset=utf-8', headers=headers)
            body, _ = reports.open_object(deps.s3, store.bucket, key)
        except reports.ReportError as error:
            raise ApiError(error.status, error.code, error.message)
        disposition = 'attachment; filename="{}"'.format(name)
        return StreamingResponse(reports.iter_stream(body), media_type=reports.content_type(name),
                                 headers={'Content-Disposition': disposition})

    @router.get('/reports/{run_id}/trend-summary.{suffix}')
    def trend_summary(run_id: str, suffix: str, user=Depends(need('view'))):
        try:
            key = reports.trend_summary_key(store, run_id, 'trend-summary.' + suffix)
        except reports.ReportError as error:
            raise ApiError(error.status, error.code, error.message)
        return serve(user, key, 'trend-summary.' + suffix)

    @router.get('/reports/{run_id}/{account_id}/{name}')
    def account_report(run_id: str, account_id: str, name: str, user=Depends(need('view'))):
        if name in reports.OPERATOR_ONLY and 'scan_log' not in user.permissions:
            raise ApiError(403, 'forbidden', 'scan.log is for operators')
        try:
            key = reports.artifact_key(store, run_id, account_id, name)
        except reports.ReportError as error:
            raise ApiError(error.status, error.code, error.message)
        return serve(user, key, 'report.html' if name == 'html' else name, html=name == 'html')

    # ---- exceptions ----
    @router.get('/exceptions')
    def list_exceptions(account_id: str = None, status: str = None, user=Depends(need('view'))):
        items = store.list_exceptions()
        if account_id:
            items = [i for i in items if i.get('account_id') == account_id]
        if status:
            items = [i for i in items if i.get('status') == status]
        return {'items': sorted(items, key=lambda i: i['exception_id']), 'next_cursor': None}

    @router.post('/exceptions')
    def submit_exception(payload=Body(...), user=Depends(need('exceptions_submit'))):
        payload = body_of(payload)
        try:
            item = exc.new_exception(payload.get('account_id'), payload.get('service'), payload.get('check_id'),
                                     payload.get('reason'), payload.get('expires_at'), 'portal:' + user.user_id,
                                     resource_id=payload.get('resource_id') or None, requested_by_idc_user=user.user_id)
        except (exc.InvalidException, ValueError) as error:
            raise ApiError(400, 'invalid_exception', str(error))
        operation = {'Put': {'TableName': table('exceptions'), 'Item': serialize(to_dynamo(item)),
                             'ConditionExpression': 'attribute_not_exists(exception_id)'}}
        audited_write('exception_submit', user, item['exception_id'], [operation],
                      {'account_id': item['account_id'], 'service': item['service'], 'check_id': item['check_id']})
        return {'exception': item}

    @router.post('/exceptions/{exception_id}/decision')
    def decide_exception(exception_id: str, payload=Body(...), user=Depends(need('exceptions_decide'))):
        payload = body_of(payload)
        if not isinstance(payload.get('approve'), bool):
            raise ApiError(400, 'invalid_request', 'approve must be true or false')
        item = store.get_exception(exception_id) if re.fullmatch(r'^exc-[0-9a-f]{12}$', exception_id) else None
        if item is None:
            raise ApiError(404, 'not_found', 'exception not found')
        try:
            decided = exc.decide(item, 'portal:' + user.user_id, approve=payload['approve'],
                                 approver_idc_user=user.user_id)
        except exc.InvalidException as error:
            same = item.get('status') == 'pending'
            raise ApiError(403 if same else 409, 'self_approval' if same else 'not_pending', str(error))
        operation = {'Put': {'TableName': table('exceptions'), 'Item': serialize(to_dynamo(decided)),
                             'ConditionExpression': '#s = :p', 'ExpressionAttributeNames': {'#s': 'status'},
                             'ExpressionAttributeValues': serialize({':p': 'pending'})}}
        audited_write('exception_decide', user, exception_id, [operation], {'decision': decided['status']},
                      conflict='not_pending')
        return {'exception': decided}

    # ---- settings ----
    def role_payload(mapping):
        names = {}
        for gid in sorted({g for groups in mapping.values() for g in groups}):
            names[gid] = deps.directory.group_name(gid)
        return dict(mapping, names=names)

    @router.get('/settings/roles')
    def get_roles(user=Depends(need('settings_write'))):
        return dict(role_payload(deps.mapping.get()), overridden=settings.role_mapping_override)

    @router.put('/settings/roles')
    def put_roles(payload=Body(...), user=Depends(need('settings_write'))):
        payload = body_of(payload)
        if settings.role_mapping_override:
            raise ApiError(409, 'mapping_overridden', 'RoleMappingOverride is on; change the deployment parameters')
        mapping = {}
        for role in ROLES:
            groups = payload.get(role, [])
            if not isinstance(groups, list) or any(not isinstance(g, str) or not GROUP_ID.fullmatch(g) for g in groups):
                raise ApiError(400, 'invalid_request', '{} must be a list of group IDs'.format(role))
            mapping[role] = sorted(set(groups))
        if not mapping['admin'] or not set(mapping['admin']) & set(user.group_ids):
            raise ApiError(400, 'lockout', 'the admin group must be non-empty and contain you')
        old = deps.mapping.get()
        operation = {'Put': {'TableName': deps.mapping.table.name, 'Item': serialize(deps.mapping.item_for(mapping))}}
        audited_write('settings_update', user, 'role_mapping', [operation], {'old': old, 'new': mapping})
        return role_payload(mapping)

    @router.get('/settings/channels')
    def list_channels(user=Depends(need('settings_write'))):
        return {'items': [{'name': n, 'configured': True} for n in deps.channels.list()], 'next_cursor': None}

    @router.post('/settings/channels')
    def create_channel(payload=Body(...), user=Depends(need('settings_write'))):
        payload = body_of(payload)
        name, kind = payload.get('name'), payload.get('type')
        try:
            deps.channels.secret_id(name)
            audited_call('channel_create', user, name, lambda: deps.channels.create(
                name, kind, payload.get('url'), payload.get('secret')), {'type': kind})
        except ChannelError as error:
            raise ApiError(error.status, error.code, error.message)
        return {'name': name, 'type': kind, 'configured': True}

    @router.delete('/settings/channels/{name}')
    def delete_channel(name: str, user=Depends(need('settings_write'))):
        try:
            deps.channels.secret_id(name)
            audited_call('channel_delete', user, name, lambda: deps.channels.delete(name))
        except ChannelError as error:
            raise ApiError(error.status, error.code, error.message)
        return {'deleted': True}

    @router.post('/settings/channels/{name}/test')
    def test_channel(name: str, user=Depends(need('settings_write'))):
        try:
            deps.channels.secret_id(name)
        except ChannelError as error:
            raise ApiError(error.status, error.code, error.message)
        if not deps.channels.exists(name):
            raise ApiError(404, 'not_found', 'channel not found')
        response = deps.lambda_client.invoke(FunctionName=settings.alert_function,
                                             Payload=json.dumps({'type': 'test', 'channel': name}).encode('utf-8'))
        return json.loads(response['Payload'].read().decode('utf-8') or '{}')

    # ---- audit ----
    def ingest_failed():
        """True when MCP audit is off or the latest ingest run failed (design 7.2 acceptance 3)."""
        if not settings.mcp_audit_enabled:
            return True
        now = utc_now()
        for offset in range(2):
            day = (now - timedelta(days=offset)).strftime('%Y-%m-%d')
            start = None
            for _ in range(3):
                kwargs = {'KeyConditionExpression': 'pk = :p', 'FilterExpression': Attr('event').eq('ingest_status'),
                          'ExpressionAttributeValues': {':p': 'DAY#' + day}, 'ScanIndexForward': False}
                if start:
                    kwargs['ExclusiveStartKey'] = start
                response = deps.audit.table.query(**kwargs)
                if response.get('Items'):
                    return response['Items'][0].get('result') == 'failed'
                start = response.get('LastEvaluatedKey')
                if not start:
                    break
        return False

    @router.get('/audit')
    def audit(actor: str = None, session_id: str = None, since: str = None, until: str = None, cursor: str = None,
              limit: int = 50, user=Depends(need('audit_view'))):
        limit = queries.clamp(limit)
        key = ('audit', actor, session_id, since, until)
        position = decode_cursor(cursor, *key)
        items, next_position = [], None
        if session_id or actor:
            index, name, value = ('BySession', 'mcp_session_id', session_id) if session_id else ('ByActor', 'actor', actor)
            items, next_position = audit_core.query_index(deps.audit.table, index, name, value, since, until, limit, position)
        else:
            end = (audit_core.parse_iso(until) if until else utc_now()).strftime('%Y-%m-%d')
            first = (audit_core.parse_iso(since) if since else utc_now() - timedelta(days=2)).strftime('%Y-%m-%d')
            day = (position or {}).get('day', end)
            start = (position or {}).get('key')
            while day >= first and len(items) < limit:
                rows, last = audit_core.query_day(deps.audit.table, day, limit - len(items), start)
                items.extend(rows)
                if last:
                    next_position, start = {'day': day, 'key': last}, last
                    break
                start = None
                day = (audit_core.parse_iso(day + 'T00:00:00Z') - timedelta(days=1)).strftime('%Y-%m-%d')
                if len(items) >= limit and day >= first:
                    next_position = {'day': day}
        items = [{k: v for k, v in row.items() if k not in ('pk', 'sk', 'ttl')} for row in items
                 if row.get('event') != 'ingest_status']
        actors = {row.get('actor') for row in items if row.get('event') == 'mcp_call' and row.get('actor')}
        result = page(items, next_position, *key)
        result.update(incomplete=ingest_failed(), session_users_conflict=bool(session_id) and len(actors) > 1)
        return result

    # ---- agent (phase 4) ----
    @router.api_route('/agent/{rest:path}', methods=['GET', 'POST', 'PUT', 'DELETE'])
    def agent(rest: str, user=Depends(principal)):
        return JSONResponse({'error': 'not_implemented', 'message': 'the agent is not available yet'}, 501)

    app.include_router(router)
