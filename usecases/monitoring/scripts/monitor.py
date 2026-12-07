#!/usr/bin/env python3
"""Operator CLI for the monitoring stack (design 4.1, 4.6, 7).

  monitor.py plan validate plan.json
  monitor.py plan put plan.json                 # PlanSync applies it to Scheduler
  monitor.py plan list
  monitor.py run trigger <plan_id>              # manual run
  monitor.py run retry <run_id>                 # new run with only the failed accounts
  monitor.py run status <run_id>
  monitor.py exception submit --account ... --service ... --check ... --reason ... --expires 2027-06-30
  monitor.py exception approve <exception_id>   # a different person (canonical Identity Center user)
  monitor.py exception reject <exception_id>
  monitor.py exception list

Writes to the plan and exception tables are allowed only for ConfigWriterArns
(table resource policy); CloudTrail data events record who made them.
Table and function names come from the stack outputs (--stack-name).
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'src' / 'shared'))

from monitor import exceptions as exc  # noqa: E402
from monitor import plans  # noqa: E402
from monitor.store import to_dynamo, to_plain  # noqa: E402

OUTPUTS = {'PlansTable': 'OutPlansTable', 'RunsTable': 'OutRunsTable', 'ExceptionsTable': 'OutExceptionsTable',
           'Dispatcher': 'OutDispatcherFunction'}


def stack_outputs(session, stack_name):
    stack = session.client('cloudformation').describe_stacks(StackName=stack_name)['Stacks'][0]
    values = {item['OutputKey']: item['OutputValue'] for item in stack.get('Outputs', [])}
    return {name: values.get(key) for name, key in OUTPUTS.items()}


def principal_arn(session):
    """IAM principal of the caller; an assumed-role session maps to its role (as aws:PrincipalArn does)."""
    arn = session.client('sts').get_caller_identity()['Arn']
    match = re.fullmatch(r'arn:(aws[a-z-]*):sts::(\d{12}):assumed-role/([^/]+)/.+', arn)
    if match:
        return 'arn:{}:iam::{}:role/{}'.format(match.group(1), match.group(2), match.group(3))
    return arn


def idc_user_id(session, args):
    """Identity Store UserId of the caller (design 6.3), or None when it cannot be resolved.

    Only an IAM Identity Center session ARN maps to a user name; GetUserId turns it into the
    canonical UserId the portal also uses. None makes an approval fail closed."""
    user_name = exc.idc_user_name(session.client('sts').get_caller_identity()['Arn'])
    if not user_name or not args.identity_store_id:
        return None
    client = session.client('identitystore', region_name=args.identity_store_region or session.region_name)
    try:
        return client.get_user_id(IdentityStoreId=args.identity_store_id, AlternateIdentifier={
            'UniqueAttribute': {'AttributePath': 'userName', 'AttributeValue': user_name}})['UserId']
    except Exception as error:  # fail closed: no canonical identity
        print('warning: cannot resolve the Identity Center user ({})'.format(type(error).__name__), file=sys.stderr)
        return None


def load_plan(path):
    with open(path, encoding='utf-8') as source:
        return json.load(source)


def cmd_plan(args, session, outputs):
    if args.action == 'validate':
        plan = plans.validate_plan(load_plan(args.file), session.region_name, args.allowed_email_domains.split(','))
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return 0
    table = session.resource('dynamodb').Table(outputs['PlansTable'])
    if args.action == 'put':
        plan = plans.validate_plan(load_plan(args.file), session.region_name, args.allowed_email_domains.split(','))
        existing = table.get_item(Key={'plan_id': plan['plan_id']}, ConsistentRead=True).get('Item')
        plan['revision'] = int(existing['revision']) + 1 if existing else max(1, plan['revision'])
        table.put_item(Item=to_dynamo(plan))
        print('plan {} saved as revision {}'.format(plan['plan_id'], plan['revision']))
        return 0
    if args.action == 'list':
        for item in table.scan().get('Items', []):
            item = to_plain(item)
            print('{plan_id}\tr{revision}\t{enabled}\t{expr}'.format(expr=item['schedule']['expression'], **item))
        return 0
    if args.action == 'delete':
        table.delete_item(Key={'plan_id': args.file})
        print('plan {} deleted; its schedule is removed by PlanSync'.format(args.file))
        return 0
    return 2


def cmd_run(args, session, outputs):
    client = session.client('lambda')
    if args.action in ('trigger', 'retry'):
        if args.action == 'trigger':
            payload = {'plan_id': args.target, 'trigger': 'manual'}
        else:
            runs = session.resource('dynamodb').Table(outputs['RunsTable'])
            run = runs.get_item(Key={'pk': args.target, 'sk': 'RUN'}).get('Item')
            if not run:
                raise SystemExit('run {} not found'.format(args.target))
            payload = {'plan_id': run['plan_id'], 'trigger': 'retry', 'retry_of': args.target}
        response = client.invoke(FunctionName=outputs['Dispatcher'], Payload=json.dumps(payload).encode())
        print(response['Payload'].read().decode())
        return 0
    if args.action == 'status':
        runs = session.resource('dynamodb').Table(outputs['RunsTable'])
        run = runs.get_item(Key={'pk': args.target, 'sk': 'RUN'}).get('Item')
        if not run:
            raise SystemExit('run {} not found'.format(args.target))
        run = to_plain(run)
        keys = ('run_id', 'plan_id', 'status', 'trigger', 'started_at', 'completed_at', 'accounts_total',
                'accounts_ingested', 'accounts_failed', 'totals', 'wa_catalog')
        print(json.dumps({k: run.get(k) for k in keys}, indent=2, ensure_ascii=False))
        return 0
    return 2


def cmd_exception(args, session, outputs):
    table = session.resource('dynamodb').Table(outputs['ExceptionsTable'])
    me = principal_arn(session)
    idc_user = idc_user_id(session, args) if args.action in ('submit', 'approve', 'reject') else None
    if args.action == 'submit':
        item = exc.new_exception(args.account, args.service, args.check, args.reason, args.expires + 'T00:00:00Z'
                                 if len(args.expires) == 10 else args.expires, me, resource_id=args.resource,
                                 requested_by_idc_user=idc_user)
        table.put_item(Item=item, ConditionExpression='attribute_not_exists(exception_id)')
        print('submitted {} (pending approval by another principal)'.format(item['exception_id']))
        return 0
    if args.action in ('approve', 'reject'):
        item = table.get_item(Key={'exception_id': args.id}, ConsistentRead=True).get('Item')
        if not item:
            raise SystemExit('exception {} not found'.format(args.id))
        decided = exc.decide(to_plain(item), me, approve=args.action == 'approve', approver_idc_user=idc_user)
        table.put_item(Item=decided, ConditionExpression='#s = :pending',
                       ExpressionAttributeNames={'#s': 'status'}, ExpressionAttributeValues={':pending': 'pending'})
        print('{} {}'.format(args.id, decided['status']))
        return 0
    if args.action == 'list':
        for item in sorted((to_plain(i) for i in table.scan().get('Items', [])), key=lambda i: i['exception_id']):
            print('{exception_id}\t{status}\t{account_id}\t{service}/{check_id}\t{expires}\t{resource}'.format(
                expires=item['expires_at'], resource=item.get('resource_id', '*'), **item))
        return 0
    return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile')
    parser.add_argument('--region')
    parser.add_argument('--stack-name', default=os.environ.get('STACK_NAME', 'ServiceScreenerMonitoring'))
    sub = parser.add_subparsers(dest='command', required=True)
    plan = sub.add_parser('plan')
    plan.add_argument('action', choices=('validate', 'put', 'list', 'delete'))
    plan.add_argument('file', nargs='?', help='plan JSON file (plan_id for delete)')
    plan.add_argument('--allowed-email-domains', default=os.environ.get('ALLOWED_EMAIL_DOMAINS', ''))
    run = sub.add_parser('run')
    run.add_argument('action', choices=('trigger', 'retry', 'status'))
    run.add_argument('target', help='plan_id for trigger, run_id for retry/status')
    exception = sub.add_parser('exception')
    exception.add_argument('action', choices=('submit', 'approve', 'reject', 'list'))
    exception.add_argument('id', nargs='?')
    exception.add_argument('--identity-store-id', default=os.environ.get('IDENTITY_STORE_ID', ''),
                           help='Identity Store ID; needed to record your canonical Identity Center user')
    exception.add_argument('--identity-store-region', default=os.environ.get('IDENTITY_STORE_REGION', ''))
    exception.add_argument('--account')
    exception.add_argument('--service')
    exception.add_argument('--check')
    exception.add_argument('--resource', help='resource key as in the remediation report; omit for the whole check')
    exception.add_argument('--reason')
    exception.add_argument('--expires', help='YYYY-MM-DD or ISO time, at most one year away')
    args = parser.parse_args(argv)

    import boto3
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    if args.command == 'plan' and args.action == 'validate':
        return cmd_plan(args, session, {})
    outputs = stack_outputs(session, args.stack_name)
    try:
        return {'plan': cmd_plan, 'run': cmd_run, 'exception': cmd_exception}[args.command](args, session, outputs)
    except (plans.InvalidPlan, exc.InvalidException) as error:
        print('error: {}'.format(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
