"""PlanSync (design 4.1): Plans table stream -> EventBridge Scheduler schedules and SNS topics.

A record that fails validation is sent to the PlanSync DLQ and alerted; it is
not applied and does not block the records after it.
"""

import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, '..', '..', 'shared'),):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

from monitor import alerts, plans  # noqa: E402
from monitor.runtime import env, invoke_alert, log, partition  # noqa: E402

SECRET_PREFIX = 'service-screener-monitor/webhook/'  # nosec B105 - a name prefix, not a secret


def _deserialize(image):
    from boto3.dynamodb.types import TypeDeserializer
    from monitor.store import to_plain
    deserializer = TypeDeserializer()
    return to_plain({key: deserializer.deserialize(value) for key, value in (image or {}).items()})


def schedule_name(plan_id):
    return 'plan-' + plan_id


def topic_name(plan_id):
    return os.environ.get('TOPIC_PREFIX', 'ServiceScreenerMonitor-') + plan_id


def topic_policy(topic_arn, publisher_arn, account_id):
    return json.dumps({'Version': '2012-10-17', 'Statement': [
        {'Sid': 'OnlyAlertLambdaPublishes', 'Effect': 'Allow', 'Principal': {'AWS': publisher_arn},
         'Action': 'sns:Publish', 'Resource': topic_arn},
        {'Sid': 'OwnerManages', 'Effect': 'Allow', 'Principal': {'AWS': 'arn:{}:iam::{}:root'.format(
            partition(), account_id)},
         'Action': ['sns:GetTopicAttributes', 'sns:SetTopicAttributes', 'sns:Subscribe', 'sns:ListSubscriptionsByTopic',
                    'sns:DeleteTopic'], 'Resource': topic_arn},
        {'Sid': 'DenyOtherPublishers', 'Effect': 'Deny', 'Principal': '*', 'Action': 'sns:Publish',
         'Resource': topic_arn, 'Condition': {'ArnNotEquals': {'aws:PrincipalArn': publisher_arn}}},
        {'Sid': 'TLSOnly', 'Effect': 'Deny', 'Principal': '*', 'Action': 'sns:Publish', 'Resource': topic_arn,
         'Condition': {'Bool': {'aws:SecureTransport': 'false'}}},
    ]})


def sync_topic(sns, plan):
    emails = plan['notifications']['emails']
    if not emails:
        return None
    arn = sns.create_topic(Name=topic_name(plan['plan_id']), Attributes={'KmsMasterKeyId': 'alias/aws/sns'})['TopicArn']
    sns.set_topic_attributes(TopicArn=arn, AttributeName='Policy',
                             AttributeValue=topic_policy(arn, env('ALERT_ROLE_ARN'), env('ACCOUNT_ID')))
    existing = {}
    paginator = sns.get_paginator('list_subscriptions_by_topic')
    for page in paginator.paginate(TopicArn=arn):
        for subscription in page.get('Subscriptions', []):
            if subscription.get('Protocol') == 'email':
                existing[subscription['Endpoint'].lower()] = subscription['SubscriptionArn']
    wanted = {email.lower() for email in emails}
    for email in sorted(wanted - set(existing)):
        sns.subscribe(TopicArn=arn, Protocol='email', Endpoint=email)
    for email in sorted(set(existing) - wanted):
        if existing[email].startswith('arn:'):  # PendingConfirmation cannot be unsubscribed
            sns.unsubscribe(SubscriptionArn=existing[email])
    return arn


def schedule_request(plan):
    return {
        'Name': schedule_name(plan['plan_id']),
        'GroupName': env('SCHEDULE_GROUP'),
        'ScheduleExpression': plan['schedule']['expression'],
        'ScheduleExpressionTimezone': plan['schedule']['timezone'],
        'FlexibleTimeWindow': {'Mode': 'OFF'},
        'State': 'ENABLED' if plan['enabled'] else 'DISABLED',
        'Description': 'Service Screener monitoring plan {} r{}'.format(plan['plan_id'], plan['revision']),
        'Target': {
            'Arn': env('DISPATCHER_ARN'),
            'RoleArn': env('SCHEDULER_ROLE_ARN'),
            'Input': json.dumps({'plan_id': plan['plan_id'], 'trigger': 'schedule'}),
            'RetryPolicy': {'MaximumRetryAttempts': 3, 'MaximumEventAgeInSeconds': 3600},
            'DeadLetterConfig': {'Arn': env('SCHEDULER_DLQ_ARN')},
        },
    }


def upsert_schedule(scheduler, plan):
    request = schedule_request(plan)
    try:
        scheduler.update_schedule(**request)
    except scheduler.exceptions.ResourceNotFoundException:
        scheduler.create_schedule(**request)


def delete_schedule(scheduler, plan_id):
    try:
        scheduler.delete_schedule(Name=schedule_name(plan_id), GroupName=env('SCHEDULE_GROUP'))
    except scheduler.exceptions.ResourceNotFoundException:
        pass


def _webhook_exists(secrets):
    def check(name):
        try:
            secrets.describe_secret(SecretId=SECRET_PREFIX + name)
            return True
        except Exception:
            return False
    return check


def handler(event, context, scheduler=None, sns=None, secrets=None, sqs=None, alert=None):
    import boto3
    scheduler = scheduler or boto3.client('scheduler')
    sns = sns or boto3.client('sns')
    secrets = secrets or boto3.client('secretsmanager')
    sqs = sqs or boto3.client('sqs')
    alert = alert or invoke_alert
    region = env('AWS_REGION')
    domains = [d for d in os.environ.get('ALLOWED_EMAIL_DOMAINS', '').split(',') if d]
    applied, rejected = [], []
    for record in (event or {}).get('Records') or []:
        name = record.get('eventName')
        dynamodb = record.get('dynamodb') or {}
        plan_id = (_deserialize(dynamodb.get('Keys')) or {}).get('plan_id')
        try:
            if name == 'REMOVE':
                if isinstance(plan_id, str) and plans.PLAN_ID_PATTERN.fullmatch(plan_id):
                    delete_schedule(scheduler, plan_id)
                    applied.append(plan_id)
                continue
            raw = _deserialize(dynamodb.get('NewImage'))
            plan = plans.validate_plan(raw, region, domains, _webhook_exists(secrets))
            sync_topic(sns, plan)
            upsert_schedule(scheduler, plan)
            applied.append(plan['plan_id'])
        except Exception as error:
            message = str(error)[:500] if isinstance(error, plans.InvalidPlan) else type(error).__name__
            rejected.append(plan_id)
            sqs.send_message(QueueUrl=env('PLAN_SYNC_DLQ_URL'), MessageBody=json.dumps(
                {'plan_id': plan_id, 'eventName': name, 'error': message,
                 'sequence': dynamodb.get('SequenceNumber')}))
            alert({'type': alerts.TYPE_PLAN_INVALID, 'plan_id': plan_id if isinstance(plan_id, str) else None,
                   'error': message, 'event_id': 'plan-{}-{}'.format(plan_id, dynamodb.get('SequenceNumber'))})
            log('plan_rejected', plan_id=plan_id, error=message)
    log('plan_sync', applied=len(applied), rejected=len(rejected))
    return {'applied': applied, 'rejected': rejected}
