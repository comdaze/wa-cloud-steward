import boto3, botocore
from boto3.dynamodb.types import TypeDeserializer as ddbDeserializer
import os
import re
import json
from datetime import datetime, timezone

## Environment Variables
## Initialize
region = os.environ['SSV2_REGION']
partition = os.environ.get('SSV2_PARTITION', 'aws')
s3Bucket = os.environ['SSV2_S3_BUCKET']
snsArnPrefix = os.environ['SSV2_SNSARN_PREFIX']
ebrolesARN = os.environ['SSV2_EVENTBRIDGE_ROLES_ARN']
jobDef = os.environ['SSV2_JOB_DEF']
jobQueue = os.environ['SSV2_JOB_QUEUE']
schedulerGroupName = os.environ['SSV2_SCHEDULER_NAME']

def _csvEnv(name, default=''):
    return [item.strip() for item in os.environ.get(name, default).split(',') if item.strip()]

# Role names the scanner job role may assume (must match the CDK stack's sts:AssumeRole scope).
allowedRoleNames = set(_csvEnv('SSV2_CROSS_ACCOUNT_ROLE_NAMES', 'ServiceScreenerAssumeRole,ServiceScreenerAutomationRole'))
# CrossAccountsValidator.DEFAULT_ROLENAME, used when no RoleName is set.
SCANNER_DEFAULT_ROLE_NAME = 'ServiceScreenerAutomationRole'
# Recipient allowlist, e.g. "example.com,example.cn". Required: findings are mailed to these
# addresses, so an empty allowlist rejects every address instead of allowing any.
allowedEmailDomains = {domain.lower() for domain in _csvEnv('SSV2_ALLOWED_EMAIL_DOMAINS')}
# Only this role may publish to the findings topics (the result-processor Lambda role).
publisherRoleArn = os.environ.get('SSV2_PUBLISHER_ROLE_ARN', '').strip()

## Config item validation
# Every DynamoDB writer can change what the privileged scanner job does, so each field
# is checked against a strict pattern before it reaches the schedule, argv, or SNS.
# configId becomes "ScreenerScheduler-<id>" (Scheduler names allow 64 characters).
CONFIG_ID_PATTERN = re.compile(r'^[A-Za-z0-9_-]{1,46}$')
REGION_PATTERN = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d+$')
SERVICE_PATTERN = re.compile(r'^[A-Za-z0-9]{1,40}$')
# Each run launches a Batch scan, so schedules are bounded to at most four runs a day:
# cron needs a fixed minute and at most four fixed hours; rate() is in whole days.
CRON_PATTERN = re.compile(r'^cron\([0-5]?[0-9] (?:[01]?[0-9]|2[0-3])(?:,(?:[01]?[0-9]|2[0-3])){0,3}(?: [0-9A-Za-z*?/,#-]+){4}\)$')
RATE_PATTERN = re.compile(r'^rate\([1-9][0-9]{0,2} (?:day|days)\)$')
EMAIL_PATTERN = re.compile(r'^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$')
ACCOUNT_PATTERN = re.compile(r'^\d{12}$')
ROLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_+=,.@-]{1,64}$')
CROSS_ACCOUNT_KEYS = {'IncludeThisAccount', 'ExternalId', 'ExternalIdSecret', 'RoleName'}
# ExternalIdSecret must name a secret the job role may read (stack EXTERNAL_ID_SECRET_PREFIX).
externalIdSecretPrefix = os.environ.get('SSV2_EXTERNAL_ID_SECRET_PREFIX', 'service-screener/').strip()


class InvalidConfig(ValueError):
    pass


def validateConfigId(configId):
    if not isinstance(configId, str) or CONFIG_ID_PATTERN.fullmatch(configId) is None:
        raise InvalidConfig('name must match {}'.format(CONFIG_ID_PATTERN.pattern))
    return configId


def _stringList(value, field):
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, set, tuple)) or not all(isinstance(v, str) for v in value):
        raise InvalidConfig('{} must be a string set'.format(field))
    return sorted({v.strip() for v in value if v.strip()})


def validateCrossAccounts(raw):
    """Check the crossAccounts JSON shape, account IDs and role names. Returns the raw string."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return ''
    if not isinstance(raw, str):
        raise InvalidConfig('crossAccounts must be a JSON string')
    try:
        doc = json.loads(raw)
    except ValueError:
        raise InvalidConfig('crossAccounts is not valid JSON')
    if not isinstance(doc, dict) or set(doc) - {'general', 'accountLists'}:
        raise InvalidConfig('crossAccounts must only contain general and accountLists')
    general = doc.get('general') or {}
    accountLists = doc.get('accountLists') or {}
    if not isinstance(general, dict) or not isinstance(accountLists, dict):
        raise InvalidConfig('crossAccounts general and accountLists must be objects')
    entries = [('general', general)] + list(accountLists.items())
    for key, entry in entries:
        if key != 'general' and ACCOUNT_PATTERN.fullmatch(str(key)) is None:
            raise InvalidConfig('crossAccounts account IDs must be 12 digits')
        if not isinstance(entry, dict) or set(entry) - CROSS_ACCOUNT_KEYS:
            raise InvalidConfig('crossAccounts entries may only set {}'.format(', '.join(sorted(CROSS_ACCOUNT_KEYS))))
        roleName = entry.get('RoleName')
        if roleName is not None and (not isinstance(roleName, str) or ROLE_NAME_PATTERN.fullmatch(roleName) is None):
            raise InvalidConfig('crossAccounts RoleName is invalid')
        # A plain ExternalId would sit in the table, the schedule input and the Batch
        # environment; scheduled configs must reference a Secrets Manager secret.
        if 'ExternalId' in entry:
            raise InvalidConfig('crossAccounts ExternalId is not accepted by the scheduler; use ExternalIdSecret')
        secret = entry.get('ExternalIdSecret')
        if secret is not None:
            name = secret.split(':secret:', 1)[1] if isinstance(secret, str) and ':secret:' in secret else secret
            if not isinstance(name, str) or not externalIdSecretPrefix or not name.startswith(externalIdSecretPrefix):
                raise InvalidConfig('crossAccounts ExternalIdSecret must name a secret under {!r}'.format(
                    externalIdSecretPrefix))
            # A secret named for an account (".../<account id>", ARN suffix removed) may
            # only be used under that account's entry.
            bound = re.search(r'/(\d{12})(?:-[A-Za-z0-9]{6})?$', name)
            if bound and key != 'general' and bound.group(1) != str(key):
                raise InvalidConfig('crossAccounts ExternalIdSecret for {} is used under account {}'.format(
                    bound.group(1), key))
    # The role each account will actually use must be one the job role may assume, and
    # every account needs an ExternalId (from its own entry or general).
    for key, entry in accountLists.items():
        if not (entry.get('ExternalIdSecret') or general.get('ExternalIdSecret')):
            raise InvalidConfig('crossAccounts account {} has no ExternalIdSecret (set it per account or in general)'.format(key))
        roleName = entry.get('RoleName') or general.get('RoleName') or SCANNER_DEFAULT_ROLE_NAME
        if roleName not in allowedRoleNames:
            raise InvalidConfig('crossAccounts RoleName {} is not in SSV2_CROSS_ACCOUNT_ROLE_NAMES ({})'.format(
                roleName, ', '.join(sorted(allowedRoleNames))))
    return raw


def validateConfigItem(configId, item):
    """Return the validated scheduler settings for one config item or raise InvalidConfig."""
    validateConfigId(configId)

    regions = _stringList(item.get('regions', ['']), 'regions')
    if not regions or regions == ['ALL']:
        regions = ['ALL']
    elif any(REGION_PATTERN.fullmatch(r) is None for r in regions):
        raise InvalidConfig('regions must be ALL or AWS Region codes')

    services = _stringList(item.get('services', ['']), 'services')
    if any(SERVICE_PATTERN.fullmatch(s) is None for s in services):
        raise InvalidConfig('services must be service names such as ec2,rds')

    frequency = item.get('frequency')
    if not isinstance(frequency, str) or not (CRON_PATTERN.fullmatch(frequency) or RATE_PATTERN.fullmatch(frequency)):
        raise InvalidConfig('frequency must be cron(<minute> <hour[,hour...]> ...) with at most 4 hours, or rate(<n> days)')

    emails = _stringList(item.get('emails', []), 'emails')
    if not emails:
        raise InvalidConfig('emails must contain at least one address')
    for email in emails:
        match = EMAIL_PATTERN.fullmatch(email)
        if match is None:
            raise InvalidConfig('emails contains an invalid address')
        if match.group(1).lower() not in allowedEmailDomains:
            raise InvalidConfig('email domain {} is not in SSV2_ALLOWED_EMAIL_DOMAINS'.format(match.group(1)))

    params = "--regions {}".format(','.join(regions))
    if services:
        params = params + " --services {}".format(','.join(services))

    return {
        'configId': configId,
        'ssparams': params,
        'frequency': frequency,
        'emails': emails,
        'crossAccounts': validateCrossAccounts(item.get('crossAccounts', '')),
    }

s3 = boto3.client('s3', region_name=region)
sns = boto3.client('sns', region_name=region)
scheduler = boto3.client('scheduler', region_name=region)

successResp = {
    'statusCode': 200,
    'body': 'success'
}

##  
def lambda_handler(event, context):
    # If event is Insert item to DDB
    if event['Records'][0]['eventName'] in ('INSERT', 'MODIFY'):
        items = sanitizeEvent(event, 'INSERT')
        for item in items:
            configId = item['configId']
            emails = item['emails']
            ssparams = item['ssparams']
            cronPattern = item['frequency']
            crossAccounts = item['crossAccounts']

            # The stream carries no caller identity; eventID and time match the PutItem
            # data event in the stack's config audit trail, which records the actor.
            print('Patching the following Config: {} (stream event {}, {})'.format(
                configId, item.get('eventID'), item.get('changedAt')))
            result = updateSnsRecipient(configId, emails)
            if result == False:
                msg = 'Fail to update SNS - email recipients'
                resp = {'statusCode': 500, 'body': msg}
                return resp

            result = updateEventBridge(configId, ssparams, cronPattern, crossAccounts)
            if result == False:
                msg = 'Fail to update eventBridge Configuration for: {}'.format(configId)
                resp = {'statusCode': 500, 'body': msg}
                return resp

    # If event is Delete item from DDB
    else:
        items = sanitizeEvent(event, 'REMOVE')
        for item in items:
            configId = item['configId']
            print('Deleting the following Config: {} (stream event {}, {})'.format(
                configId, item.get('eventID'), item.get('changedAt')))

            result = deleteEventBridge(configId)
            if result == False:
                msg = 'Failed to delete eventBridge Configuration for: {}'.format(configId)
                resp = {'statusCode': 500, 'body': msg}
                return resp

            result = deleteSnsRecipient(configId)
            if result == False:
                msg = 'Failed to delete SNS topic for: {}'.format(configId)
                resp = {'statusCode': 500, 'body': msg}
                return resp
    
    return successResp
    

## update EventBridge
def updateEventBridge(ssv2configId, ssparams, cronPattern, crossAccounts):
    ## check if schedule exists
    inputJson = { 
        "JobDefinition": jobDef, 
        "JobName": "ssv2-" + ssv2configId, 
        "JobQueue": jobQueue, 
        "ContainerOverrides": 
            { "Environment": 
                [ 
                    { "Name": "PARAMS", "Value": ssparams }, 
                    { "Name": "S3_OUTPUT_BUCKET", "Value": s3Bucket },
                    { "Name": "CONFIG_ID", "Value": ssv2configId },
                    { "Name": "CROSSACCOUNTS", "Value": crossAccounts}
                ] 
            } 
    }

    target = {
        'Arn': 'arn:{}:scheduler:::aws-sdk:batch:submitJob'.format(partition),
        'RoleArn': ebrolesARN,
        'Input': json.dumps(inputJson)
    }

    flexibleTimeWindow = {
        "Mode": 'OFF'
    }

    args = {
        "Description": '[Created by SSv2] Screener Scheduler:' + ssv2configId,
        "FlexibleTimeWindow": flexibleTimeWindow,
        "Name": 'ScreenerScheduler-' + ssv2configId,
        "ScheduleExpression": cronPattern,
        "ScheduleExpressionTimezone": 'UTC',
        "StartDate": datetime.now(),
        "GroupName": schedulerGroupName,
        "Target": target
    }

    print("Attempting to update EventBridge Scheduler: ...")
    # The target input carries crossAccounts (ExternalIds); log everything else.
    print(json.dumps({k: v for k, v in args.items() if k != 'Target'}, indent=4, default=str))

    try:
        scheduler.create_schedule(**args)
    except botocore.exceptions.ClientError as e:
        if e.response['Error']['Code'] != 'ConflictException':
            # Raise so the stream retries and then parks the record in the DLQ.
            raise
        print("Calling scheduler.update_schedule...")
        scheduler.update_schedule(**args)
    return True

## update SNS reciepient
def updateSnsRecipient(ssv2configId, emails):
    existingSubscriptions = []
    snsName = snsArnPrefix + '-' + ssv2configId

    #create if not exists
    resp = sns.create_topic(Name=snsName)
    snsArn = resp.get('TopicArn')
    # Findings are confidential: encrypt the topic and let only the result processor
    # publish, over TLS. Applied on every change, so existing topics are updated too.
    sns.set_topic_attributes(TopicArn=snsArn, AttributeName='KmsMasterKeyId', AttributeValue='alias/aws/sns')
    sns.set_topic_attributes(TopicArn=snsArn, AttributeName='Policy', AttributeValue=json.dumps(topicPolicy(snsArn)))

    args = {'TopicArn': snsArn}

    while(True):
        resp = sns.list_subscriptions_by_topic(**args)
        existingSubscriptions.extend(resp.get('Subscriptions'))

        NextToken = resp.get('NextToken')
        if NextToken:
            args['NextToken'] = NextToken
        else:
            break

    for existingEmail in existingSubscriptions:
        if existingEmail.get('Protocol') != 'email':
            continue

        if existingEmail.get('Endpoint') not in emails:
            if existingEmail.get('SubscriptionArn') == 'PendingConfirmation':
                print('Unable to remove {}, current status is PendingConfirmation. Amazon will delete automatically the subscription after 3 days of creation'.format(existingEmail.get('Endpoint')))
                continue

            print('Removing {}'.format(existingEmail.get('Endpoint')))
            sns.unsubscribe(SubscriptionArn=existingEmail.get('SubscriptionArn'))

        if existingEmail.get('Endpoint') in emails:
            emails.remove(existingEmail.get('Endpoint'))

    for email in emails:
        print('Adding {}'.format(email))
        sns.subscribe(
            TopicArn=snsArn,
            Protocol='email',
            Endpoint=email
        )
    return True

def topicPolicy(topicArn):
    statements = [{
        'Sid': 'DenyInsecureTransport',
        'Effect': 'Deny',
        'Principal': '*',
        'Action': 'SNS:Publish',
        'Resource': topicArn,
        'Condition': {'Bool': {'aws:SecureTransport': 'false'}},
    }]
    if publisherRoleArn:
        statements.append({
            'Sid': 'OnlyTheResultProcessorPublishes',
            'Effect': 'Deny',
            'Principal': '*',
            'Action': 'SNS:Publish',
            'Resource': topicArn,
            'Condition': {'ArnNotEquals': {'aws:PrincipalArn': publisherRoleArn}},
        })
    return {'Version': '2012-10-17', 'Statement': statements}


def deleteEventBridge(configId):
    print("Attempting to delete EventBridge Scheduler: ...")

    try:
        scheduler.delete_schedule(
        GroupName=schedulerGroupName,
        Name='ScreenerScheduler-' + configId
        )
        return True
    except botocore.exceptions.ClientError as e:
        print(e.response['Error']['Message'])
        return False

def deleteSnsRecipient(ssv2configId):
    # List all topics to find the one with the desired name
    topics = []
    next_token = None
    topic_name = snsArnPrefix + '-' + ssv2configId
    
    while True:
        if next_token:
            response = sns.list_topics(NextToken=next_token)
        else:
            response = sns.list_topics()
        
        topics.extend(response['Topics'])
        
        if 'NextToken' in response:
            next_token = response['NextToken']
        else:
            break
    
    # Find the topic with exactly this name. A substring match would let config "dev"
    # delete the topic of config "dev2".
    topic_arn = None
    for topic in topics:
        if topic['TopicArn'].split(':')[-1] == topic_name:
            topic_arn = topic['TopicArn']
            break
    
    if topic_arn is not None:
        # Delete the topic by its ARN
        sns.delete_topic(TopicArn=topic_arn)
        print(f"Deleted topic: {topic_arn}")
        return True
    else:
        print(f"Topic with name '{topic_name}' not found.")
        return False




def _changeRef(record):
    """Stream event id and change time, to find the change in CloudTrail."""
    changed = (record.get('dynamodb') or {}).get('ApproximateCreationDateTime')
    if isinstance(changed, (int, float)):
        changed = datetime.fromtimestamp(changed, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    return {'eventID': record.get('eventID'), 'changedAt': changed}


def sanitizeEvent(event, action):
    records = event['Records']
    deserializer = ddbDeserializer()

    items = [] 

    # Invalid items are skipped (not raised) so one bad item cannot block the stream.
    if action == 'INSERT':
        for record in records:
            configId = record['dynamodb']['Keys']['name']['S']
            try:
                _sanitized = {k: deserializer.deserialize(v) for k,v in record['dynamodb']['NewImage'].items()}
                items.append({**validateConfigItem(configId, _sanitized), **_changeRef(record)})
            except (InvalidConfig, KeyError, TypeError) as e:
                print('Skipping invalid config {!r}: {}'.format(configId, e))

        print("DDB event item(s): {}".format([
            {k: v for k, v in item.items() if k != 'crossAccounts'} for item in items
        ]))
    else:
        for record in records:
            configId = record['dynamodb']['Keys']['name']['S']
            try:
                items.append({'configId': validateConfigId(configId), **_changeRef(record)})
            except InvalidConfig as e:
                print('Skipping invalid config {!r}: {}'.format(configId, e))

        print("DDB event item(s): {}".format(items))

    return items


# test run 

#read a json file
# with open('sampleDDBDelete.json', 'r') as f:
#    event = json.load(f)

# output = lambda_handler(event, '')
# print(output)
