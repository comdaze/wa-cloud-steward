"""Continuous-monitoring stack (design 3, 4, 6, 8, 9).

One deployment per partition. Every role is scoped to this stack's resources;
the scan task role cannot read resources itself and only assumes the target
accounts' ServiceScreenerRole inside the organization.
"""

import json
import os
import shutil
from pathlib import Path

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Size, Stack
from aws_cdk import aws_batch as batch
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_event_sources as sources
from aws_cdk import aws_logs as logs
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_notifications as s3n
from aws_cdk import aws_scheduler as scheduler
from aws_cdk import aws_sqs as sqs
from constructs import Construct

from .config import SCAN_TASK_ROLE_NAME, MonitoringConfig

MONITORING = Path(__file__).resolve().parents[3]
REPOSITORY = MONITORING.parent.parent
ORG_DISCOVERY = REPOSITORY / 'skills' / 'aws-service-screener' / 'scripts' / '_org_discovery.py'

WEBHOOK_SECRET_PREFIX = 'service-screener-monitor/webhook/'  # nosec B105 - a name prefix, not a secret
TOPIC_PREFIX = 'ServiceScreenerMonitor-'
SCHEDULE_GROUP = 'ServiceScreenerMonitor'
TABLE_WRITE_ACTIONS = [
    'dynamodb:PutItem', 'dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:BatchWriteItem',
    'dynamodb:PartiQLInsert', 'dynamodb:PartiQLUpdate', 'dynamodb:PartiQLDelete',
]
TABLE_READ_ACTIONS = ['dynamodb:GetItem', 'dynamodb:BatchGetItem', 'dynamodb:Query', 'dynamodb:Scan',
                      'dynamodb:ConditionCheckItem', 'dynamodb:DescribeTable']
# Retry only infrastructure failures (design 4.6). Scanner errors exit 0 with a FAILED result.json.
RETRY_ON = [
    {'OnStatusReason': 'Your Spot Task was interrupted*', 'Action': 'RETRY'},
    {'OnStatusReason': 'Host EC2*', 'Action': 'RETRY'},
    {'OnReason': 'CannotPullContainerError*', 'Action': 'RETRY'},
    {'OnReason': 'ResourceInitializationError*', 'Action': 'RETRY'},
    {'OnStatusReason': 'Timeout waiting for network interface*', 'Action': 'RETRY'},
    {'OnReason': '*', 'Action': 'EXIT'},
]
LAMBDAS = ('dispatcher', 'ingest', 'finalizer', 'alert', 'watchdog', 'plan_sync')


def stage_lambda_code(outdir):
    """Copy src/lambda, src/shared and _org_discovery.py into one asset directory."""
    target = Path(outdir)
    if target.exists():
        shutil.rmtree(str(target))
    ignore = shutil.ignore_patterns('__pycache__', '*.pyc')
    shutil.copytree(str(MONITORING / 'src' / 'lambda'), str(target / 'lambda'), ignore=ignore)
    shutil.copytree(str(MONITORING / 'src' / 'shared'), str(target / 'shared'), ignore=ignore)
    (target / 'vendor').mkdir()
    shutil.copyfile(str(ORG_DISCOVERY), str(target / 'vendor' / '_org_discovery.py'))
    return str(target)


class MonitoringStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, config: MonitoringConfig, code_dir=None,
                 **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        retention = logs.RetentionDays(config.log_retention_days) \
            if config.log_retention_days in [r.value for r in logs.RetentionDays] else logs.RetentionDays.ONE_YEAR
        key = kms.Key.from_key_arn(self, 'DataKey', config.kms_key_arn) if config.kms_key_arn else None

        # ---- storage (design 4.5, 5, 8) ----
        access_logs = s3.Bucket(
            self, 'AccessLogs', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED, removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))])
        bucket = s3.Bucket(
            self, 'Runs', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.KMS if key else s3.BucketEncryption.S3_MANAGED,
            encryption_key=key, bucket_key_enabled=bool(key), enforce_ssl=True, versioned=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED, removal_policy=RemovalPolicy.RETAIN,
            server_access_logs_bucket=access_logs, server_access_logs_prefix='runs/',
            lifecycle_rules=[s3.LifecycleRule(id='runs-31-days', prefix='runs/', expiration=Duration.days(31),
                                              noncurrent_version_expiration=Duration.days(1),
                                              abort_incomplete_multipart_upload_after=Duration.days(1))])
        self.bucket = bucket

        def table(name, pk, sk=None, ttl=False, stream=None, policy=None):
            encryption = dynamodb.TableEncryptionV2.customer_managed_key(key) if key \
                else dynamodb.TableEncryptionV2.aws_managed_key()
            return dynamodb.TableV2(
                self, name,
                partition_key=dynamodb.Attribute(name=pk, type=dynamodb.AttributeType.STRING),
                sort_key=dynamodb.Attribute(name=sk, type=dynamodb.AttributeType.STRING) if sk else None,
                billing=dynamodb.Billing.on_demand(),
                point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                    point_in_time_recovery_enabled=True), encryption=encryption,
                time_to_live_attribute='ttl' if ttl else None, dynamo_stream=stream, resource_policy=policy,
                removal_policy=RemovalPolicy.RETAIN)

        runs = table('RunsTable', 'pk', 'sk', ttl=True)
        runs.add_global_secondary_index(
            index_name='ByPlan', partition_key=dynamodb.Attribute(name='plan_id', type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name='started_at', type=dynamodb.AttributeType.STRING),
            projection_type=dynamodb.ProjectionType.ALL)
        findings = table('FindingsTable', 'pk', 'sk', ttl=True)
        findings.add_global_secondary_index(
            index_name='ByAccount',
            partition_key=dynamodb.Attribute(name='account_id', type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name='finding_id', type=dynamodb.AttributeType.STRING),
            projection_type=dynamodb.ProjectionType.KEYS_ONLY)
        trend = table('TrendTable', 'pk', 'sk', ttl=True)

        # Roles are created first so the config tables' resource policies can name them.
        def role(name, service='lambda.amazonaws.com', role_name=None):
            created = iam.Role(self, name, assumed_by=iam.ServicePrincipal(service), role_name=role_name)
            if service == 'lambda.amazonaws.com':
                created.add_managed_policy(iam.ManagedPolicy.from_aws_managed_policy_name(
                    'service-role/AWSLambdaBasicExecutionRole'))
            return created

        roles = {name: role(name.title().replace('_', '') + 'Role') for name in LAMBDAS}
        writers = config.config_writer_arns

        def config_policy(extra_roles):
            return iam.PolicyDocument(statements=[iam.PolicyStatement(
                sid='OnlyConfigWritersChangeItems', effect=iam.Effect.DENY, principals=[iam.AnyPrincipal()],
                actions=TABLE_WRITE_ACTIONS, resources=['*'],
                conditions={'ArnNotLike': {'aws:PrincipalArn': writers + [r.role_arn for r in extra_roles]}})])

        plans = table('PlansTable', 'plan_id', stream=dynamodb.StreamViewType.NEW_AND_OLD_IMAGES,
                      policy=config_policy([]))
        exceptions_table = table('ExceptionsTable', 'exception_id', policy=config_policy([roles['watchdog']]))

        # ---- queues ----
        def queue(name, **kwargs):
            return sqs.Queue(self, name, encryption=sqs.QueueEncryption.SQS_MANAGED, enforce_ssl=True,
                             retention_period=Duration.days(14), **kwargs)

        ingest_dlq = queue('IngestDlq')
        ingest_queue = queue('IngestQueue', visibility_timeout=Duration.minutes(30),
                             dead_letter_queue=sqs.DeadLetterQueue(max_receive_count=3, queue=ingest_dlq))
        scheduler_dlq = queue('SchedulerDlq')
        plan_sync_dlq = queue('PlanSyncDlq')
        bucket.add_event_notification(s3.EventType.OBJECT_CREATED, s3n.SqsDestination(ingest_queue),
                                      s3.NotificationKeyFilter(prefix='runs/', suffix='/result.json'))

        # ---- Batch (design 4.2-4.6) ----
        if config.vpc_id:
            vpc = ec2.Vpc.from_lookup(self, 'Vpc', vpc_id=config.vpc_id)
            subnets = ec2.SubnetSelection(subnets=[
                ec2.Subnet.from_subnet_id(self, 'Subnet{}'.format(i), subnet_id)
                for i, subnet_id in enumerate(config.subnet_ids)])
        else:
            vpc = ec2.Vpc(self, 'Vpc', max_azs=2, nat_gateways=0, subnet_configuration=[
                ec2.SubnetConfiguration(name='Public', subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24)])
            subnets = ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC)
        security_group = ec2.SecurityGroup(self, 'ScanTaskSg', vpc=vpc, allow_all_outbound=False,
                                           description='Service Screener monitoring scan tasks: HTTPS out only')
        security_group.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), 'AWS APIs and WA docs over HTTPS')
        environment = batch.FargateComputeEnvironment(
            self, 'ScanCompute', vpc=vpc, vpc_subnets=subnets, spot=True, maxv_cpus=config.max_vcpus,
            security_groups=[security_group])
        job_queue = batch.JobQueue(self, 'ScanQueue', priority=1, compute_environments=[
            batch.OrderedComputeEnvironment(compute_environment=environment, order=1)])

        task_role = iam.Role(self, 'ScanTaskRole', role_name=SCAN_TASK_ROLE_NAME,
                             assumed_by=iam.ServicePrincipal('ecs-tasks.amazonaws.com', conditions={
                                 'StringEquals': {'aws:SourceAccount': self.account}}),
                             description='Service Screener monitoring scan task: assumes target roles only')
        task_role.add_to_policy(iam.PolicyStatement(
            sid='AssumeTargetRolesInOrganization', actions=['sts:AssumeRole'],
            resources=['arn:{}:iam::*:role/{}'.format(self.partition, name) for name in config.target_role_names],
            conditions={'StringEquals': {'aws:ResourceOrgID': config.organization_id}}))
        task_role.add_to_policy(iam.PolicyStatement(
            sid='ReadRunInputs', actions=['s3:GetObject'], resources=[
                bucket.arn_for_objects('runs/*/accounts.json'), bucket.arn_for_objects('runs/*/catalog/*'),
                bucket.arn_for_objects('runs/*/accounts/*/suppressions.json')]))
        task_role.add_to_policy(iam.PolicyStatement(
            sid='WriteRunOutputs', actions=['s3:PutObject'], resources=[
                bucket.arn_for_objects('runs/*/accounts/*'), bucket.arn_for_objects('runs/*/catalog/*')]))
        if key:
            key.grant_encrypt_decrypt(task_role)

        log_group = logs.LogGroup(self, 'ScanLogs', retention=retention, removal_policy=RemovalPolicy.RETAIN)
        container = batch.EcsFargateContainerDefinition(
            self, 'ScanContainer', image=ecs.ContainerImage.from_registry(config.scanner_image),
            cpu=2, memory=Size.mebibytes(8192), ephemeral_storage_size=Size.gibibytes(40),
            fargate_cpu_architecture=ecs.CpuArchitecture.X86_64,
            fargate_operating_system_family=ecs.OperatingSystemFamily.LINUX,
            job_role=task_role, assign_public_ip=config.public_subnets,
            command=['scan'],
            environment={'BUCKET': bucket.bucket_name, 'SCANNER_GIT_REF': config.scanner_git_ref,
                         'SCANNER_IMAGE_DIGEST': config.scanner_image.split('@')[-1],
                         **({'KMS_KEY_ARN': config.kms_key_arn} if config.kms_key_arn else {})},
            logging=ecs.LogDriver.aws_logs(stream_prefix='scan', log_group=log_group))
        job_definition = batch.EcsJobDefinition(self, 'ScanJob', container=container, retry_attempts=3,
                                                timeout=Duration.hours(3), propagate_tags=True)
        job_definition.node.default_child.add_property_override('RetryStrategy.EvaluateOnExit', RETRY_ON)
        # ECR pull for the execution role
        container.execution_role.add_to_principal_policy(iam.PolicyStatement(
            actions=['ecr:GetAuthorizationToken'], resources=['*']))
        container.execution_role.add_to_principal_policy(iam.PolicyStatement(
            actions=['ecr:BatchGetImage', 'ecr:GetDownloadUrlForLayer', 'ecr:BatchCheckLayerAvailability'],
            resources=[self.format_arn(service='ecr', resource='repository',
                                       resource_name=config.scanner_image.split('/', 1)[1].split('@')[0])]))

        # ---- Lambdas ----
        code_dir = code_dir or stage_lambda_code(str(MONITORING / '.build' / 'lambda'))
        code = lambda_.Code.from_asset(code_dir)
        common_env = {
            'PLANS_TABLE': plans.table_name, 'RUNS_TABLE': runs.table_name, 'FINDINGS_TABLE': findings.table_name,
            'TREND_TABLE': trend.table_name, 'EXCEPTIONS_TABLE': exceptions_table.table_name,
            'BUCKET': bucket.bucket_name, 'PARTITION': self.partition, 'ACCOUNT_ID': self.account,
            'ALLOWED_EMAIL_DOMAINS': ','.join(config.allowed_email_domains), 'TOPIC_PREFIX': TOPIC_PREFIX,
            **({'KMS_KEY_ARN': config.kms_key_arn} if config.kms_key_arn else {}),
        }
        settings = {
            'dispatcher': (Duration.minutes(15), 1024),
            'ingest': (Duration.minutes(15), 3008),
            'finalizer': (Duration.minutes(15), 1024),
            'alert': (Duration.minutes(5), 256),
            'watchdog': (Duration.minutes(5), 256),
            'plan_sync': (Duration.minutes(5), 256),
        }
        functions = {}
        for name in LAMBDAS:
            timeout, memory = settings[name]
            functions[name] = lambda_.Function(
                self, name.title().replace('_', '') + 'Function', runtime=lambda_.Runtime.PYTHON_3_12,
                handler='lambda.{}.handler.handler'.format(name), code=code, role=roles[name],
                timeout=timeout, memory_size=memory, environment=dict(common_env),
                log_group=logs.LogGroup(self, name.title().replace('_', '') + 'Logs', retention=retention,
                                        removal_policy=RemovalPolicy.RETAIN),
                retry_attempts=2 if name in ('alert', 'finalizer') else None)
        functions['dispatcher'].add_environment('ORGANIZATION_ID', config.organization_id)
        functions['dispatcher'].add_environment('JOB_QUEUE', job_queue.job_queue_arn)
        functions['dispatcher'].add_environment('JOB_DEFINITION', job_definition.job_definition_arn)
        functions['dispatcher'].add_environment('MAX_VCPUS', str(config.max_vcpus))
        functions['dispatcher'].add_environment('SCANNER_GIT_REF', config.scanner_git_ref)
        functions['dispatcher'].add_environment('SCANNER_IMAGE', config.scanner_image)
        for name in ('dispatcher', 'ingest', 'finalizer', 'watchdog', 'plan_sync'):
            functions[name].add_environment('ALERT_FUNCTION', functions['alert'].function_name)
            functions['alert'].grant_invoke(roles[name])
        functions['ingest'].add_environment('FINALIZER_FUNCTION', functions['finalizer'].function_name)
        functions['finalizer'].grant_invoke(roles['ingest'])

        def grant_table(table_, role_, write=False, index=False):
            actions = list(TABLE_READ_ACTIONS) + (TABLE_WRITE_ACTIONS[:4] if write else [])
            resources = [table_.table_arn] + (['{}/index/*'.format(table_.table_arn)] if index else [])
            role_.add_to_policy(iam.PolicyStatement(actions=actions, resources=resources))
            if key:
                key.grant_encrypt_decrypt(role_)

        def grant_objects(role_, actions, patterns):
            role_.add_to_policy(iam.PolicyStatement(actions=actions, resources=[
                bucket.arn_for_objects(pattern) for pattern in patterns]))

        # Dispatcher (design 9)
        dispatcher_role = roles['dispatcher']
        dispatcher_role.add_to_policy(iam.PolicyStatement(
            actions=['organizations:DescribeOrganization', 'organizations:ListAccounts',
                     'organizations:ListParents'], resources=['*']))
        dispatcher_role.add_to_policy(iam.PolicyStatement(actions=['sts:GetCallerIdentity'], resources=['*']))
        grant_table(plans, dispatcher_role)
        grant_table(exceptions_table, dispatcher_role)
        grant_table(runs, dispatcher_role, write=True, index=True)
        grant_objects(dispatcher_role, ['s3:PutObject'], ['runs/*/plan.json', 'runs/*/accounts.json',
                                                         'runs/*/accounts/*/suppressions.json'])
        dispatcher_role.add_to_policy(iam.PolicyStatement(actions=['batch:SubmitJob', 'batch:TagResource'], resources=[
            job_queue.job_queue_arn,
            self.format_arn(service='batch', resource='job-definition',
                            resource_name=job_definition.job_definition_name + ':*'),
            self.format_arn(service='batch', resource='job', resource_name='*')]))

        # Ingest
        ingest_role = roles['ingest']
        grant_table(runs, ingest_role, write=True)
        grant_table(findings, ingest_role, write=True, index=True)
        grant_objects(ingest_role, ['s3:GetObject'], ['runs/*/accounts/*'])
        functions['ingest'].add_event_source(sources.SqsEventSource(
            ingest_queue, batch_size=1, report_batch_item_failures=True))

        # Finalizer
        finalizer_role = roles['finalizer']
        grant_table(runs, finalizer_role, write=True, index=True)
        grant_table(findings, finalizer_role, write=True, index=True)
        grant_table(trend, finalizer_role, write=True)
        grant_table(plans, finalizer_role)
        grant_objects(finalizer_role, ['s3:GetObject'], ['runs/*/catalog/catalog-meta.json',
                                                         'runs/*/accounts/*/result.json'])
        grant_objects(finalizer_role, ['s3:PutObject'], ['runs/*/trend-summary.json', 'runs/*/trend-summary.md'])
        finalizer_role.add_to_policy(iam.PolicyStatement(actions=['s3:ListBucket'], resources=[bucket.bucket_arn],
                                                         conditions={'StringLike': {'s3:prefix': 'runs/*'}}))
        finalizer_role.add_to_policy(iam.PolicyStatement(actions=['batch:DescribeJobs'], resources=['*']))
        events.Rule(self, 'BatchJobEnded', event_pattern=events.EventPattern(
            source=['aws.batch'], detail_type=['Batch Job State Change'],
            detail={'jobQueue': [job_queue.job_queue_arn], 'status': ['SUCCEEDED', 'FAILED'],
                    'jobName': [{'prefix': 'scan-'}]}),
            targets=[targets.LambdaFunction(functions['finalizer'], retry_attempts=8,
                                            max_event_age=Duration.hours(6))])

        # Alert
        alert_role = roles['alert']
        grant_table(plans, alert_role)
        grant_table(runs, alert_role, write=True)
        alert_role.add_to_policy(iam.PolicyStatement(actions=['sns:Publish'], resources=[
            self.format_arn(service='sns', resource=TOPIC_PREFIX + '*')]))
        alert_role.add_to_policy(iam.PolicyStatement(actions=['secretsmanager:GetSecretValue'], resources=[
            self.format_arn(service='secretsmanager', resource='secret', resource_name=WEBHOOK_SECRET_PREFIX + '*',
                            arn_format=_colon())]))

        # Watchdog
        watchdog_role = roles['watchdog']
        grant_table(plans, watchdog_role)
        grant_table(runs, watchdog_role, write=True, index=True)
        grant_table(exceptions_table, watchdog_role, write=True)
        watchdog_role.add_to_policy(iam.PolicyStatement(actions=['sqs:GetQueueAttributes'], resources=[
            ingest_dlq.queue_arn, scheduler_dlq.queue_arn, plan_sync_dlq.queue_arn]))
        functions['watchdog'].add_environment('DLQ_URLS', json.dumps({
            'ingest': ingest_dlq.queue_url, 'scheduler': scheduler_dlq.queue_url, 'plan_sync': plan_sync_dlq.queue_url}))
        events.Rule(self, 'WatchdogEvery15Minutes', schedule=events.Schedule.rate(Duration.minutes(15)),
                    targets=[targets.LambdaFunction(functions['watchdog'])])

        # Scheduler -> Dispatcher
        group = scheduler.CfnScheduleGroup(self, 'ScheduleGroup', name=SCHEDULE_GROUP)
        scheduler_role = iam.Role(self, 'SchedulerRole', assumed_by=iam.ServicePrincipal(
            'scheduler.amazonaws.com', conditions={'StringEquals': {'aws:SourceAccount': self.account}}))
        functions['dispatcher'].grant_invoke(scheduler_role)
        scheduler_dlq.grant_send_messages(scheduler_role)

        # PlanSync
        sync_role = roles['plan_sync']
        functions['plan_sync'].add_event_source(sources.DynamoEventSource(
            plans, starting_position=lambda_.StartingPosition.TRIM_HORIZON, batch_size=10,
            bisect_batch_on_error=True, retry_attempts=2, on_failure=sources.SqsDlq(plan_sync_dlq)))
        plan_sync_dlq.grant_send_messages(sync_role)
        sync_role.add_to_policy(iam.PolicyStatement(
            actions=['scheduler:CreateSchedule', 'scheduler:UpdateSchedule', 'scheduler:DeleteSchedule',
                     'scheduler:GetSchedule'],
            resources=[self.format_arn(service='scheduler', resource='schedule',
                                       resource_name='{}/*'.format(SCHEDULE_GROUP))]))
        sync_role.add_to_policy(iam.PolicyStatement(
            actions=['iam:PassRole'], resources=[scheduler_role.role_arn],
            conditions={'StringEquals': {'iam:PassedToService': 'scheduler.amazonaws.com'}}))
        sync_role.add_to_policy(iam.PolicyStatement(
            actions=['sns:CreateTopic', 'sns:SetTopicAttributes', 'sns:GetTopicAttributes', 'sns:Subscribe',
                     'sns:Unsubscribe', 'sns:ListSubscriptionsByTopic', 'sns:TagResource'],
            resources=[self.format_arn(service='sns', resource=TOPIC_PREFIX + '*')]))
        sync_role.add_to_policy(iam.PolicyStatement(actions=['sns:Unsubscribe'], resources=['*']))
        sync_role.add_to_policy(iam.PolicyStatement(actions=['secretsmanager:DescribeSecret'], resources=[
            self.format_arn(service='secretsmanager', resource='secret', resource_name=WEBHOOK_SECRET_PREFIX + '*',
                            arn_format=_colon())]))
        functions['plan_sync'].add_environment('SCHEDULE_GROUP', SCHEDULE_GROUP)
        functions['plan_sync'].add_environment('DISPATCHER_ARN', functions['dispatcher'].function_arn)
        functions['plan_sync'].add_environment('SCHEDULER_ROLE_ARN', scheduler_role.role_arn)
        functions['plan_sync'].add_environment('SCHEDULER_DLQ_ARN', scheduler_dlq.queue_arn)
        functions['plan_sync'].add_environment('PLAN_SYNC_DLQ_URL', plan_sync_dlq.queue_url)
        functions['plan_sync'].add_environment('ALERT_ROLE_ARN', alert_role.role_arn)
        functions['plan_sync'].node.add_dependency(group)

        # ---- bucket policy: only this stack's roles and the report readers touch objects ----
        allowed = [task_role.role_arn] + [roles[name].role_arn for name in ('dispatcher', 'ingest', 'finalizer')] \
            + config.report_reader_arns
        bucket.add_to_resource_policy(iam.PolicyStatement(
            sid='OnlyMonitoringRolesAndReaders', effect=iam.Effect.DENY, principals=[iam.AnyPrincipal()],
            actions=['s3:GetObject', 's3:GetObjectVersion', 's3:PutObject'], resources=[bucket.arn_for_objects('*')],
            conditions={'ArnNotLike': {'aws:PrincipalArn': allowed}}))

        # ---- audit trail for config writes (design 8) ----
        if config.audit_trail:
            audit_bucket = s3.Bucket(
                self, 'ConfigAuditLogs', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True, versioned=True,
                object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED, removal_policy=RemovalPolicy.RETAIN,
                lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))])
            trail = cloudtrail.Trail(self, 'ConfigAuditTrail', bucket=audit_bucket, is_multi_region_trail=False,
                                     include_global_service_events=False, enable_file_validation=True)
            cfn_trail = trail.node.default_child
            cfn_trail.add_property_deletion_override('EventSelectors')
            cfn_trail.add_property_override('AdvancedEventSelectors', [{
                'Name': 'Plan and exception writes',
                'FieldSelectors': [
                    {'Field': 'eventCategory', 'Equals': ['Data']},
                    {'Field': 'resources.type', 'Equals': ['AWS::DynamoDB::Table']},
                    {'Field': 'resources.ARN', 'Equals': [plans.table_arn, exceptions_table.table_arn]},
                    {'Field': 'readOnly', 'Equals': ['false']},
                ]}])
            CfnOutput(self, 'ConfigAuditTrailBucket', value=audit_bucket.bucket_name)

        for name, value in (('Bucket', bucket.bucket_name), ('PlansTable', plans.table_name),
                            ('RunsTable', runs.table_name), ('FindingsTable', findings.table_name),
                            ('TrendTable', trend.table_name), ('ExceptionsTable', exceptions_table.table_name),
                            ('DispatcherFunction', functions['dispatcher'].function_name),
                            ('ScanTaskRoleArn', task_role.role_arn), ('JobQueue', job_queue.job_queue_arn)):
            CfnOutput(self, 'Out' + name, value=value, export_name=None)
        self.functions = functions
        self.task_role = task_role


def _colon():
    from aws_cdk import ArnFormat
    return ArnFormat.COLON_RESOURCE_NAME
