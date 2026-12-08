"""Internal portal stack (phase 3 design 3, 7, 9): internal ALB, Fargate service, tables, audit Lambdas.

A separate stack that only reads the phase 1 resources by name (environment variables), so
phases 1 and 2 are untouched. The task role has a fixed name; phase 1's bucket, table and KMS
policies deny everyone not listed, so ``ServiceScreenerPortalTask`` must be added to
CONFIG_WRITER_ARNS and REPORT_READER_ARNS (and the KMS key policy) before the portal can read or write.
"""

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from aws_cdk import CfnOutput, Duration, RemovalPolicy, Stack
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecr as ecr
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_elasticloadbalancingv2 as elbv2
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_logs_destinations as log_destinations
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_notifications as s3n
from aws_cdk import aws_secretsmanager as secretsmanager
from constructs import Construct

from .config import IMAGE_PATTERN

PORTAL_STACK_NAME = 'ServiceScreenerMonitoringPortal'
TASK_ROLE_NAME = 'ServiceScreenerPortalTask'
WEBHOOK_PREFIX = 'service-screener-monitor/webhook/'  # nosec B105 - a name prefix, not a secret
SCHEDULE_GROUP = 'ServiceScreenerMonitor'
PORTAL = Path(__file__).resolve().parents[3] / 'portal'

CIDR = re.compile(r'^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$')
DOMAIN = re.compile(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')
SUBNET = re.compile(r'^subnet-[0-9a-f]{8,17}$')
CERT = re.compile(r'^arn:aws(-cn)?:acm:[a-z0-9-]+:\d{12}:certificate/[0-9a-f-]+$')
IDENTITY_STORE = re.compile(r'^d-[0-9a-f]{10}$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
QUEUE_URL = re.compile(r'^https://sqs\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?/(\d{12})/([A-Za-z0-9_-]{1,80})$')
NAME = re.compile(r'^[A-Za-z0-9_.-]{3,255}$')

# Interface endpoint service names (design 3.1, checked with describe-vpc-endpoint-services on
# 2026-12-07 in cn-north-1 and cn-northwest-1). China uses the cn.com.amazonaws prefix for these
# services; every other service, and every service in the aws partition, uses com.amazonaws.
CN_PREFIX_SERVICES = ('lambda', 'sts', 'ecr.api', 'ecr.dkr', 'sqs')
ALWAYS = ('ecr.api', 'ecr.dkr', 'logs', 'secretsmanager', 'sts', 'lambda', 'scheduler', 'sqs')


@dataclass
class PortalConfig:
    vpc_id: str
    subnet_ids: List[str]
    availability_zones: List[str]
    allowed_cidrs: List[str]
    domain_name: str
    certificate_arn: str
    identity_store_id: str
    identity_store_region: str
    idp_metadata_secret_arn: str
    image: str
    bucket: str
    plans_table: str
    runs_table: str
    findings_table: str
    trend_table: str
    exceptions_table: str
    dispatcher_function: str
    alert_function: str
    plan_sync_dlq_url: str
    route_table_ids: List[str] = field(default_factory=list)
    create_vpc_endpoints: bool = False
    enable_alb_access_logs: bool = True
    desired_count: int = 1
    absolute_timeout_minutes: int = 480
    idle_timeout_minutes: int = 30
    role_mapping_override: bool = False
    group_ids: dict = field(default_factory=dict)
    kms_key_arn: Optional[str] = None
    mcp_trail_bucket: Optional[str] = None
    mcp_runtime_log_group: Optional[str] = None
    allowed_email_domains: List[str] = field(default_factory=list)
    organization_id: str = ''
    access_portal_url: str = ''
    allow_http: bool = False
    public_tasks: bool = False
    internet_facing: bool = False
    listeners_enabled: bool = True
    vpc_endpoint_services: List[str] = field(default_factory=list)
    gateway_endpoint_services: List[str] = field(default_factory=list)
    task_security_group_id: str = ''

    def validate(self):
        errors = []
        if not re.fullmatch(r'^vpc-[0-9a-f]{8,17}$', self.vpc_id):
            errors.append('PORTAL_VPC_ID is required')
        if len(self.subnet_ids) < 2 or any(not SUBNET.fullmatch(s) for s in self.subnet_ids):
            errors.append('PORTAL_SUBNET_IDS needs at least two private subnets')
        if len(self.availability_zones) != len(self.subnet_ids) or len(set(self.availability_zones)) < 2:
            errors.append('PORTAL_SUBNET_AZS must list the AZ of each subnet, in the same order, in two AZs')
        if not self.allowed_cidrs or any(not CIDR.fullmatch(c) or c.startswith('0.0.0.0/') for c in self.allowed_cidrs):
            errors.append('PORTAL_ALLOWED_CIDRS must list your internal networks (not 0.0.0.0/0)')
        if not DOMAIN.fullmatch(self.domain_name):
            errors.append('PORTAL_DOMAIN_NAME must be a host name')
        if not CERT.fullmatch(self.certificate_arn):
            errors.append('PORTAL_CERTIFICATE_ARN must be an ACM certificate ARN')
        if not IDENTITY_STORE.fullmatch(self.identity_store_id) or not self.identity_store_region:
            errors.append('IDENTITY_STORE_ID and IDENTITY_STORE_REGION are required')
        if not self.idp_metadata_secret_arn.startswith('arn:'):
            errors.append('IDP_METADATA_SECRET_ARN is required')
        if not IMAGE_PATTERN.fullmatch(self.image):
            errors.append('PORTAL_IMAGE must be an ECR image reference pinned by digest')
        for name in ('bucket', 'plans_table', 'runs_table', 'findings_table', 'trend_table', 'exceptions_table',
                     'dispatcher_function', 'alert_function'):
            if not NAME.fullmatch(getattr(self, name)):
                errors.append('phase 1 name {} is required'.format(name.upper()))
        if not QUEUE_URL.fullmatch(self.plan_sync_dlq_url):
            errors.append('PLAN_SYNC_DLQ_URL must be the PlanSync dead-letter queue URL')
        if self.create_vpc_endpoints and not self.route_table_ids:
            errors.append('PORTAL_ROUTE_TABLE_IDS is required with CREATE_VPC_ENDPOINTS=true (gateway endpoints)')
        if self.desired_count < 0 or self.desired_count > 10:
            errors.append('PORTAL_DESIRED_COUNT must be 0..10')
        if self.task_security_group_id and not re.fullmatch(r'^sg-[0-9a-f]{8,17}$', self.task_security_group_id):
            errors.append('PORTAL_TASK_SECURITY_GROUP_ID must be a security group id')
        if errors:
            raise ValueError('; '.join(errors))
        return self

    @classmethod
    def from_env(cls, env=None):
        env = env if env is not None else os.environ

        def text(name, default=''):
            return env.get(name, default).strip()

        def csv(name):
            return [item.strip() for item in env.get(name, '').split(',') if item.strip()]

        def flag(name, default):
            value = env.get(name)
            return default if value is None else value.strip().lower() in ('1', 'true', 'yes')

        return cls(
            vpc_id=text('PORTAL_VPC_ID'), subnet_ids=csv('PORTAL_SUBNET_IDS'),
            availability_zones=csv('PORTAL_SUBNET_AZS'), allowed_cidrs=csv('PORTAL_ALLOWED_CIDRS'),
            domain_name=text('PORTAL_DOMAIN_NAME').lower(), certificate_arn=text('PORTAL_CERTIFICATE_ARN'),
            identity_store_id=text('IDENTITY_STORE_ID'), identity_store_region=text('IDENTITY_STORE_REGION'),
            idp_metadata_secret_arn=text('IDP_METADATA_SECRET_ARN'), image=text('PORTAL_IMAGE'),
            bucket=text('BUCKET_NAME'), plans_table=text('PLANS_TABLE_NAME'), runs_table=text('RUNS_TABLE_NAME'),
            findings_table=text('FINDINGS_TABLE_NAME'), trend_table=text('TREND_TABLE_NAME'),
            exceptions_table=text('EXCEPTIONS_TABLE_NAME'), dispatcher_function=text('DISPATCHER_FUNCTION_NAME'),
            alert_function=text('ALERT_FUNCTION_NAME'), plan_sync_dlq_url=text('PLAN_SYNC_DLQ_URL'),
            route_table_ids=csv('PORTAL_ROUTE_TABLE_IDS'), create_vpc_endpoints=flag('CREATE_VPC_ENDPOINTS', False),
            enable_alb_access_logs=flag('ENABLE_ALB_ACCESS_LOGS', True),
            desired_count=int(text('PORTAL_DESIRED_COUNT', '1')),
            absolute_timeout_minutes=int(text('PORTAL_ABSOLUTE_TIMEOUT_MINUTES', '480')),
            idle_timeout_minutes=int(text('PORTAL_IDLE_TIMEOUT_MINUTES', '30')),
            role_mapping_override=flag('ROLE_MAPPING_OVERRIDE', False),
            group_ids={role: ','.join(csv(role.upper() + '_GROUP_IDS')) for role in ('viewer', 'operator', 'approver', 'admin')},
            kms_key_arn=text('KMS_KEY_ARN') or None, mcp_trail_bucket=text('MCP_TRAIL_BUCKET') or None,
            mcp_runtime_log_group=text('MCP_RUNTIME_LOG_GROUP') or None, allowed_email_domains=csv('ALLOWED_EMAIL_DOMAINS'),
            organization_id=text('ORGANIZATION_ID'), access_portal_url=text('IDC_ACCESS_PORTAL_URL'),
            allow_http=flag('PORTAL_ALLOW_HTTP', False),
            public_tasks=flag('PORTAL_PUBLIC_TASKS', False),
            internet_facing=flag('PORTAL_INTERNET_FACING', False),
            listeners_enabled=flag('PORTAL_LISTENERS_ENABLED', True),
            vpc_endpoint_services=csv('PORTAL_VPC_ENDPOINT_SERVICES'),
            gateway_endpoint_services=csv('PORTAL_GATEWAY_ENDPOINT_SERVICES'),
            task_security_group_id=text('PORTAL_TASK_SECURITY_GROUP_ID')).validate()


def stage_portal_lambda_code(outdir):
    """One asset directory per audit Lambda: handler.py next to the shared audit_core.py."""
    target = Path(outdir)
    if target.exists():
        shutil.rmtree(str(target))
    for name in ('audit_ingest', 'audit_reconcile'):
        (target / name).mkdir(parents=True)
        shutil.copyfile(str(PORTAL / 'lambda' / name / 'handler.py'), str(target / name / 'handler.py'))
        shutil.copyfile(str(PORTAL / 'backend' / 'portal' / 'audit_core.py'), str(target / name / 'audit_core.py'))
    return str(target)


class MonitoringPortalStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, config: PortalConfig, code_dir=None, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        partition = self.partition
        region = self.region
        china = region.startswith('cn-') if not region.startswith('$') else False
        code_dir = code_dir or stage_portal_lambda_code(str(PORTAL / '.build-lambda'))

        def arn(service, resource, account=None, reg=None):
            return 'arn:{}:{}:{}:{}:{}'.format(partition, service, region if reg is None else reg,
                                               self.account if account is None else account, resource)

        # ---- network ----
        subnets = [ec2.Subnet.from_subnet_attributes(self, 'Subnet%d' % index, subnet_id=subnet_id,
                                                     availability_zone=config.availability_zones[index])
                   for index, subnet_id in enumerate(config.subnet_ids)]
        vpc = ec2.Vpc.from_vpc_attributes(self, 'Vpc', vpc_id=config.vpc_id,
                                          availability_zones=sorted(set(config.availability_zones)))
        selection = ec2.SubnetSelection(subnets=subnets)
        alb_sg = ec2.SecurityGroup(self, 'AlbSg', vpc=vpc, allow_all_outbound=False,
                                   description='Portal ALB: HTTPS from the internal networks only')
        task_sg = ec2.SecurityGroup.from_security_group_id(
            self, 'TaskSg', config.task_security_group_id) if config.task_security_group_id else ec2.SecurityGroup(
                self, 'TaskSg', vpc=vpc, allow_all_outbound=False,
                description='Portal task: 8080 from the ALB only')
        for cidr in config.allowed_cidrs:
            alb_sg.add_ingress_rule(ec2.Peer.ipv4(cidr), ec2.Port.tcp(443), 'portal users')
            if config.allow_http:
                alb_sg.add_ingress_rule(ec2.Peer.ipv4(cidr), ec2.Port.tcp(80), 'portal users (test HTTP)')
        alb_sg.add_egress_rule(task_sg, ec2.Port.tcp(8080), 'to the portal tasks')
        task_sg.add_ingress_rule(alb_sg, ec2.Port.tcp(8080), 'from the ALB')
        task_sg.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(443), 'AWS APIs through endpoints or NAT')
        self.task_sg = task_sg

        if config.create_vpc_endpoints:
            self._endpoints(vpc, selection, task_sg, config, china)

        # ---- tables ----
        key = None
        if config.kms_key_arn:
            from aws_cdk import aws_kms as kms
            key = kms.Key.from_key_arn(self, 'DataKey', config.kms_key_arn)
        encryption = dynamodb.TableEncryptionV2.customer_managed_key(key) if key \
            else dynamodb.TableEncryptionV2.aws_managed_key()

        def attribute(name):
            return dynamodb.Attribute(name=name, type=dynamodb.AttributeType.STRING)

        sessions = dynamodb.TableV2(self, 'SessionsTable', partition_key=attribute('pk'), billing=dynamodb.Billing.on_demand(),
                                    encryption=encryption, time_to_live_attribute='ttl',
                                    removal_policy=RemovalPolicy.DESTROY)
        settings_table = dynamodb.TableV2(self, 'SettingsTable', partition_key=attribute('key'),
                                          billing=dynamodb.Billing.on_demand(), encryption=encryption,
                                          point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                                              point_in_time_recovery_enabled=True),
                                          removal_policy=RemovalPolicy.RETAIN)
        audit_policy = iam.PolicyDocument(statements=[iam.PolicyStatement(
            sid='AuditIsAppendOnly', effect=iam.Effect.DENY, principals=[iam.AnyPrincipal()],
            actions=['dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:BatchWriteItem',
                     'dynamodb:PartiQLUpdate', 'dynamodb:PartiQLDelete'],
            resources=['*'])])
        audit = dynamodb.TableV2(
            self, 'AuditTable', partition_key=attribute('pk'), sort_key=attribute('sk'), billing=dynamodb.Billing.on_demand(),
            encryption=encryption, time_to_live_attribute='ttl', deletion_protection=True, resource_policy=audit_policy,
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True),
            removal_policy=RemovalPolicy.RETAIN,
            global_secondary_indexes=[
                dynamodb.GlobalSecondaryIndexPropsV2(index_name='ByActor', partition_key=attribute('actor'),
                                                     sort_key=attribute('time'),
                                                     projection_type=dynamodb.ProjectionType.ALL),
                dynamodb.GlobalSecondaryIndexPropsV2(index_name='BySession', partition_key=attribute('mcp_session_id'),
                                                     sort_key=attribute('time'),
                                                     projection_type=dynamodb.ProjectionType.ALL)])
        self.audit_table, self.sessions_table, self.settings_table = audit, sessions, settings_table

        # ---- buckets and secrets ----
        exports = s3.Bucket(
            self, 'Exports', block_public_access=s3.BlockPublicAccess.BLOCK_ALL, encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True, object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            removal_policy=RemovalPolicy.DESTROY, auto_delete_objects=False,
            lifecycle_rules=[s3.LifecycleRule(id='exports-1-day', prefix='exports/', expiration=Duration.days(1),
                                              abort_incomplete_multipart_upload_after=Duration.days(1))])
        sp_key = secretsmanager.Secret(
            self, 'SpKey', secret_name='service-screener-monitor/portal/sp-key',
            generate_secret_string=secretsmanager.SecretStringGenerator(password_length=64, exclude_punctuation=True))

        # ---- task role (design 3.2 table) ----
        role = iam.Role(self, 'TaskRole', role_name=TASK_ROLE_NAME, assumed_by=iam.ServicePrincipal(
            'ecs-tasks.amazonaws.com', conditions={'StringEquals': {'aws:SourceAccount': self.account}}))
        table_arn = lambda name: arn('dynamodb', 'table/' + name)  # noqa: E731

        def allow(actions, resources):
            role.add_to_policy(iam.PolicyStatement(actions=actions, resources=resources))

        for name, actions in ((config.plans_table, ['GetItem', 'Query', 'PutItem', 'UpdateItem', 'DeleteItem']),
                              (config.exceptions_table, ['GetItem', 'Query', 'PutItem', 'UpdateItem'])):
            allow(['dynamodb:' + a for a in actions], [table_arn(name), table_arn(name) + '/index/*'])
        allow(['dynamodb:GetItem', 'dynamodb:BatchGetItem', 'dynamodb:Query', 'dynamodb:Scan'],
              [table_arn(n) + suffix for n in (config.runs_table, config.findings_table, config.trend_table)
               for suffix in ('', '/index/*')] + [table_arn(config.plans_table), table_arn(config.exceptions_table)])
        allow(['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:Query'],
              [sessions.table_arn, settings_table.table_arn])
        allow(['dynamodb:PutItem', 'dynamodb:Query'], [audit.table_arn, audit.table_arn + '/index/*'])
        allow(['dynamodb:Query'], [audit.table_arn + '/index/*'])
        allow(['s3:GetObject'], ['arn:{}:s3:::{}/runs/*'.format(partition, config.bucket)])
        allow(['s3:PutObject', 's3:GetObject'], [exports.arn_for_objects('exports/*')])
        allow(['secretsmanager:CreateSecret', 'secretsmanager:PutSecretValue', 'secretsmanager:DescribeSecret',
               'secretsmanager:DeleteSecret', 'secretsmanager:RestoreSecret'],
              [arn('secretsmanager', 'secret:' + WEBHOOK_PREFIX + '*')])
        allow(['secretsmanager:ListSecrets'], ['*'])
        allow(['secretsmanager:GetSecretValue'], [config.idp_metadata_secret_arn + '*', sp_key.secret_arn])
        allow(['lambda:InvokeFunction'], [arn('lambda', 'function:' + config.dispatcher_function),
                                          arn('lambda', 'function:' + config.alert_function)])
        allow(['scheduler:GetSchedule'], [arn('scheduler', 'schedule/{}/*'.format(SCHEDULE_GROUP))])
        queue = QUEUE_URL.fullmatch(config.plan_sync_dlq_url)
        allow(['sqs:ReceiveMessage', 'sqs:GetQueueAttributes'],
              ['arn:{}:sqs:{}:{}:{}'.format(partition, queue.group(1), queue.group(2), queue.group(3))])
        store = config.identity_store_id
        allow(['identitystore:GetUserId', 'identitystore:ListGroupMembershipsForMember', 'identitystore:DescribeGroup'],
              ['arn:{}:identitystore::*:identitystore/{}'.format(partition, store),
               'arn:{}:identitystore:::user/*'.format(partition), 'arn:{}:identitystore:::group/*'.format(partition),
               'arn:{}:identitystore:::membership/*'.format(partition)])
        if key:
            allow(['kms:Decrypt', 'kms:GenerateDataKey', 'kms:DescribeKey'], [config.kms_key_arn])
        self.task_role = role

        # ---- ECS service and ALB ----
        cluster = ecs.Cluster(self, 'Cluster', vpc=vpc)
        log_group = logs.LogGroup(self, 'PortalLogs', retention=logs.RetentionDays.ONE_YEAR,
                                  removal_policy=RemovalPolicy.RETAIN)
        task_definition = ecs.FargateTaskDefinition(self, 'TaskDefinition', cpu=512, memory_limit_mib=1024,
                                                    task_role=role)
        image_match = re.fullmatch(r'^(\d{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?/([a-z0-9._/-]+)@sha256:[0-9a-f]{64}$',
                                   config.image)
        repository = ecr.Repository.from_repository_arn(
            self, 'ImageRepo', 'arn:{}:ecr:{}:{}:repository/{}'.format(partition, image_match.group(2), image_match.group(1),
                                                                      image_match.group(3)))
        env = {
            'PORTAL_DOMAIN_NAME': config.domain_name, 'PORTAL_PORT': '8080', 'STATIC_DIR': '/app/static',
            'IDENTITY_STORE_ID': store, 'IDENTITY_STORE_REGION': config.identity_store_region,
            'IDP_METADATA_SECRET_ARN': config.idp_metadata_secret_arn, 'SP_KEY_SECRET_ARN': sp_key.secret_arn,
            'CURSOR_KEY_SECRET_ARN': sp_key.secret_arn,
            'SESSIONS_TABLE': sessions.table_name, 'AUDIT_TABLE': audit.table_name, 'SETTINGS_TABLE': settings_table.table_name,
            'PLANS_TABLE': config.plans_table, 'RUNS_TABLE': config.runs_table, 'FINDINGS_TABLE': config.findings_table,
            'TREND_TABLE': config.trend_table, 'EXCEPTIONS_TABLE': config.exceptions_table, 'BUCKET': config.bucket,
            'EXPORT_BUCKET': exports.bucket_name, 'PARTITION': partition, 'ACCOUNT_ID': self.account,
            'DISPATCHER_FUNCTION': config.dispatcher_function, 'ALERT_FUNCTION': config.alert_function,
            'PLAN_SYNC_DLQ_URL': config.plan_sync_dlq_url, 'SCHEDULE_GROUP': SCHEDULE_GROUP,
            'SESSION_IDLE_MINUTES': str(config.idle_timeout_minutes),
            'SESSION_ABSOLUTE_MINUTES': str(config.absolute_timeout_minutes),
            'ROLE_MAPPING_OVERRIDE': 'true' if config.role_mapping_override else 'false',
            'VIEWER_GROUP_IDS': config.group_ids.get('viewer', ''), 'OPERATOR_GROUP_IDS': config.group_ids.get('operator', ''),
            'APPROVER_GROUP_IDS': config.group_ids.get('approver', ''), 'ADMIN_GROUP_IDS': config.group_ids.get('admin', ''),
            'WEBHOOK_SECRET_PREFIX': WEBHOOK_PREFIX, 'ALLOWED_EMAIL_DOMAINS': ','.join(config.allowed_email_domains),
            'ORGANIZATION_ID': config.organization_id, 'MCP_AUDIT_ENABLED': 'true' if config.mcp_trail_bucket else 'false',
            'IDC_ACCESS_PORTAL_URL': config.access_portal_url, 'KMS_KEY_ARN': config.kms_key_arn or '',
        }
        task_definition.add_container('portal', image=ecs.ContainerImage.from_registry(config.image), environment=env,
                                      logging=ecs.LogDrivers.aws_logs(stream_prefix='portal', log_group=log_group),
                                      port_mappings=[ecs.PortMapping(container_port=8080)],
                                      readonly_root_filesystem=False)
        repository.grant_pull(task_definition.obtain_execution_role())
        service = ecs.FargateService(
            self, 'Service', cluster=cluster, task_definition=task_definition, desired_count=config.desired_count,
            min_healthy_percent=100, max_healthy_percent=200, security_groups=[task_sg], vpc_subnets=selection,
            assign_public_ip=config.public_tasks, circuit_breaker=ecs.DeploymentCircuitBreaker(rollback=True),
            health_check_grace_period=Duration.seconds(60))
        alb = elbv2.ApplicationLoadBalancer(self, 'Alb', vpc=vpc, internet_facing=config.internet_facing,
                                            security_group=alb_sg, vpc_subnets=selection,
                                            drop_invalid_header_fields=True)
        if config.enable_alb_access_logs:
            logs_bucket = s3.Bucket(self, 'AlbLogs', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                                    encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True,
                                    removal_policy=RemovalPolicy.RETAIN,
                                    lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))])
            alb.log_access_logs(logs_bucket)
        target_group = elbv2.ApplicationTargetGroup(
            self, 'Targets', vpc=vpc, port=8080, protocol=elbv2.ApplicationProtocol.HTTP,
            target_type=elbv2.TargetType.IP, targets=[service],
            health_check=elbv2.HealthCheck(path='/healthz', healthy_http_codes='200', interval=Duration.seconds(30)),
            deregistration_delay=Duration.seconds(30))
        if config.listeners_enabled:
            alb.add_listener('Https', port=443, protocol=elbv2.ApplicationProtocol.HTTPS,
                             certificates=[elbv2.ListenerCertificate.from_arn(config.certificate_arn)],
                             ssl_policy=elbv2.SslPolicy.RECOMMENDED_TLS, default_target_groups=[target_group], open=False)
            if config.allow_http:
                alb.add_listener('Http', port=80, protocol=elbv2.ApplicationProtocol.HTTP,
                                 default_target_groups=[target_group], open=False)

        # ---- audit Lambdas (design 7.1, 7.2) ----
        def function(name, directory, extra_env=None):
            return lambda_.Function(
                self, name, runtime=lambda_.Runtime.PYTHON_3_12, handler='handler.handler',
                code=lambda_.Code.from_asset(os.path.join(code_dir, directory)), timeout=Duration.minutes(5),
                memory_size=256, environment=dict({'AUDIT_TABLE': audit.table_name}, **(extra_env or {})),
                log_group=logs.LogGroup(self, name + 'Logs', retention=logs.RetentionDays.ONE_YEAR,
                                        removal_policy=RemovalPolicy.RETAIN))

        reconcile = function('AuditReconcile', 'audit_reconcile')
        ingest = function('AuditIngest', 'audit_ingest')
        for fn in (reconcile, ingest):
            fn.add_to_role_policy(iam.PolicyStatement(actions=['dynamodb:PutItem', 'dynamodb:Query'],
                                                      resources=[audit.table_arn]))
            if key:
                fn.add_to_role_policy(iam.PolicyStatement(actions=['kms:Decrypt', 'kms:GenerateDataKey', 'kms:DescribeKey'],
                                                          resources=[config.kms_key_arn]))
        events.Rule(self, 'ReconcileHourly', schedule=events.Schedule.rate(Duration.hours(1)),
                    targets=[targets.LambdaFunction(reconcile)])
        if config.mcp_trail_bucket:
            trail = s3.Bucket.from_bucket_name(self, 'TrailBucket', config.mcp_trail_bucket)
            ingest.add_to_role_policy(iam.PolicyStatement(actions=['s3:GetObject'], resources=[trail.arn_for_objects('*')]))
            trail.add_event_notification(s3.EventType.OBJECT_CREATED, s3n.LambdaDestination(ingest),
                                         s3.NotificationKeyFilter(suffix='.json.gz'))
        if config.mcp_runtime_log_group:
            logs.SubscriptionFilter(self, 'RuntimeLogs', log_group=logs.LogGroup.from_log_group_name(
                self, 'RuntimeLogGroup', config.mcp_runtime_log_group),
                destination=log_destinations.LambdaDestination(ingest), filter_pattern=logs.FilterPattern.all_events())

        # ---- outputs ----
        base = 'https://' + config.domain_name
        for name, value in (('PortalAlbDnsName', alb.load_balancer_dns_name), ('PortalTaskRoleArn', role.role_arn),
                            ('PortalAcsUrl', base + '/saml/acs'), ('PortalEntityId', base + '/saml/metadata'),
                            ('PortalStartUrl', base + '/saml/login'), ('PortalExportBucket', exports.bucket_name),
                            ('PortalHttpUrl', 'http://' + config.domain_name if config.allow_http else '')):
            CfnOutput(self, name, value=value)

    def _endpoints(self, vpc, selection, task_sg, config, china):
        endpoint_sg = ec2.SecurityGroup(self, 'EndpointSg', vpc=vpc, allow_all_outbound=False,
                                        description='Portal VPC endpoints: HTTPS from the portal tasks only')
        endpoint_sg.add_ingress_rule(task_sg, ec2.Port.tcp(443), 'portal tasks')
        for name, service in (('S3', 's3'), ('Dynamodb', 'dynamodb')):
            if service not in (config.gateway_endpoint_services or ['s3', 'dynamodb']):
                continue
            ec2.CfnVPCEndpoint(self, name + 'GatewayEndpoint', vpc_id=config.vpc_id, vpc_endpoint_type='Gateway',
                               service_name='com.amazonaws.{}.{}'.format(self.region, service),
                               route_table_ids=config.route_table_ids)
        services = config.vpc_endpoint_services or list(ALWAYS)
        if not config.vpc_endpoint_services:
            if config.kms_key_arn:
                services.append('kms')
            if config.identity_store_region == self.region:
                services.append('identitystore')
        for service in services:
            prefix = 'cn.com.amazonaws' if china and service in CN_PREFIX_SERVICES else 'com.amazonaws'
            ec2.InterfaceVpcEndpoint(
                self, 'Endpoint' + service.title().replace('.', ''), vpc=vpc, subnets=selection,
                service=ec2.InterfaceVpcEndpointAwsService(service, prefix=prefix, port=443),
                security_groups=[endpoint_sg], private_dns_enabled=True, open=False)
