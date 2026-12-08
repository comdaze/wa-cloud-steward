"""Phase 2 (read-only MCP server): CDK for the Runtime and the findings GSI migration.

Three pieces, all deployed separately from the monitoring stack (which this phase does not edit):

* ``apply_gsi_step`` adds the Findings GSIs of design 3.2 to a ``MonitoringStack`` before synth.
  One deployment per step, DynamoDB allows one GSI change per update:
    MONITORING_GSI_STEP=1  -> ByCheck.                       Deploy, then run scripts/backfill_check_key.py.
    MONITORING_GSI_STEP=2  -> ByCheck + ByAccountV2.         Deploy; wait until the index is ACTIVE (2a).
    MONITORING_GSI_STEP=2 and MONITORING_ACCOUNT_INDEX_V2=true  -> the same, plus ACCOUNT_STATES_INDEX=ByAccountV2
                                                              on the Lambdas, so account_states() reads the new
                                                              index (2b, a separate deployment after 2a).
    MONITORING_GSI_STEP=3  -> the same indexes as step 2, and the old ByAccount index is removed (design 3.2 step 3).
                              Deploy only after no code reads ByAccount (2b is live).
* ``McpStack``: Runtime, execution role, resource policies, cursor secret, log group.
* ``McpAuditStack``: CloudTrail trail with an advanced selector for the Runtime (a separate stack, like the
  config audit trail: a selector rejected by an account must not roll back the Runtime).

Phase 1 names come from the environment (see ``McpConfig.from_env``).
"""

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

import jsii
from aws_cdk import (ArnFormat, CfnOutput, DefaultTokenResolver, Duration, Fn, Lazy, RemovalPolicy, Stack,
                     StringConcat, Tokenization)
from aws_cdk import IStableAnyProducer
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import custom_resources as cr
from constructs import Construct

MCP_STACK_NAME = 'ServiceScreenerMonitoringMcp'
MCP_AUDIT_STACK_NAME = 'ServiceScreenerMonitoringMcpAudit'
RUNTIME_NAME = 'service_screener_monitor_mcp'
EXECUTION_ROLE_NAME = 'ServiceScreenerMonitorMcpRuntime'
CURSOR_SECRET_NAME = 'service-screener-monitor/mcp/cursor-key'

BY_CHECK = 'ByCheck'
BY_ACCOUNT = 'ByAccount'
BY_ACCOUNT_V2 = 'ByAccountV2'
LOG_RETENTION_DAYS = (1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192,
                      2557, 2922, 3288, 3653)

INVOKER_PATTERN = re.compile(r'^arn:aws(-cn|-us-gov)?:iam::\d{12}:(role|user)/[A-Za-z0-9+=,.@_/*?-]*$')
TABLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_.-]{3,255}$')
BUCKET_PATTERN = re.compile(r'^[a-z0-9][a-z0-9.-]{2,62}$')
KEY_PATTERN = re.compile(r'^[A-Za-z0-9!_.*\'()/=+@-]{1,1024}$')
KMS_PATTERN = re.compile(r'^arn:aws(-cn|-us-gov)?:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$')

TABLE_ENV = (('PLANS_TABLE', 'plans'), ('RUNS_TABLE', 'runs'), ('FINDINGS_TABLE', 'findings'),
             ('TREND_TABLE', 'trend'), ('EXCEPTIONS_TABLE', 'exceptions'))


# ---- findings GSI migration (design 3.2) ----

def apply_gsi_step(stack, step):
    """Add the Findings GSIs of migration ``step`` (1, 2 or 3) to the monitoring stack's Findings table.

    Step 3 additionally drops ByAccount, which ``MonitoringStack`` defines unconditionally.
    """
    if step not in (0, 1, 2, 3):
        raise ValueError('MONITORING_GSI_STEP must be 1, 2 or 3')
    if step == 0:
        return
    table = stack.node.find_child('FindingsTable')
    string = dynamodb.AttributeType.STRING
    table.add_global_secondary_index(
        index_name=BY_CHECK, partition_key=dynamodb.Attribute(name='check_key', type=string),
        sort_key=dynamodb.Attribute(name='finding_id', type=string),
        projection_type=dynamodb.ProjectionType.INCLUDE,
        non_key_attributes=['account_id', 'region', 'status', 'severity', 'first_seen_at', 'last_seen_at',
                            'resolved_at', 'resource'])
    if step >= 2:
        table.add_global_secondary_index(
            index_name=BY_ACCOUNT_V2, partition_key=dynamodb.Attribute(name='account_id', type=string),
            sort_key=dynamodb.Attribute(name='finding_id', type=string),
            projection_type=dynamodb.ProjectionType.INCLUDE,
            non_key_attributes=['status', 'severity', 'service', 'region', 'check_id', 'resource',
                                'first_seen_at', 'last_seen_at', 'resolved_at'])
    if step == 3:
        _drop_index(stack, table, BY_ACCOUNT)


def _pascal(value):
    """L1 property structs resolve with camelCase keys; a raw override must use the CloudFormation names."""
    if isinstance(value, dict):
        return {key[:1].upper() + key[1:]: _pascal(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_pascal(item) for item in value]
    return value


@jsii.implements(IStableAnyProducer)
class _WithoutIndex:
    """Lazy value: a rendered L1 list (the table's indexes, or its replicas) minus one index."""

    def __init__(self, stack, value, index_name, replicas):
        self.stack, self.value, self.index_name, self.replicas = stack, value, index_name, replicas

    def produce(self, context=None):
        resolved = Tokenization.resolve(self.value, scope=self.stack, resolver=DefaultTokenResolver(StringConcat()))
        if not self.replicas:
            return [_pascal(index) for index in resolved if index['indexName'] != self.index_name]
        for replica in resolved:  # each replica lists its own per-index settings; the dropped index must go there too
            if 'globalSecondaryIndexes' in replica:
                replica['globalSecondaryIndexes'] = [index for index in replica['globalSecondaryIndexes']
                                                     if index['indexName'] != self.index_name]
        return _pascal(resolved)


def _drop_index(stack, table, index_name):
    """Remove ``index_name`` from the table's rendered GlobalSecondaryIndexes and Replicas (TableV2 has no remove)."""
    cfn = table.node.default_child
    cfn.add_property_override('GlobalSecondaryIndexes',
                              Lazy.any(_WithoutIndex(stack, cfn.global_secondary_indexes, index_name, False)))
    cfn.add_property_override('Replicas', Lazy.any(_WithoutIndex(stack, cfn.replicas, index_name, True)))


def use_account_index_v2(stack):
    """Step 2b: point account_states() of every monitoring Lambda at ByAccountV2."""
    for function in stack.functions.values():
        function.add_environment('ACCOUNT_STATES_INDEX', BY_ACCOUNT_V2)


# ---- configuration ----

def _csv(name):
    return [item.strip() for item in os.environ.get(name, '').split(',') if item.strip()]


@dataclass
class McpConfig:
    bucket: str
    tables: dict
    code_bucket: str
    code_key: str
    code_version_id: Optional[str] = None
    cursor_secret_name: str = CURSOR_SECRET_NAME
    invoker_arns: List[str] = field(default_factory=list)
    kms_key_arn: Optional[str] = None
    log_retention_days: int = 365
    create_audit_trail: bool = True
    install_latest_sdk: bool = False

    @classmethod
    def from_env(cls):
        errors = []
        bucket = os.environ.get('MCP_REPORT_BUCKET', '').strip()
        if not BUCKET_PATTERN.fullmatch(bucket):
            errors.append('MCP_REPORT_BUCKET must be the phase 1 report bucket name')
        tables = {}
        for env_name, key in TABLE_ENV:
            value = os.environ.get('MCP_' + env_name, '').strip()
            if not TABLE_NAME_PATTERN.fullmatch(value):
                errors.append('MCP_{} must be the phase 1 table name'.format(env_name))
            tables[key] = value
        code_bucket = os.environ.get('MCP_CODE_BUCKET', '').strip()
        code_key = os.environ.get('MCP_CODE_KEY', '').strip()
        if not BUCKET_PATTERN.fullmatch(code_bucket) or not KEY_PATTERN.fullmatch(code_key):
            errors.append('MCP_CODE_BUCKET and MCP_CODE_KEY must locate the zip built by mcp/build.py')
        invokers = _csv('MCP_INVOKER_ARNS')
        if not invokers or any(INVOKER_PATTERN.fullmatch(arn) is None for arn in invokers):
            errors.append('MCP_INVOKER_ARNS is required: comma-separated IAM role/user ARN patterns')
        cursor_secret_name = os.environ.get('MCP_CURSOR_SECRET_NAME', '').strip() or CURSOR_SECRET_NAME
        if not re.fullmatch(r'[A-Za-z0-9/_+=.@-]{1,512}', cursor_secret_name):
            errors.append('MCP_CURSOR_SECRET_NAME is not a valid Secrets Manager name')
        kms_arn = os.environ.get('KMS_KEY_ARN', '').strip() or None
        if kms_arn and not KMS_PATTERN.fullmatch(kms_arn):
            errors.append('KMS_KEY_ARN is not a KMS key ARN')
        try:
            retention = int(os.environ.get('MCP_LOG_RETENTION_DAYS', '365'))
        except ValueError:
            errors.append('MCP_LOG_RETENTION_DAYS must be an integer')
            retention = 365
        if errors:
            raise ValueError('; '.join(errors))
        return cls(
            bucket=bucket, tables=tables, code_bucket=code_bucket, code_key=code_key,
            code_version_id=os.environ.get('MCP_CODE_VERSION_ID', '').strip() or None, invoker_arns=invokers,
            kms_key_arn=kms_arn, log_retention_days=retention,
            cursor_secret_name=cursor_secret_name,
            create_audit_trail=os.environ.get('MCP_CREATE_AUDIT_TRAIL', 'true').lower() not in ('0', 'false', 'no'),
            install_latest_sdk=os.environ.get('MCP_INSTALL_LATEST_SDK', 'false').lower() in ('1', 'true', 'yes'))


# ---- the Runtime ----

class McpStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, config: McpConfig, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        partition = self.partition
        domain = 'amazonaws.com.cn' if partition == 'aws-cn' else 'amazonaws.com'
        retention_days = config.log_retention_days if config.log_retention_days in LOG_RETENTION_DAYS else 365
        key = kms.Key.from_key_arn(self, 'DataKey', config.kms_key_arn) if config.kms_key_arn else None

        def table_arn(name):
            return self.format_arn(service='dynamodb', resource='table', resource_name=name,
                                   arn_format=ArnFormat.SLASH_RESOURCE_NAME)

        arns = {name: table_arn(value) for name, value in config.tables.items()}
        bucket_arn = 'arn:{}:s3:::{}'.format(partition, config.bucket)

        # Cursor signing key (4.2): generated by Secrets Manager, never typed by a person.
        secret = secretsmanager.Secret(
            self, 'CursorKey', secret_name=config.cursor_secret_name, description='HMAC key for MCP paging cursors',
            generate_secret_string=secretsmanager.SecretStringGenerator(password_length=48,
                                                                        exclude_punctuation=True),
            encryption_key=key, removal_policy=RemovalPolicy.RETAIN)

        role = iam.Role(
            self, 'ExecutionRole', role_name=EXECUTION_ROLE_NAME,
            assumed_by=iam.ServicePrincipal('bedrock-agentcore.amazonaws.com', conditions={
                'StringEquals': {'aws:SourceAccount': self.account},
                'ArnLike': {'aws:SourceArn': 'arn:{}:bedrock-agentcore:{}:{}:*'.format(
                    partition, self.region, self.account)}}))

        # The log group is created here so retention applies. AgentCore writes to
        # /aws/bedrock-agentcore/runtimes/<runtime id>-DEFAULT.
        runtime = agentcore.CfnRuntime(
            self, 'Runtime', agent_runtime_name=RUNTIME_NAME, role_arn=role.role_arn,
            description='Service Screener monitoring: read-only MCP server (phase 2)',
            agent_runtime_artifact=agentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                code_configuration=agentcore.CfnRuntime.CodeConfigurationProperty(
                    code=agentcore.CfnRuntime.CodeProperty(s3=agentcore.CfnRuntime.S3LocationProperty(
                        bucket=config.code_bucket, prefix=config.code_key, version_id=config.code_version_id)),
                    entry_point=['server.py'], runtime='PYTHON_3_12')),
            network_configuration=agentcore.CfnRuntime.NetworkConfigurationProperty(network_mode='PUBLIC'),
            protocol_configuration='MCP',
            environment_variables={
                'PLANS_TABLE': config.tables['plans'], 'RUNS_TABLE': config.tables['runs'],
                'FINDINGS_TABLE': config.tables['findings'], 'TREND_TABLE': config.tables['trend'],
                'EXCEPTIONS_TABLE': config.tables['exceptions'], 'BUCKET': config.bucket,
                'PARTITION': partition, 'CURSOR_SECRET_NAME': config.cursor_secret_name,
                'AWS_DEFAULT_REGION': self.region})
        runtime.node.add_dependency(role)
        runtime_arn = runtime.attr_agent_runtime_arn
        endpoint_arn = Fn.join('', [runtime_arn, '/runtime-endpoint/DEFAULT'])

        # AgentCore creates /aws/bedrock-agentcore/runtimes/<runtime id>-DEFAULT itself, so a LogGroup
        # resource with the same name always fails with AlreadyExists. Set retention on that group instead.
        log_group_name = Fn.join('', ['/aws/bedrock-agentcore/runtimes/', runtime.attr_agent_runtime_id, '-DEFAULT'])
        retention_call = cr.AwsSdkCall(
            service='CloudWatchLogs', action='putRetentionPolicy',
            parameters={'logGroupName': log_group_name, 'retentionInDays': retention_days},
            physical_resource_id=cr.PhysicalResourceId.of('McpLogRetention'))
        log_retention = cr.AwsCustomResource(
            self, 'LogRetention', on_create=retention_call, on_update=retention_call,
            policy=cr.AwsCustomResourcePolicy.from_statements([iam.PolicyStatement(
                actions=['logs:PutRetentionPolicy'],
                resources=['arn:{}:logs:{}:{}:log-group:/aws/bedrock-agentcore/runtimes/*'.format(
                    partition, self.region, self.account)])]))
        log_retention.node.add_dependency(runtime)

        # ---- execution role (6.1): read only ----
        # A wildcard on the AgentCore prefix: the log group name contains the Runtime ID, so naming the group
        # here would make the role policy, the Runtime and the group depend on each other.
        logs_arn = 'arn:{}:logs:{}:{}:log-group:/aws/bedrock-agentcore/runtimes/*'.format(
            partition, self.region, self.account)
        statements = [
            iam.PolicyStatement(sid='ReadTables', actions=['dynamodb:GetItem', 'dynamodb:Query',
                                                           'dynamodb:BatchGetItem'],
                                resources=list(arns.values()) + [
                                    arns['findings'] + '/index/*', arns['runs'] + '/index/*']),
            iam.PolicyStatement(sid='ScanExceptions', actions=['dynamodb:Scan'], resources=[arns['exceptions']]),
            iam.PolicyStatement(sid='ReadReports', actions=['s3:GetObject'], resources=[
                bucket_arn + '/runs/*/accounts/*/summary-report.json',
                bucket_arn + '/runs/*/accounts/*/remediation-report.json',
                bucket_arn + '/runs/*/accounts/*/*.md', bucket_arn + '/runs/*/trend-summary.*']),
            iam.PolicyStatement(sid='ReadCursorKey', actions=['secretsmanager:GetSecretValue'],
                                resources=[secret.secret_arn]),
            iam.PolicyStatement(sid='WriteLogs', actions=[
                'logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents', 'logs:DescribeLogStreams'],
                                resources=[logs_arn, logs_arn + ':*']),
            # Boilerplate AgentCore asks of an execution role; verify against the official template (design 12).
            iam.PolicyStatement(sid='Telemetry', actions=['xray:PutTraceSegments', 'xray:PutTelemetryRecords',
                                                         'xray:GetSamplingRules', 'xray:GetSamplingTargets'],
                                resources=['*']),
            iam.PolicyStatement(sid='Metrics', actions=['cloudwatch:PutMetricData'], resources=['*'],
                                conditions={'StringEquals': {'cloudwatch:namespace': 'bedrock-agentcore'}}),
            iam.PolicyStatement(sid='ReadCodePackage', actions=['s3:GetObject', 's3:GetObjectVersion'],
                                resources=['arn:{}:s3:::{}/{}'.format(partition, config.code_bucket,
                                                                      config.code_key)]),
        ]
        if key:
            statements.append(iam.PolicyStatement(sid='DecryptData', actions=['kms:Decrypt'],
                                                  resources=[config.kms_key_arn]))
        for statement in statements:
            role.add_to_policy(statement)

        # ---- invoker authorization (6.2): Runtime and DEFAULT endpoint, via PutResourcePolicy (3.1) ----
        def resource_policy(name, resource_arn):
            document = {'Version': '2012-10-17', 'Statement': [{
                'Sid': 'AllowMonitoringInvokers', 'Effect': 'Allow',
                'Principal': {'AWS': 'arn:{}:iam::{}:root'.format(partition, self.account)},
                'Action': 'bedrock-agentcore:InvokeAgentRuntime', 'Resource': resource_arn,
                'Condition': {'ArnLike': {'aws:PrincipalArn': config.invoker_arns}}}]}
            resource = cr.AwsCustomResource(
                self, name, install_latest_aws_sdk=config.install_latest_sdk,
                on_create=cr.AwsSdkCall(
                    service='bedrock-agentcore-control', action='PutResourcePolicy',
                    parameters={'resourceArn': resource_arn, 'policy': self.to_json_string(document)},
                    physical_resource_id=cr.PhysicalResourceId.of(name)),
                on_update=cr.AwsSdkCall(
                    service='bedrock-agentcore-control', action='PutResourcePolicy',
                    parameters={'resourceArn': resource_arn, 'policy': self.to_json_string(document)},
                    physical_resource_id=cr.PhysicalResourceId.of(name)),
                on_delete=cr.AwsSdkCall(
                    service='bedrock-agentcore-control', action='DeleteResourcePolicy',
                    parameters={'resourceArn': resource_arn}),
                policy=cr.AwsCustomResourcePolicy.from_statements([iam.PolicyStatement(
                    actions=['bedrock-agentcore:PutResourcePolicy', 'bedrock-agentcore:DeleteResourcePolicy',
                             'bedrock-agentcore:GetResourcePolicy'],
                    resources=[runtime_arn, endpoint_arn])]))
            resource.node.add_dependency(runtime)
            return resource

        runtime_policy = resource_policy('RuntimePolicy', runtime_arn)
        endpoint_policy = resource_policy('EndpointPolicy', endpoint_arn)
        endpoint_policy.node.add_dependency(runtime_policy)  # one writer at a time

        self.runtime = runtime
        self.execution_role = role
        self.runtime_arn = runtime_arn
        for name, value in (
                ('RuntimeArn', runtime_arn), ('RuntimeId', runtime.attr_agent_runtime_id),
                ('ExecutionRoleArn', role.role_arn), ('CursorSecretArn', secret.secret_arn),
                ('InvokeUrlPrefix', 'https://bedrock-agentcore.{}.{}/runtimes/'.format(self.region, domain))):
            CfnOutput(self, 'Out' + name, value=value)
        CfnOutput(self, 'OutReportReaderNote', value=(
            'Add the ExecutionRoleArn to REPORT_READER_ARNS of the monitoring stack, or the bucket policy '
            'OnlyMonitoringRolesAndReaders denies the MCP server.'))


class McpAuditStack(Stack):
    """Trail for InvokeAgentRuntime data events on the MCP Runtime (7). Skip it when a trail already exists
    and add the same selector to that trail (``CreateMcpAuditTrail=false``)."""

    def __init__(self, scope: Construct, construct_id: str, runtime_arn: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        bucket = s3.Bucket(
            self, 'McpAuditLogs', block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True, versioned=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED, removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(365))])
        trail = cloudtrail.Trail(self, 'McpAuditTrail', bucket=bucket, is_multi_region_trail=False,
                                 include_global_service_events=False, enable_file_validation=True)
        cfn_trail = trail.node.default_child
        cfn_trail.add_property_deletion_override('EventSelectors')
        cfn_trail.add_property_override('AdvancedEventSelectors', [{
            'Name': 'MCP Runtime invocations',
            'FieldSelectors': [
                {'Field': 'eventCategory', 'Equals': ['Data']},
                {'Field': 'resources.type', 'Equals': ['AWS::BedrockAgentCore::Runtime']},
                {'Field': 'resources.ARN', 'StartsWith': [runtime_arn]},
            ]}])
        CfnOutput(self, 'McpAuditTrailBucket', value=bucket.bucket_name)


def build_mcp_stacks(app, env, config=None):
    """The MONITORING_STAGE=mcp stacks: the Runtime and, when enabled, its audit trail stack."""
    config = config or McpConfig.from_env()
    stack = McpStack(app, os.getenv('MCP_STACK_NAME', MCP_STACK_NAME), config=config, env=env)
    stacks = [stack]
    if config.create_audit_trail:
        stacks.append(McpAuditStack(app, MCP_AUDIT_STACK_NAME, runtime_arn=stack.runtime_arn, env=env))
    return stacks
