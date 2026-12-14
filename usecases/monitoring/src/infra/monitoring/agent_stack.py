"""Phase 4A/4B stack: the agent Runtime (VPC mode), its roles, signing keys, model-key secret and the validator Lambda.

Design 3.1, 5, 6.3, 8. Not included on purpose: the Step Functions pipeline, the remediation roles, the Dispatcher
``verify`` trigger and the Proposals/Conversations tables (4C is blocked on Q8; the portal owns the tables).

Inputs that other phases provide (assumed interfaces, see ``AgentConfig``):
* phase 2: the MCP Runtime ARN and invoke URL. The agent execution role created here must be listed in the MCP
  Runtime's resource policy (phase 2 stack); its ARN is a stack output.
* phase 3: the portal backend task role ARN. It gets ``kms:Sign`` on the token key, ``PutSecretValue`` on the model
  secret and ``InvokeAgentRuntime`` on this Runtime, all granted here through resource policies so that the phase 3
  stack is not edited.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from aws_cdk import Aws, CfnOutput, Duration, Stack, Token
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecr_assets as ecr_assets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_s3_assets as s3_assets
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import custom_resources as cr
from constructs import Construct

AGENT_STACK_NAME = 'ServiceScreenerMonitoringAgent'
RUNTIME_NAME = 'service_screener_monitor_agent'
SECRET_NAME = 'service-screener-monitor/agent/model-api-key'
DEFAULT_AUDIENCE = 'service-screener-monitor-agent'
ROLE_ARN = re.compile(r'^arn:aws(-cn)?:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+$')
SUBNET = re.compile(r'^subnet-[0-9a-f]{8,17}$')
VPC = re.compile(r'^vpc-[0-9a-f]{8,17}$')
RUNTIME_ARN = re.compile(r'^arn:aws(-cn)?:bedrock-agentcore:[a-z0-9-]+:\d{12}:runtime/[A-Za-z0-9_-]+$')
HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[4]
VALIDATOR_DIR = REPOSITORY / 'usecases' / 'monitoring' / 'remediation' / 'validator'


@dataclass
class AgentConfig:
    vpc_id: str
    subnet_ids: List[str]
    package_dir: str  # output of agent/build_package.sh (arm64 deps + modules + bundle + templates)
    mcp_runtime_arn: str
    mcp_runtime_url: str
    portal_task_role_arn: str
    audience: str = DEFAULT_AUDIENCE
    allowed_cidrs: List[str] = field(default_factory=list)  # ModelEndpointAllowedCidrs
    allowed_ports: List[int] = field(default_factory=lambda: [443])  # ModelEndpointAllowedPorts
    vpc_cidr: Optional[str] = None  # needed with allowed_cidrs: egress to VPC endpoints
    validator_dir: str = str(VALIDATOR_DIR)
    install_latest_sdk: bool = False  # AgentCore Runtime resource-policy call in aws-cn; as MCP_INSTALL_LATEST_SDK in phase 2

    def validate(self) -> None:
        errors = []
        if not VPC.match(self.vpc_id):
            errors.append('AGENT_VPC_ID must be a vpc-... id')
        if not self.subnet_ids or any(not SUBNET.match(s) for s in self.subnet_ids):
            errors.append('AGENT_SUBNET_IDS must list subnet ids (dedicated private subnets recommended)')
        if not RUNTIME_ARN.match(self.mcp_runtime_arn):
            errors.append('MCP_RUNTIME_ARN must be the phase 2 MCP Runtime ARN')
        if not self.mcp_runtime_url.startswith('https://'):
            errors.append('MCP_RUNTIME_URL must be https')
        if not ROLE_ARN.match(self.portal_task_role_arn):
            errors.append('PORTAL_TASK_ROLE_ARN must be the portal backend task role ARN (phase 3)')
        if self.allowed_cidrs and not self.vpc_cidr:
            errors.append('AGENT_VPC_CIDR is required when MODEL_ENDPOINT_ALLOWED_CIDRS is set')
        if not Path(self.package_dir).is_dir():
            errors.append('AGENT_PACKAGE_DIR does not exist (run agent/build_package.sh)')
        if errors:
            raise ValueError('; '.join(errors))

    @classmethod
    def from_env(cls, env) -> 'AgentConfig':
        def csv(name):
            return [v.strip() for v in env.get(name, '').split(',') if v.strip()]
        config = cls(
            vpc_id=env.get('AGENT_VPC_ID', ''), subnet_ids=csv('AGENT_SUBNET_IDS'),
            package_dir=env.get('AGENT_PACKAGE_DIR', ''), mcp_runtime_arn=env.get('MCP_RUNTIME_ARN', ''),
            mcp_runtime_url=env.get('MCP_RUNTIME_URL', ''), portal_task_role_arn=env.get('PORTAL_TASK_ROLE_ARN', ''),
            audience=env.get('AGENT_AUDIENCE', DEFAULT_AUDIENCE), allowed_cidrs=csv('MODEL_ENDPOINT_ALLOWED_CIDRS'),
            allowed_ports=[int(p) for p in csv('MODEL_ENDPOINT_ALLOWED_PORTS')] or [443],
            vpc_cidr=env.get('AGENT_VPC_CIDR') or None,
            install_latest_sdk=env.get('MCP_INSTALL_LATEST_SDK', 'false').lower() in ('1', 'true', 'yes'))
        config.validate()
        return config


def _is_china(region: str) -> bool:
    return not Token.is_unresolved(region) and region.startswith('cn-')


class MonitoringAgentStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, config: AgentConfig, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        portal = iam.ArnPrincipal(config.portal_task_role_arn)

        # --- KMS keys (design 3.1, 4.3): asymmetric, one for invocation tokens, one for documentation records ------
        self.agent_role = iam.Role(
            self, 'AgentExecutionRole', role_name='ServiceScreenerMonitorAgentRuntime',
            assumed_by=iam.PrincipalWithConditions(
                iam.ServicePrincipal('bedrock-agentcore.amazonaws.com'),
                {'StringEquals': {'aws:SourceAccount': Aws.ACCOUNT_ID},
                 'ArnLike': {'aws:SourceArn': 'arn:{}:bedrock-agentcore:{}:{}:*'.format(Aws.PARTITION, Aws.REGION, Aws.ACCOUNT_ID)}}))
        self.token_key = self._signing_key('TokenKey', 'Invocation token signing key (design 3.1)')
        self.token_key.add_to_resource_policy(iam.PolicyStatement(
            sid='PortalSigns', principals=[portal], actions=['kms:Sign'], resources=['*']))
        self.token_key.add_to_resource_policy(iam.PolicyStatement(
            sid='AgentReadsPublicKey', principals=[iam.ArnPrincipal(self.agent_role.role_arn)],
            actions=['kms:GetPublicKey'], resources=['*']))
        self.record_key = self._signing_key('RecordKey', 'Documentation tool-record signing key (design 4.3)')
        self.record_key.add_to_resource_policy(iam.PolicyStatement(
            sid='AgentSigns', principals=[iam.ArnPrincipal(self.agent_role.role_arn)], actions=['kms:Sign'], resources=['*']))
        self.record_key.add_to_resource_policy(iam.PolicyStatement(
            sid='PortalReadsPublicKey', principals=[portal], actions=['kms:GetPublicKey'], resources=['*']))

        # --- model API key secret (design 5.1): portal may put a value, only the agent role may read it -------------
        self.secret = secretsmanager.CfnSecret(
            self, 'ModelApiKey', name=SECRET_NAME, description='OpenAI-compatible endpoint API key (design 5.1)',
            secret_string='not-configured')
        secretsmanager.CfnResourcePolicy(
            self, 'ModelApiKeyPolicy', secret_id=self.secret.ref, resource_policy={
                'Version': '2012-10-17', 'Statement': [{
                    'Sid': 'PortalPutsOnly', 'Effect': 'Allow', 'Principal': {'AWS': config.portal_task_role_arn},
                    'Action': ['secretsmanager:PutSecretValue', 'secretsmanager:DescribeSecret'], 'Resource': '*'}]})

        # --- validator Lambda (design 6.3) ---------------------------------------------------------------------------
        self.validator = lambda_.DockerImageFunction(
            self, 'Validator', function_name='ServiceScreenerMonitorValidator', architecture=lambda_.Architecture.ARM_64,
            code=lambda_.DockerImageCode.from_image_asset(config.validator_dir, platform=ecr_assets.Platform.LINUX_ARM64),
            memory_size=1024, timeout=Duration.seconds(60), reserved_concurrent_executions=None,
            description='cfn-lint and cfn-guard for remediation proposals (design 6.3)')

        # --- network -------------------------------------------------------------------------------------------------
        vpc = ec2.Vpc.from_vpc_attributes(self, 'Vpc', vpc_id=config.vpc_id, availability_zones=['placeholder'])
        security_group = ec2.SecurityGroup(
            self, 'AgentSecurityGroup', vpc=vpc, allow_all_outbound=False,
            description='Agent Runtime egress: HTTPS to AWS services, documentation and the model endpoint')
        if config.allowed_cidrs:
            # internal mode: the model service is reachable only at the listed CIDRs; VPC endpoints through the VPC CIDR
            for cidr in [config.vpc_cidr] + config.allowed_cidrs:
                for port in sorted(set([443] + config.allowed_ports)):
                    security_group.add_egress_rule(ec2.Peer.ipv4(cidr), ec2.Port.tcp(port), 'model/VPC endpoints')
        else:
            # shortcut: a security group cannot tell public from VPC-internal addresses; net_guard.py enforces the
            # address rules in the Runtime (design 5.3). Use dedicated subnets, upgrade with a network firewall.
            for port in sorted(set([443] + config.allowed_ports)):
                security_group.add_egress_rule(ec2.Peer.any_ipv4(), ec2.Port.tcp(port), 'HTTPS egress')

        # --- Runtime -------------------------------------------------------------------------------------------------
        package = s3_assets.Asset(self, 'AgentPackage', path=config.package_dir)
        self._grant_agent_role(config, package)
        runtime = agentcore.CfnRuntime(
            self, 'AgentRuntime', agent_runtime_name=RUNTIME_NAME, role_arn=self.agent_role.role_arn,
            description='Service Screener monitoring agent (phase 4A/4B)',
            agent_runtime_artifact=agentcore.CfnRuntime.AgentRuntimeArtifactProperty(
                code_configuration=agentcore.CfnRuntime.CodeConfigurationProperty(
                    code=agentcore.CfnRuntime.CodeProperty(s3=agentcore.CfnRuntime.S3LocationProperty(
                        bucket=package.s3_bucket_name, prefix=package.s3_object_key)),
                    entry_point=['main.py'], runtime='PYTHON_3_12')),
            network_configuration=agentcore.CfnRuntime.NetworkConfigurationProperty(
                network_mode='VPC', network_mode_config=agentcore.CfnRuntime.VpcConfigProperty(
                    security_groups=[security_group.security_group_id], subnets=config.subnet_ids)),
            protocol_configuration='HTTP',
            environment_variables={
                'AGENT_AUDIENCE': config.audience, 'TOKEN_KEY_ID': self.token_key.key_arn,
                'RECORD_KEY_ID': self.record_key.key_arn, 'MCP_RUNTIME_URL': config.mcp_runtime_url,
                'MODEL_SECRET_ID': self.secret.ref, 'VALIDATOR_FUNCTION': self.validator.function_arn,
                'MODEL_ENDPOINT_ALLOWED_PORTS': ','.join(str(p) for p in config.allowed_ports),
                'MODEL_ENDPOINT_ALLOWED_CIDRS': ','.join(config.allowed_cidrs), 'BUNDLE_DIR': 'bundle'})
        runtime.node.add_dependency(self.agent_role)
        runtime_arns = [runtime.attr_agent_runtime_arn, runtime.attr_agent_runtime_arn + '/runtime-endpoint/*']
        invoke_policy = self.to_json_string({
            'Version': '2012-10-17', 'Statement': [{
                'Sid': 'OnlyPortalTaskRoleInvokes', 'Effect': 'Allow', 'Principal': {'AWS': config.portal_task_role_arn},
                'Action': 'bedrock-agentcore:InvokeAgentRuntime', 'Resource': runtime_arns}]})
        if _is_china(self.region):
            # AWS::BedrockAgentCore::ResourcePolicy is not available in the China regions (CDK 2.278, 2026-12-07), so
            # call PutResourcePolicy through an AwsCustomResource, as the phase 2 MCP stack does. Re-check when the
            # resource type reaches the China regions.
            put = cr.AwsSdkCall(
                service='bedrock-agentcore-control', action='PutResourcePolicy',
                parameters={'resourceArn': runtime.attr_agent_runtime_arn, 'policy': invoke_policy},
                physical_resource_id=cr.PhysicalResourceId.of('RuntimeInvokePolicy'))
            policy_call = cr.AwsCustomResource(
                self, 'RuntimeInvokePolicy', install_latest_aws_sdk=config.install_latest_sdk,
                on_create=put, on_update=put,
                on_delete=cr.AwsSdkCall(service='bedrock-agentcore-control', action='DeleteResourcePolicy',
                                        parameters={'resourceArn': runtime.attr_agent_runtime_arn}),
                policy=cr.AwsCustomResourcePolicy.from_statements([iam.PolicyStatement(
                    actions=['bedrock-agentcore:PutResourcePolicy', 'bedrock-agentcore:DeleteResourcePolicy',
                             'bedrock-agentcore:GetResourcePolicy'],
                    resources=[runtime.attr_agent_runtime_arn])]))
            policy_call.node.add_dependency(runtime)
        else:
            agentcore.CfnResourcePolicy(self, 'RuntimeInvokePolicy', resource_arn=runtime.attr_agent_runtime_arn,
                                        policy=invoke_policy)

        CfnOutput(self, 'AgentRuntimeArn', value=runtime.attr_agent_runtime_arn)
        CfnOutput(self, 'AgentExecutionRoleArn', value=self.agent_role.role_arn,
                  description='Add this role to the MCP Runtime resource policy (phase 2)')
        CfnOutput(self, 'InvocationTokenKeyArn', value=self.token_key.key_arn)
        CfnOutput(self, 'DocRecordKeyArn', value=self.record_key.key_arn)
        CfnOutput(self, 'ModelApiKeySecretArn', value=self.secret.ref)
        CfnOutput(self, 'ValidatorFunctionArn', value=self.validator.function_arn)
        CfnOutput(self, 'AgentAudience', value=config.audience)

    def _signing_key(self, construct_id: str, description: str) -> kms.CfnKey:
        # Key admin stays with the account root (IAM policies delegate); data-plane access is granted per principal above.
        key = kms.Key(self, construct_id, description=description, key_spec=kms.KeySpec.ECC_NIST_P256,
                      key_usage=kms.KeyUsage.SIGN_VERIFY, enable_key_rotation=False)  # asymmetric keys cannot rotate
        return key

    def _grant_agent_role(self, config: AgentConfig, package: s3_assets.Asset) -> None:
        """Least privilege (design 4.1, 8): no DynamoDB, no S3 beyond its own code package, no write to any
        monitoring resource."""
        role = self.agent_role
        partition = Aws.PARTITION
        account, region = Aws.ACCOUNT_ID, Aws.REGION
        role.add_to_policy(iam.PolicyStatement(
            sid='InvokeMcpRuntime', actions=['bedrock-agentcore:InvokeAgentRuntime'],
            resources=[config.mcp_runtime_arn, config.mcp_runtime_arn + '/runtime-endpoint/*']))
        role.add_to_policy(iam.PolicyStatement(
            sid='ReadModelKeyOnly', actions=['secretsmanager:GetSecretValue'], resources=[self.secret.ref]))
        role.add_to_policy(iam.PolicyStatement(
            sid='InvokeValidator', actions=['lambda:InvokeFunction'], resources=[self.validator.function_arn]))
        role.add_to_policy(iam.PolicyStatement(
            sid='Logs', actions=['logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents', 'logs:DescribeLogStreams'],
            resources=['arn:{}:logs:{}:{}:log-group:/aws/bedrock-agentcore/runtimes/*'.format(partition, region, account)]))
        role.add_to_policy(iam.PolicyStatement(
            sid='Metrics', actions=['cloudwatch:PutMetricData'], resources=['*'],
            conditions={'StringEquals': {'cloudwatch:namespace': 'bedrock-agentcore'}}))
        # The code package: s3:GetObject on this one object, no List*/GetBucket*. Do not use package.grant_read(role):
        # it grants s3:GetObject*, s3:GetBucket* and s3:List* on the whole CDK assets bucket. No s3:GetObjectVersion:
        # the Runtime's S3 location names no VersionId (the mcp_stack.py role has it because it pins one). AWS sources
        # disagree on which identity reads a direct-code package (checked 2026-12-11): the caller of
        # Create/UpdateAgentRuntime per runtime-code-deploy-common-issues.html and the AWS::BedrockAgentCore::Runtime
        # handler permissions, the execution role per runtime-get-started-code-deploy-python.html and the CDK
        # AgentCore L2 construct. Keep this until a deployment shows the role never reads the package (design 4.1,
        # section 10 item 1).
        # No kms:Decrypt: both bootstrap defaults (the AWS managed aws/s3 key, or the key --bootstrap-customer-key
        # creates) let principals of this account decrypt through S3. With --bootstrap-kms-key-id the customer's key
        # must let this role decrypt (key policy, or kms:Decrypt here if that key policy delegates to IAM).
        role.add_to_policy(iam.PolicyStatement(
            sid='ReadCodePackage', actions=['s3:GetObject'],
            resources=[package.bucket.arn_for_objects(package.s3_object_key)]))
        # kms:GetPublicKey / kms:Sign are granted by the key policies above (resource-based), not here.
