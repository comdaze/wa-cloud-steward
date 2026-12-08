"""Portal CDK stack (phase 3 design 10.1 "CDK"): both partitions synthesize; key security properties hold."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

INFRA = Path(__file__).resolve().parents[1] / 'src' / 'infra'
DIGEST = 'b' * 64

os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE', 'disabled')
os.environ.setdefault('JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION', '1')
pytest.importorskip('aws_cdk')
sys.path.insert(0, str(INFRA))


def env_for(region, partition, **extra):
    domain = 'amazonaws.com.cn' if partition == 'aws-cn' else 'amazonaws.com'
    values = {
        'PORTAL_VPC_ID': 'vpc-0123456789abcdef0', 'PORTAL_SUBNET_IDS': 'subnet-0aaaaaaaa,subnet-0bbbbbbbb',
        'PORTAL_SUBNET_AZS': region + 'a,' + region + 'b', 'PORTAL_ALLOWED_CIDRS': '10.0.0.0/8,192.168.0.0/16',
        'PORTAL_DOMAIN_NAME': 'portal.example.test',
        'PORTAL_CERTIFICATE_ARN': 'arn:{}:acm:{}:123456789012:certificate/1234abcd-12ab-34cd-56ef-1234567890ab'.format(
            partition, region),
        'IDENTITY_STORE_ID': 'd-1234567890', 'IDENTITY_STORE_REGION': 'cn-north-1',
        'IDP_METADATA_SECRET_ARN': 'arn:{}:secretsmanager:{}:123456789012:secret:idp-metadata-AbCdEf'.format(partition, region),
        'PORTAL_IMAGE': '123456789012.dkr.ecr.{}.{}/service-screener-portal@sha256:{}'.format(region, domain, DIGEST),
        'BUCKET_NAME': 'monitor-bucket', 'PLANS_TABLE_NAME': 'plans', 'RUNS_TABLE_NAME': 'runs',
        'FINDINGS_TABLE_NAME': 'findings', 'TREND_TABLE_NAME': 'trend', 'EXCEPTIONS_TABLE_NAME': 'exceptions',
        'DISPATCHER_FUNCTION_NAME': 'dispatcher', 'ALERT_FUNCTION_NAME': 'alert',
        'PLAN_SYNC_DLQ_URL': 'https://sqs.{}.{}/123456789012/plan-sync-dlq'.format(region, domain),
        'ADMIN_GROUP_IDS': 'g-admin', 'MCP_TRAIL_BUCKET': 'mcp-trail-bucket', 'MCP_RUNTIME_LOG_GROUP': '/mcp/runtime',
        'ALLOWED_EMAIL_DOMAINS': 'example.com',
    }
    values.update(extra)
    return values


def synth(region, partition, tmp_path, **extra):
    import aws_cdk as cdk
    from aws_cdk.assertions import Template
    from monitoring.portal_stack import MonitoringPortalStack, PortalConfig, stage_portal_lambda_code

    config = PortalConfig.from_env(env_for(region, partition, **extra))
    context = json.loads((INFRA / 'cdk.json').read_text())['context']
    app = cdk.App(outdir=str(tmp_path / 'out'), context=context)
    stack = MonitoringPortalStack(app, 'Portal', config=config, code_dir=stage_portal_lambda_code(str(tmp_path / 'code')),
                                  env=cdk.Environment(account='123456789012', region=region))
    return Template.from_stack(stack)


@pytest.fixture(scope='module')
def china(tmp_path_factory):
    return synth('cn-north-1', 'aws-cn', tmp_path_factory.mktemp('cn'))


@pytest.fixture(scope='module')
def global_(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('global'))


@pytest.fixture(scope='module')
def china_endpoints(tmp_path_factory):
    return synth('cn-north-1', 'aws-cn', tmp_path_factory.mktemp('cne'), CREATE_VPC_ENDPOINTS='true',
                 PORTAL_ROUTE_TABLE_IDS='rtb-0123456789abcdef0', KMS_KEY_ARN='arn:aws-cn:kms:cn-north-1:123456789012:key/'
                 '1234abcd-12ab-34cd-56ef-1234567890ab')


@pytest.fixture(scope='module')
def global_endpoints(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('gle'), CREATE_VPC_ENDPOINTS='true',
                 PORTAL_ROUTE_TABLE_IDS='rtb-0123456789abcdef0', IDENTITY_STORE_REGION='us-east-1')


@pytest.fixture(scope='module')
def global_http(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('http'), PORTAL_ALLOW_HTTP='true',
                 PORTAL_PUBLIC_TASKS='true', CREATE_VPC_ENDPOINTS='true',
                 PORTAL_VPC_ENDPOINT_SERVICES='logs,sqs', PORTAL_GATEWAY_ENDPOINT_SERVICES='dynamodb',
                 PORTAL_ROUTE_TABLE_IDS='rtb-0123456789abcdef0')


@pytest.fixture(scope='module')
def global_public_alb(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('publicalb'), PORTAL_INTERNET_FACING='true')


@pytest.fixture(scope='module')
def global_no_listeners(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('nolisteners'),
                 PORTAL_LISTENERS_ENABLED='false')


@pytest.fixture(scope='module')
def global_stable_sg(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('stablesg'),
                 PORTAL_TASK_SECURITY_GROUP_ID='sg-0123456789abcdef0')


def policies(template):
    return [r['Properties']['PolicyDocument'] for r in template.find_resources('AWS::IAM::Policy').values()]


def statements(template, role_logical_prefix='TaskRole'):
    out = []
    for resource in template.find_resources('AWS::IAM::Policy').values():
        if any(role_logical_prefix in str(ref) for ref in resource['Properties'].get('Roles', [])):
            out.extend(resource['Properties']['PolicyDocument']['Statement'])
    return out


def actions(statement):
    value = statement['Action']
    return [value] if isinstance(value, str) else value


def flat(value):
    return json.dumps(value, sort_keys=True)


def test_both_partitions_synthesize(china, global_):
    for template in (china, global_):
        template.resource_count_is('AWS::ECS::Service', 1)
        template.resource_count_is('AWS::ElasticLoadBalancingV2::LoadBalancer', 1)
        template.resource_count_is('AWS::DynamoDB::GlobalTable', 3)
    assert 'arn:aws-cn' in flat(china.to_json()) and 'arn:aws-cn' not in flat(global_.to_json())


def test_alb_is_internal_https_only_with_no_open_ingress(china):
    alb = next(iter(china.find_resources('AWS::ElasticLoadBalancingV2::LoadBalancer').values()))['Properties']
    assert alb['Scheme'] == 'internal'
    listeners = china.find_resources('AWS::ElasticLoadBalancingV2::Listener')
    assert {l['Properties']['Port'] for l in listeners.values()} == {443}
    assert all(l['Properties']['Protocol'] == 'HTTPS' for l in listeners.values())
    for group in china.find_resources('AWS::EC2::SecurityGroup').values():
        assert '0.0.0.0/0' not in flat(group['Properties'].get('SecurityGroupIngress', []))
    for ingress in china.find_resources('AWS::EC2::SecurityGroupIngress').values():
        assert 'CidrIp' not in ingress['Properties'] or ingress['Properties']['CidrIp'] != '0.0.0.0/0'
    cidrs = {g for r in china.find_resources('AWS::EC2::SecurityGroup').values()
             for g in [i.get('CidrIp') for i in r['Properties'].get('SecurityGroupIngress', [])] if g}
    assert cidrs == {'10.0.0.0/8', '192.168.0.0/16'}


def test_service_rollout_and_health_check(china):
    service = next(iter(china.find_resources('AWS::ECS::Service').values()))['Properties']
    assert service['DeploymentConfiguration']['MinimumHealthyPercent'] == 100
    assert service['DeploymentConfiguration']['MaximumPercent'] == 200
    assert service['NetworkConfiguration']['AwsvpcConfiguration']['AssignPublicIp'] == 'DISABLED'
    target = next(iter(china.find_resources('AWS::ElasticLoadBalancingV2::TargetGroup').values()))['Properties']
    assert target['HealthCheckPath'] == '/healthz' and target['Port'] == 8080


def test_task_role_name_and_least_privilege(china):
    roles = china.find_resources('AWS::IAM::Role', {'Properties': {'RoleName': 'ServiceScreenerPortalTask'}})
    assert len(roles) == 1
    statements_ = statements(china)
    text = flat(statements_)
    webhook = [s for s in statements_ if 'service-screener-monitor/webhook' in flat(s.get('Resource'))]
    assert webhook and all('GetSecretValue' not in flat(actions(s)) for s in webhook)
    assert 'secretsmanager:GetSecretValue' in text  # only the IdP metadata and the SP key
    for s in statements_:
        if 'GetSecretValue' in flat(actions(s)):
            assert 'webhook' not in flat(s['Resource'])
    # Exceptions: no delete.  Audit: Put and Query only.
    for s in statements_:
        resources = flat(s['Resource'])
        if '/table/exceptions' in resources:
            assert 'DeleteItem' not in flat(actions(s))
        if 'AuditTable' in resources:
            assert set(actions(s)) <= {'dynamodb:PutItem', 'dynamodb:Query'}
    assert 'dynamodb:UpdateItem' in text  # sessions, settings and plans keep it, never the audit table


def test_audit_table_is_append_only_and_protected(china):
    tables = china.find_resources('AWS::DynamoDB::GlobalTable')
    audit = next(t['Properties'] for t in tables.values() if any(
        i['IndexName'] == 'ByActor' for i in t['Properties'].get('GlobalSecondaryIndexes', [])))
    assert {i['IndexName'] for i in audit['GlobalSecondaryIndexes']} == {'ByActor', 'BySession'}
    assert audit['Replicas'][0]['DeletionProtectionEnabled'] is True
    assert audit['Replicas'][0]['PointInTimeRecoverySpecification']['PointInTimeRecoveryEnabled'] is True
    assert audit['TimeToLiveSpecification']['AttributeName'] == 'ttl'
    deny = audit['Replicas'][0]['ResourcePolicy']['PolicyDocument']['Statement'][0]
    assert deny['Effect'] == 'Deny' and 'dynamodb:UpdateItem' in deny['Action'] and 'dynamodb:DeleteItem' in deny['Action']


def test_container_environment_matches_the_contract(china):
    container = next(iter(china.find_resources('AWS::ECS::TaskDefinition').values()))['Properties']['ContainerDefinitions'][0]
    names = {e['Name'] for e in container['Environment']}
    contract = Path(__file__).resolve().parents[1] / 'portal' / 'CONTRACT.md'
    required = {'PORTAL_DOMAIN_NAME', 'IDENTITY_STORE_ID', 'IDENTITY_STORE_REGION', 'IDP_METADATA_SECRET_ARN',
                'SP_KEY_SECRET_ARN', 'SESSIONS_TABLE', 'AUDIT_TABLE', 'SETTINGS_TABLE', 'PLANS_TABLE', 'RUNS_TABLE',
                'FINDINGS_TABLE', 'TREND_TABLE', 'EXCEPTIONS_TABLE', 'BUCKET', 'EXPORT_BUCKET', 'DISPATCHER_FUNCTION',
                'ALERT_FUNCTION', 'PLAN_SYNC_DLQ_URL', 'SCHEDULE_GROUP', 'SESSION_IDLE_MINUTES', 'SESSION_ABSOLUTE_MINUTES',
                'ROLE_MAPPING_OVERRIDE', 'ADMIN_GROUP_IDS', 'MCP_AUDIT_ENABLED', 'PARTITION', 'WEBHOOK_SECRET_PREFIX'}
    assert required <= names
    text = contract.read_text()
    assert all(name in text for name in required)


def test_audit_lambdas_and_trail_wiring(china):
    china.resource_count_is('AWS::Events::Rule', 1)
    functions = china.find_resources('AWS::Lambda::Function')
    handlers = {f['Properties'].get('Handler') for f in functions.values()}
    assert 'handler.handler' in handlers
    text = flat(china.to_json())
    assert 'mcp-trail-bucket' in text and '/mcp/runtime' in text


def test_china_endpoints_use_the_cn_prefix_where_required(china_endpoints, global_endpoints):
    endpoints = china_endpoints.find_resources('AWS::EC2::VPCEndpoint')
    names = flat([e['Properties']['ServiceName'] for e in endpoints.values()])
    assert 'cn.com.amazonaws' in names and '.lambda' in names and '.identitystore' in names and '.kms' in names
    for logical, endpoint in endpoints.items():
        service = flat(endpoint['Properties']['ServiceName'])
        if service.endswith('.logs"') or '.logs' in service.split('"')[-2:][0] or 'secretsmanager' in service:
            assert 'cn.com.amazonaws' not in service, service
    assert 'cn.com.amazonaws' not in flat([e['Properties']['ServiceName']
                                            for e in global_endpoints.find_resources('AWS::EC2::VPCEndpoint').values()])


def test_endpoint_security_group_only_admits_the_task_sg(china_endpoints):
    groups = china_endpoints.find_resources('AWS::EC2::SecurityGroup')
    endpoint_sg = next(g for g in groups.values() if 'VPC endpoints' in g['Properties']['GroupDescription'])
    assert 'CidrIp' not in flat(endpoint_sg['Properties'].get('SecurityGroupIngress', []))
    ingress = [i['Properties'] for i in china_endpoints.find_resources('AWS::EC2::SecurityGroupIngress').values()
               if i['Properties'].get('FromPort') == 443]
    assert ingress and all('SourceSecurityGroupId' in i for i in ingress)


def test_no_endpoints_unless_requested(china):
    assert china.find_resources('AWS::EC2::VPCEndpoint') == {}


def test_input_validation(tmp_path):
    from monitoring.portal_stack import PortalConfig
    with pytest.raises(ValueError, match='PORTAL_ALLOWED_CIDRS'):
        PortalConfig.from_env(env_for('cn-north-1', 'aws-cn', PORTAL_ALLOWED_CIDRS='0.0.0.0/0'))
    with pytest.raises(ValueError, match='digest'):
        PortalConfig.from_env(env_for('cn-north-1', 'aws-cn', PORTAL_IMAGE='x/y:latest'))
    with pytest.raises(ValueError, match='two private subnets'):
        PortalConfig.from_env(env_for('cn-north-1', 'aws-cn', PORTAL_SUBNET_IDS='subnet-0aaaaaaaa'))


@pytest.mark.parametrize('region,partition', [('cn-north-1', 'aws-cn'), ('us-east-1', 'aws')])
def test_app_portal_stage_synthesizes(tmp_path, region, partition):
    env = dict(os.environ, **env_for(region, partition), MONITORING_STAGE='portal', CDK_DEFAULT_ACCOUNT='123456789012',
               CDK_DEFAULT_REGION=region, CDK_OUTDIR=str(tmp_path / 'cdk.out'), JSII_RUNTIME_PACKAGE_CACHE='disabled')
    result = subprocess.run([sys.executable, 'app.py'], cwd=str(INFRA), env=env, capture_output=True, text=True, timeout=600)
    assert result.returncode == 0, result.stderr[-2000:]
    assert (tmp_path / 'cdk.out' / 'ServiceScreenerMonitoringPortal.template.json').exists()


def test_optional_http_listener(global_http):
    listeners = global_http.find_resources('AWS::ElasticLoadBalancingV2::Listener')
    assert sorted(listener['Properties']['Port'] for listener in listeners.values()) == [80, 443]
    groups = global_http.find_resources('AWS::EC2::SecurityGroup')
    ingress = json.dumps(groups)
    assert '"FromPort": 80' in ingress and '"FromPort": 443' in ingress
    service = next(iter(global_http.find_resources('AWS::ECS::Service').values()))
    network = service['Properties']['NetworkConfiguration']['AwsvpcConfiguration']
    assert network['AssignPublicIp'] == 'ENABLED'
    endpoints = global_http.find_resources('AWS::EC2::VPCEndpoint')
    assert len(endpoints) == 3  # logs, sqs (interface) and dynamodb (gateway)


def test_no_listeners_during_alb_replacement(global_no_listeners):
    assert not global_no_listeners.find_resources('AWS::ElasticLoadBalancingV2::Listener')


def test_public_alb(global_public_alb):
    alb = next(iter(global_public_alb.find_resources('AWS::ElasticLoadBalancingV2::LoadBalancer').values()))
    assert alb['Properties']['Scheme'] == 'internet-facing'


def test_reused_task_security_group(global_stable_sg):
    # Only the ALB security group is created; the task SG is imported.
    groups = global_stable_sg.find_resources('AWS::EC2::SecurityGroup')
    assert len(groups) == 1
    ingress = json.dumps(global_stable_sg.find_resources('AWS::EC2::SecurityGroupIngress'))
    assert 'sg-0123456789abcdef0' in ingress
