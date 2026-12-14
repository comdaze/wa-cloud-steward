"""Design 11.1 "CDK": both partitions synthesize; key security properties hold."""

import json
import os
import sys
from pathlib import Path

import pytest

INFRA = Path(__file__).resolve().parents[1] / 'src' / 'infra'
DIGEST = 'a' * 64

os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE', 'disabled')
os.environ.setdefault('JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION', '1')
pytest.importorskip('aws_cdk')
sys.path.insert(0, str(INFRA))


def synth(region, partition, tmp_path, **extra):
    import aws_cdk as cdk
    from aws_cdk.assertions import Template
    from monitoring.config import MonitoringConfig
    from monitoring.image_stack import MonitoringImageStack
    from monitoring.stack import MonitoringStack, stage_lambda_code

    domain = 'amazonaws.com.cn' if partition == 'aws-cn' else 'amazonaws.com'
    config = MonitoringConfig(
        organization_id='o-exampleorg1',
        config_writer_arns=['arn:{}:iam::123456789012:role/Admin'.format(partition)],
        allowed_email_domains=['example.com'], scanner_git_ref='0eeaf68',
        scanner_image='123456789012.dkr.ecr.{}.{}/service-screener-monitor@sha256:{}'.format(region, domain, DIGEST),
        report_reader_arns=['arn:{}:iam::123456789012:role/Admin'.format(partition)], **extra)
    context = json.loads((INFRA / 'cdk.json').read_text())['context']
    app = cdk.App(outdir=str(tmp_path / 'out'), context=context)
    env = cdk.Environment(account='123456789012', region=region)
    stack = MonitoringStack(app, 'ServiceScreenerMonitoring', config=config,
                            code_dir=stage_lambda_code(str(tmp_path / 'code')), env=env)
    image = MonitoringImageStack(app, 'ServiceScreenerMonitoringImage', env=env)
    return Template.from_stack(stack), Template.from_stack(image), tmp_path / 'code'


@pytest.fixture(scope='module')
def china(tmp_path_factory):
    return synth('cn-north-1', 'aws-cn', tmp_path_factory.mktemp('cn'))


@pytest.fixture(scope='module')
def global_(tmp_path_factory):
    return synth('us-east-1', 'aws', tmp_path_factory.mktemp('global'))


def _policies(template):
    return [r['Properties']['PolicyDocument'] for r in template.find_resources('AWS::IAM::Policy').values()]


def test_both_partitions_synthesize(china, global_):
    for template, image, _ in (china, global_):
        template.resource_count_is('AWS::Batch::JobDefinition', 1)
        template.resource_count_is('AWS::Lambda::EventSourceMapping', 2)
        image.resource_count_is('AWS::CodeBuild::Project', 2)
        image.resource_count_is('AWS::ECR::Repository', 2)
    text = json.dumps(china[0].to_json())
    assert 'arn:aws-cn:iam::*:role/ServiceScreenerRole' in text


def test_scan_task_role_has_no_read_access(china):
    template = china[0]
    roles = template.find_resources('AWS::IAM::Role', {'Properties': {'RoleName': 'ServiceScreenerMonitorScanTask'}})
    assert len(roles) == 1
    role = next(iter(roles.values()))
    assert 'ManagedPolicyArns' not in role['Properties']
    statement = role['Properties']['AssumeRolePolicyDocument']['Statement'][0]
    assert statement['Condition'] == {'StringEquals': {'aws:SourceAccount': '123456789012'}}
    text = json.dumps(_policies(template))
    assert 'ReadOnlyAccess' not in json.dumps(template.to_json()['Resources'])
    assert '"aws:ResourceOrgID": "o-exampleorg1"' in text
    assert 'cloudformation:' not in text


def test_job_definition_retries_only_infrastructure(china):
    job = next(iter(china[0].find_resources('AWS::Batch::JobDefinition').values()))['Properties']
    rules = job['RetryStrategy']['EvaluateOnExit']
    assert rules[-1] == {'OnReason': '*', 'Action': 'EXIT'} and job['RetryStrategy']['Attempts'] == 3
    assert job['Timeout']['AttemptDurationSeconds'] == 3 * 3600
    assert '@sha256:' in job['ContainerProperties']['Image']


def test_storage_is_private_and_expires(china):
    template = china[0]
    buckets = template.find_resources('AWS::S3::Bucket')
    for bucket in buckets.values():
        assert bucket['Properties']['PublicAccessBlockConfiguration']['BlockPublicPolicy'] is True
    runs = [b for b in buckets.values() if any(r.get('Id') == 'runs-31-days' for r in
                                               b['Properties'].get('LifecycleConfiguration', {}).get('Rules', []))]
    assert len(runs) == 1 and runs[0]['Properties']['VersioningConfiguration']['Status'] == 'Enabled'
    for table in template.find_resources('AWS::DynamoDB::GlobalTable').values():
        replica = table['Properties']['Replicas'][0]
        assert replica['PointInTimeRecoverySpecification']['PointInTimeRecoveryEnabled'] is True
    policies = json.dumps(template.find_resources('AWS::S3::BucketPolicy'))
    assert 'OnlyMonitoringRolesAndReaders' in policies and 'aws:SecureTransport' in policies


def test_config_tables_deny_other_writers(china):
    text = json.dumps(china[0].find_resources('AWS::DynamoDB::GlobalTable'))
    assert text.count('OnlyConfigWritersChangeItems') == 2


def test_security_group_https_out_only(china):
    group = next(iter(china[0].find_resources('AWS::EC2::SecurityGroup').values()))['Properties']
    assert group['SecurityGroupEgress'] == [{'CidrIp': '0.0.0.0/0', 'Description': 'AWS APIs and WA docs over HTTPS',
                                             'FromPort': 443, 'IpProtocol': 'tcp', 'ToPort': 443}]
    assert 'SecurityGroupIngress' not in group


def test_lambda_code_bundle(china):
    code = china[2]
    for name in ('dispatcher', 'ingest', 'finalizer', 'alert', 'watchdog', 'plan_sync'):
        assert (code / 'lambda' / name / 'handler.py').is_file()
    assert (code / 'vendor' / '_org_discovery.py').is_file()
    assert (code / 'shared' / 'monitor' / 'lifecycle.py').is_file()
    handlers = {f['Properties']['Handler'] for f in china[0].find_resources('AWS::Lambda::Function').values()
                if f['Properties'].get('Runtime') == 'python3.12' and 'lambda.' in f['Properties']['Handler']}
    assert len(handlers) == 6


def test_webhook_secrets_scoped_to_prefix(china):
    text = json.dumps(_policies(china[0]))
    assert 'secret:service-screener-monitor/webhook/*' in text
    assert '"secretsmanager:GetSecretValue"' in text


def _function(template, name):
    """(logical id, properties) of one monitoring Lambda."""
    for logical_id, resource in template.find_resources('AWS::Lambda::Function').items():
        if resource['Properties'].get('Handler') == 'lambda.{}.handler.handler'.format(name):
            return logical_id, resource['Properties']
    raise AssertionError('no {} function'.format(name))


def test_watchdog_can_redrive_only_the_finalizer(china):
    template = china[0]
    finalizer_id, _ = _function(template, 'finalizer')
    _, watchdog = _function(template, 'watchdog')
    assert watchdog['Environment']['Variables']['FINALIZER_FUNCTION'] == {'Ref': finalizer_id}
    role = watchdog['Role']['Fn::GetAtt'][0]
    statements = [statement for resource in template.find_resources('AWS::IAM::Policy').values()
                  if {'Ref': role} in resource['Properties']['Roles']
                  for statement in resource['Properties']['PolicyDocument']['Statement']]
    invoke = [s for s in statements if 'lambda:InvokeFunction' in json.dumps(s['Action'])]
    targets = json.dumps([s['Resource'] for s in invoke])
    assert finalizer_id in targets
    others = [logical_id for logical_id in template.find_resources('AWS::Lambda::Function')
              if logical_id in targets and logical_id != finalizer_id]
    assert sorted(others) == [_function(template, 'alert')[0]]  # the alert grant it already had


def test_finalize_lease_outlasts_the_lambdas_that_take_it(china):
    from monitor import lease
    for name in ('finalizer', 'watchdog'):
        assert _function(china[0], name)[1]['Timeout'] <= lease.LEASE.total_seconds()


def test_config_validation():
    from monitoring.config import MonitoringConfig
    os.environ.update({'ORGANIZATION_ID': 'bad', 'CONFIG_WRITER_ARNS': '', 'ALLOWED_EMAIL_DOMAINS': '',
                       'SCANNER_GIT_REF': 'main', 'SCANNER_IMAGE': 'python:3.12'})
    try:
        with pytest.raises(ValueError) as error:
            MonitoringConfig.from_env()
        for name in ('ORGANIZATION_ID', 'CONFIG_WRITER_ARNS', 'ALLOWED_EMAIL_DOMAINS', 'SCANNER_GIT_REF',
                     'SCANNER_IMAGE'):
            assert name in str(error.value)
    finally:
        for name in ('ORGANIZATION_ID', 'CONFIG_WRITER_ARNS', 'ALLOWED_EMAIL_DOMAINS', 'SCANNER_GIT_REF',
                     'SCANNER_IMAGE'):
            os.environ.pop(name, None)


def test_monitoring_stack_has_no_trail(china):
    """The trail lives in its own stack so a rejected data event selector cannot roll back monitoring."""
    china[0].resource_count_is('AWS::CloudTrail::Trail', 0)
    outputs = china[0].to_json()['Outputs']
    assert 'OutPlansTableArn' in outputs and 'OutExceptionsTableArn' in outputs


@pytest.mark.parametrize('partition, region', [('aws', 'us-east-1'), ('aws-cn', 'cn-north-1')])
def test_audit_stack_selects_only_config_tables(tmp_path, partition, region):
    import aws_cdk as cdk
    from aws_cdk.assertions import Template
    from monitoring.audit_stack import MonitoringAuditStack

    arns = ['arn:{}:dynamodb:{}:123456789012:table/{}'.format(partition, region, name)
            for name in ('Plans-1', 'Exceptions-1')]
    app = cdk.App(outdir=str(tmp_path / 'out'))
    stack = MonitoringAuditStack(app, 'Audit', table_arns=arns,
                                 env=cdk.Environment(account='123456789012', region=region))
    trail = next(iter(Template.from_stack(stack).find_resources('AWS::CloudTrail::Trail').values()))['Properties']
    assert 'EventSelectors' not in trail
    fields = {f['Field']: f['Equals'] for f in trail['AdvancedEventSelectors'][0]['FieldSelectors']}
    assert fields['resources.ARN'] == sorted(arns) and fields['readOnly'] == ['false']
    with pytest.raises(ValueError):
        MonitoringAuditStack(cdk.App(), 'Bad', table_arns=['arn:aws:s3:::bucket'])
