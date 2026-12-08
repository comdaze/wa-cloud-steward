"""Design 11.1 "CDK": both partitions synthesize; resource policies, trail selector, secret, log group, read-only role."""

import json
import os
import re
import sys

import pytest
from mcp_helpers import MONITORING

INFRA = MONITORING / 'src' / 'infra'
os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE', 'disabled')
os.environ.setdefault('JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION', '1')
pytest.importorskip('aws_cdk')

WRITE_ACTION = re.compile(r'^(dynamodb:(Put|Update|Delete|BatchWrite|Transact|Restore|Create)|s3:(Put|Delete|Replicate|'
                          r'Restore|Create|Abort)|secretsmanager:(Put|Update|Delete|Create|Rotate|Restore)|'
                          r'kms:(Encrypt|Generate|ReEncrypt|Create|Put|Schedule|Disable)|iam:|lambda:|sns:|sqs:)')


def synth(region, partition, tmp_path, audit=True, kms=False):
    import aws_cdk as cdk
    from aws_cdk.assertions import Template
    sys.path.insert(0, str(INFRA))
    from monitoring.mcp_stack import McpConfig, build_mcp_stacks
    config = McpConfig(
        bucket='monitor-bucket', tables={'plans': 'plans', 'runs': 'runs', 'findings': 'findings',
                                         'trend': 'trend', 'exceptions': 'exceptions'},
        code_bucket='code-bucket', code_key='mcp/service-screener-monitor-mcp.zip', code_version_id='abc123',
        invoker_arns=['arn:{}:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Mon_*'.format(
            partition), 'arn:{}:iam::123456789012:role/agent'.format(partition)],
        kms_key_arn='arn:{}:kms:{}:123456789012:key/12345678-1234-1234-1234-123456789012'.format(partition, region)
        if kms else None, log_retention_days=365, create_audit_trail=audit)
    app = cdk.App(outdir=str(tmp_path / 'out'), context=json.loads((INFRA / 'cdk.json').read_text())['context'])
    env = cdk.Environment(account='123456789012', region=region)
    stacks = build_mcp_stacks(app, env, config)
    return [Template.from_stack(stack) for stack in stacks]


@pytest.fixture(scope='module', params=[('cn-north-1', 'aws-cn'), ('us-east-1', 'aws')], ids=['cn', 'global'])
def templates(request, tmp_path_factory):
    region, partition = request.param
    return partition, synth(region, partition, tmp_path_factory.mktemp(partition))


def statements(template):
    result = []
    for resource in template.find_resources('AWS::IAM::Policy').values():
        result.extend(resource['Properties']['PolicyDocument']['Statement'])
    return result


def as_list(value):
    return value if isinstance(value, list) else [value]


def test_runtime_is_an_mcp_code_package(templates):
    partition, (stack, audit) = templates
    runtime = next(iter(stack.find_resources('AWS::BedrockAgentCore::Runtime').values()))['Properties']
    assert runtime['ProtocolConfiguration'] == 'MCP' and runtime['NetworkConfiguration'] == {'NetworkMode': 'PUBLIC'}
    code = runtime['AgentRuntimeArtifact']['CodeConfiguration']
    assert code['Runtime'] == 'PYTHON_3_12' and code['EntryPoint'] == ['server.py']
    assert code['Code']['S3'] == {'Bucket': 'code-bucket', 'Prefix': 'mcp/service-screener-monitor-mcp.zip',
                                  'VersionId': 'abc123'}
    assert 'AuthorizerConfiguration' not in runtime  # IAM (SigV4) authentication
    assert runtime['EnvironmentVariables']['PARTITION'] == partition
    assert runtime['EnvironmentVariables']['CURSOR_SECRET_NAME'] == 'service-screener-monitor/mcp/cursor-key'


def test_resource_policies_cover_runtime_and_default_endpoint(templates):
    _, (stack, _) = templates
    resources = {k: v for k, v in stack.find_resources('Custom::AWS').items()
                 if 'PutResourcePolicy' in json.dumps(v['Properties'].get('Create'))}
    assert len(resources) == 2
    calls = []
    for resource in resources.values():
        create = json.dumps(resource['Properties']['Create'])
        assert 'PutResourcePolicy' in create and 'bedrock-agentcore-control' in create
        assert 'DeleteResourcePolicy' in json.dumps(resource['Properties']['Delete'])
        calls.append(create)
    assert any('runtime-endpoint/DEFAULT' in call for call in calls)
    assert any('runtime-endpoint/DEFAULT' not in call for call in calls)
    for call in calls:
        assert 'AWSReservedSSO_Mon_*' in call and 'aws:PrincipalArn' in call and 'InvokeAgentRuntime' in call
    # The custom resource may only touch this Runtime and its endpoints.
    custom = [s for s in statements(stack) if 'bedrock-agentcore:PutResourcePolicy' in as_list(s['Action'])]
    assert custom and 'runtime-endpoint' in json.dumps(custom[0]['Resource'])
    dependencies = [r.get('DependsOn') for r in resources.values()]
    assert all(d for d in dependencies)


def test_cursor_secret_is_generated(templates):
    _, (stack, _) = templates
    secret = next(iter(stack.find_resources('AWS::SecretsManager::Secret').values()))['Properties']
    assert secret['Name'] == 'service-screener-monitor/mcp/cursor-key'
    assert 'GenerateSecretString' in secret and 'SecretString' not in secret


def test_log_group_retention(templates):
    _, (stack, _) = templates
    # AgentCore creates the runtime log group, so retention is set by a custom resource instead.
    custom = json.dumps(stack.find_resources('Custom::AWS'))
    assert 'putRetentionPolicy' in custom
    assert 'retentionInDays' in custom and '365' in custom
    assert '/aws/bedrock-agentcore/runtimes/' in custom
    assert not stack.find_resources('AWS::Logs::LogGroup')


def test_execution_role_is_read_only_and_scoped(templates):
    partition, (stack, _) = templates
    role = stack.find_resources('AWS::IAM::Role')
    names = [r['Properties'].get('RoleName') for r in role.values()]
    assert 'ServiceScreenerMonitorMcpRuntime' in names
    mine = [s for s in statements(stack) if s.get('Sid')]  # the role's own statements carry Sids
    assert mine
    for statement in mine:
        for action in as_list(statement['Action']):
            assert not WRITE_ACTION.match(action), action
    by_sid = {s['Sid']: s for s in mine}
    assert set(as_list(by_sid['ReadTables']['Action'])) == {'dynamodb:GetItem', 'dynamodb:Query',
                                                            'dynamodb:BatchGetItem'}
    assert as_list(by_sid['ScanExceptions']['Action']) == ['dynamodb:Scan']
    assert 'exceptions' in json.dumps(by_sid['ScanExceptions']['Resource'])
    tables = json.dumps(by_sid['ReadTables']['Resource'])
    assert 'table/findings/index/*' in tables and 'table/runs/index/*' in tables
    assert as_list(by_sid['ReadReports']['Action']) == ['s3:GetObject']
    assert all(r.startswith('arn:{}:s3:::monitor-bucket/runs/'.format(partition))
               for r in as_list(by_sid['ReadReports']['Resource']))
    assert 'ListBucket' not in json.dumps(mine)
    assert as_list(by_sid['ReadCursorKey']['Action']) == ['secretsmanager:GetSecretValue']
    trust = next(r for r in role.values() if r['Properties'].get('RoleName') == 'ServiceScreenerMonitorMcpRuntime')
    assert 'bedrock-agentcore.amazonaws.com' in json.dumps(trust['Properties']['AssumeRolePolicyDocument'])


def test_audit_trail_selector(templates):
    _, (_, audit) = templates
    trail = next(iter(audit.find_resources('AWS::CloudTrail::Trail').values()))['Properties']
    assert 'EventSelectors' not in trail
    fields = {f['Field']: f for f in trail['AdvancedEventSelectors'][0]['FieldSelectors']}
    assert fields['resources.type']['Equals'] == ['AWS::BedrockAgentCore::Runtime']
    assert 'StartsWith' in fields['resources.ARN'] and 'Equals' not in fields['resources.ARN']
    assert fields['eventCategory']['Equals'] == ['Data']


def test_audit_trail_can_be_skipped(tmp_path):
    assert len(synth('cn-north-1', 'aws-cn', tmp_path, audit=False)) == 1


def test_kms_key_gets_decrypt(tmp_path):
    (stack,) = synth('us-east-1', 'aws', tmp_path, audit=False, kms=True)
    assert any(s.get('Sid') == 'DecryptData' and s['Action'] == 'kms:Decrypt' for s in statements(stack))


def test_outputs_name_the_role_for_the_bucket_policy(templates):
    _, (stack, _) = templates
    outputs = stack.to_json()['Outputs']
    assert 'OutExecutionRoleArn' in outputs and 'OutRuntimeArn' in outputs and 'OutReportReaderNote' in outputs


# ---- GSI migration (design 3.2) ----

def monitoring_template(tmp_path, step, index_v2=False):
    import aws_cdk as cdk
    from aws_cdk.assertions import Template
    sys.path.insert(0, str(INFRA))
    from monitoring.config import MonitoringConfig
    from monitoring.mcp_stack import apply_gsi_step, use_account_index_v2
    from monitoring.stack import MonitoringStack, stage_lambda_code
    config = MonitoringConfig(
        organization_id='o-exampleorg1', config_writer_arns=['arn:aws-cn:iam::123456789012:role/Admin'],
        allowed_email_domains=['example.com'], scanner_git_ref='0eeaf68',
        scanner_image='123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn/service-screener-monitor@sha256:' + 'a' * 64,
        report_reader_arns=['arn:aws-cn:iam::123456789012:role/Admin'])
    app = cdk.App(outdir=str(tmp_path / 'out'), context=json.loads((INFRA / 'cdk.json').read_text())['context'])
    stack = MonitoringStack(app, 'M', config=config, code_dir=stage_lambda_code(str(tmp_path / 'code')),
                            env=cdk.Environment(account='123456789012', region='cn-north-1'))
    apply_gsi_step(stack, step)
    if index_v2:
        use_account_index_v2(stack)
    return Template.from_stack(stack)


def findings_indexes(template):
    table = next(r for r in template.find_resources('AWS::DynamoDB::GlobalTable').values()
                 if r['Properties']['KeySchema'] == [{'AttributeName': 'pk', 'KeyType': 'HASH'},
                                                     {'AttributeName': 'sk', 'KeyType': 'RANGE'}]
                 and any(i['IndexName'] == 'ByAccount' for i in r['Properties'].get('GlobalSecondaryIndexes', [])))
    return {i['IndexName']: i for i in table['Properties']['GlobalSecondaryIndexes']}


def test_gsi_step_1_adds_only_by_check(tmp_path):
    indexes = findings_indexes(monitoring_template(tmp_path, 1))
    assert set(indexes) == {'ByAccount', 'ByCheck'}
    by_check = indexes['ByCheck']
    assert by_check['KeySchema'] == [{'AttributeName': 'check_key', 'KeyType': 'HASH'},
                                     {'AttributeName': 'finding_id', 'KeyType': 'RANGE'}]
    assert by_check['Projection']['ProjectionType'] == 'INCLUDE'
    assert set(by_check['Projection']['NonKeyAttributes']) == {
        'account_id', 'region', 'status', 'severity', 'first_seen_at', 'last_seen_at', 'resolved_at', 'resource'}


def test_gsi_step_2_adds_by_account_v2(tmp_path):
    template = monitoring_template(tmp_path, 2)
    indexes = findings_indexes(template)
    assert set(indexes) == {'ByAccount', 'ByCheck', 'ByAccountV2'}
    assert indexes['ByAccountV2']['Projection']['ProjectionType'] == 'INCLUDE'
    assert 'ACCOUNT_STATES_INDEX' not in json.dumps(template.to_json())  # 2a: infrastructure only


def test_account_states_switch_is_a_separate_deployment(tmp_path):
    template = monitoring_template(tmp_path, 2, index_v2=True)
    assert json.dumps(template.to_json()).count('"ACCOUNT_STATES_INDEX":"ByAccountV2"') >= 4 or \
        'ByAccountV2' in json.dumps([r['Properties'].get('Environment') for r in
                                     template.find_resources('AWS::Lambda::Function').values()])


def test_step_0_changes_nothing(tmp_path):
    assert set(findings_indexes(monitoring_template(tmp_path, 0))) == {'ByAccount'}


def test_gsi_step_3_drops_by_account(tmp_path):
    template = monitoring_template(tmp_path, 3)
    table = next(r for r in template.find_resources('AWS::DynamoDB::GlobalTable').values()
                 if any(i['IndexName'] == 'ByCheck' for i in r['Properties'].get('GlobalSecondaryIndexes', [])))
    indexes = {i['IndexName']: i for i in table['Properties']['GlobalSecondaryIndexes']}
    assert set(indexes) == {'ByCheck', 'ByAccountV2'}
    assert '"IndexName": "ByAccount"' not in json.dumps(template.to_json(), indent=1)  # nor in Replicas
    assert [i['IndexName'] for r in table['Properties']['Replicas'] for i in r['GlobalSecondaryIndexes']] == \
        ['ByCheck', 'ByAccountV2']
    assert indexes['ByAccountV2']['KeySchema'][0]['AttributeName'] == 'account_id'


def test_gsi_step_3_keeps_other_tables_indexes(tmp_path):
    names = [i['IndexName'] for r in monitoring_template(tmp_path, 3).find_resources('AWS::DynamoDB::GlobalTable').values()
             for i in r['Properties'].get('GlobalSecondaryIndexes', [])]
    assert 'ByPlan' in names


def test_invalid_gsi_step_is_rejected(tmp_path):
    for step in (4, -1):
        with pytest.raises(ValueError, match='1, 2 or 3'):
            monitoring_template(tmp_path / str(step), step)
