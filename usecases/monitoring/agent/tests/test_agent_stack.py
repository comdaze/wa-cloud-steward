"""Design 9.1 "permissions" and the CDK synth of the agent stack in both partitions."""

import fnmatch
import json
import os
import sys
from pathlib import Path

import pytest

INFRA = Path(__file__).resolve().parents[2] / 'src' / 'infra'
os.environ.setdefault('JSII_RUNTIME_PACKAGE_CACHE', 'disabled')
os.environ.setdefault('JSII_SILENCE_WARNING_UNTESTED_NODE_VERSION', '1')
pytest.importorskip('aws_cdk')
sys.path.insert(0, str(INFRA))

PARTITIONS = {'aws': ('us-east-1', 'arn:aws'), 'aws-cn': ('cn-north-1', 'arn:aws-cn')}


def synth(partition, tmp_path, **overrides):
    import aws_cdk as cdk
    from aws_cdk.assertions import Template
    from monitoring.agent_stack import AgentConfig, MonitoringAgentStack
    region, arn = PARTITIONS[partition]
    package = tmp_path / 'package'
    package.mkdir(exist_ok=True)
    (package / 'main.py').write_text('print(1)')
    kwargs = dict(vpc_id='vpc-0123456789abcdef0', subnet_ids=['subnet-0123456789abcdef0', 'subnet-0123456789abcdef1'],
                  package_dir=str(package), mcp_runtime_arn='{}:bedrock-agentcore:{}:123456789012:runtime/ssmon_mcp-AbCdEf1234'.format(arn, region),
                  mcp_runtime_url='https://bedrock-agentcore.{}.amazonaws.com/runtimes/x/invocations'.format(region),
                  portal_task_role_arn='{}:iam::123456789012:role/PortalTask'.format(arn))
    kwargs.update(overrides)
    config = AgentConfig(**kwargs)
    config.validate()
    context = json.loads((INFRA / 'cdk.json').read_text())['context']
    app = cdk.App(outdir=str(tmp_path / 'out'), context=context)
    stack = MonitoringAgentStack(app, 'ServiceScreenerMonitoringAgent', config=config,
                                 env=cdk.Environment(account='123456789012', region=region))
    return Template.from_stack(stack)


@pytest.fixture(scope='module', params=['aws', 'aws-cn'])
def template(request, tmp_path_factory):
    return request.param, synth(request.param, tmp_path_factory.mktemp(request.param))


def statements(template):
    out = []
    for logical_id, resource in template.find_resources('AWS::IAM::Policy').items():
        if logical_id.startswith('RuntimeInvokePolicyCustomResourcePolicy'):
            continue  # aws-cn: the AwsCustomResource's own role (PutResourcePolicy), not the agent role
        out.extend(resource['Properties']['PolicyDocument']['Statement'])
    return out


def test_both_partitions_synthesize(template):
    partition, t = template
    runtime = list(t.find_resources('AWS::BedrockAgentCore::Runtime').values())
    assert len(runtime) == 1
    properties = runtime[0]['Properties']
    assert properties['NetworkConfiguration']['NetworkMode'] == 'VPC'
    assert properties['NetworkConfiguration']['NetworkModeConfig']['Subnets'] == [
        'subnet-0123456789abcdef0', 'subnet-0123456789abcdef1']
    assert properties['AgentRuntimeArtifact']['CodeConfiguration']['Runtime'] == 'PYTHON_3_12'
    assert 'AuthorizerConfiguration' not in properties  # IAM SigV4 inbound auth (design 2)
    # the validator, plus the AwsCustomResource provider function in aws-cn (resource policy call)
    t.resource_count_is('AWS::Lambda::Function', 1 if partition == 'aws' else 2)


def test_signing_keys_are_asymmetric_p256(template):
    keys = list(template[1].find_resources('AWS::KMS::Key').values())
    assert len(keys) == 2
    assert all(k['Properties']['KeySpec'] == 'ECC_NIST_P256' and k['Properties']['KeyUsage'] == 'SIGN_VERIFY' for k in keys)


def test_key_policies_split_sign_and_public_key(template):
    keys = template[1].find_resources('AWS::KMS::Key')
    by_actions = {}
    for key in keys.values():
        for st in key['Properties']['KeyPolicy']['Statement']:
            if st.get('Sid') in ('PortalSigns', 'AgentSigns', 'AgentReadsPublicKey', 'PortalReadsPublicKey'):
                by_actions[st['Sid']] = st['Action']
    assert by_actions == {'PortalSigns': 'kms:Sign', 'AgentReadsPublicKey': 'kms:GetPublicKey',
                          'AgentSigns': 'kms:Sign', 'PortalReadsPublicKey': 'kms:GetPublicKey'}
    # the agent can never sign invocation tokens: its Sign grant lives only on the other key
    token_key = [k for k in keys.values() if any(s.get('Sid') == 'PortalSigns' for s in k['Properties']['KeyPolicy']['Statement'])][0]
    assert not any(s.get('Sid') == 'AgentSigns' for s in token_key['Properties']['KeyPolicy']['Statement'])


WRITE_PREFIXES = ('put', 'create', 'delete', 'update', 'start', 'stop', 'attach', 'detach', 'tag', 'untag', 'send', 'publish',
                  'invoke')


def test_agent_role_has_no_write_permissions(template):
    actions = set()
    for st in statements(template[1]):
        if st['Effect'] != 'Allow':
            continue
        actions.update([st['Action']] if isinstance(st['Action'], str) else st['Action'])
    assert not any(a == '*' or a.endswith(':*') for a in actions)
    writes = {a for a in actions if a.split(':')[1].lower().startswith(WRITE_PREFIXES)}
    # the only mutating-looking actions: invoking MCP and the validator, and writing its own log streams/metrics
    assert writes <= {'bedrock-agentcore:InvokeAgentRuntime', 'lambda:InvokeFunction', 'logs:CreateLogGroup',
                      'logs:CreateLogStream', 'logs:PutLogEvents', 'cloudwatch:PutMetricData'}
    assert not any(a.startswith(('dynamodb:', 's3:Put', 's3:Delete', 'sts:', 'iam:', 'cloudformation:', 'states:')) for a in actions)


def test_agent_role_cannot_assume_roles_and_reads_only_the_model_secret(template):
    sts = [s for s in statements(template[1]) if 'sts:AssumeRole' in json.dumps(s.get('Action'))]
    assert sts == []
    secret = [s for s in statements(template[1]) if s['Action'] == 'secretsmanager:GetSecretValue']
    assert len(secret) == 1 and secret[0]['Resource'] != '*'


def agent_role_statements(template):
    """Every identity-policy statement attached to the agent execution role: inline policies on the role and the
    AWS::IAM::Policy / AWS::IAM::ManagedPolicy resources that list it (by Ref or by its fixed name). AWS managed
    policies (ManagedPolicyArns) and permissions boundaries are not in the template and are not seen here."""
    name = 'ServiceScreenerMonitorAgentRuntime'
    roles = template.find_resources('AWS::IAM::Role', {'Properties': {'RoleName': name}})
    assert len(roles) == 1
    (role_id, role), = roles.items()
    found = [s for policy in role['Properties'].get('Policies', []) for s in policy['PolicyDocument']['Statement']]
    for kind in ('AWS::IAM::Policy', 'AWS::IAM::ManagedPolicy'):
        for resource in template.find_resources(kind).values():
            attached = resource['Properties'].get('Roles', [])
            if {'Ref': role_id} in attached or name in attached:
                found.extend(resource['Properties']['PolicyDocument']['Statement'])
    return found


def test_agent_role_reads_only_its_code_package(template):
    """Design 4.1: the role reads no S3 data. Its only S3 access is s3:GetObject on its own code package object, no
    List*/GetBucket*, nothing else in the CDK assets bucket (Asset.grant_read would grant the whole bucket).
    Whether even this one statement can go is design section 10 item 1."""
    partition, t = template
    found = agent_role_statements(t)
    assert {'InvokeMcpRuntime', 'ReadModelKeyOnly'} <= {s.get('Sid') for s in found}  # the role's policy was found
    runtime = list(t.find_resources('AWS::BedrockAgentCore::Runtime').values())[0]
    code = runtime['Properties']['AgentRuntimeArtifact']['CodeConfiguration']['Code']['S3']
    package_object = '{}:s3:::{}/{}'.format(PARTITIONS[partition][1], code['Bucket'], code['Prefix'])

    def as_list(value):
        return value if isinstance(value, list) else [value]

    def may_touch_s3(action):  # s3:*, S3:GetObject, *, s*:*, *:GetObject, s3express:*, s3-object-lambda:*, a token
        if not isinstance(action, str):
            return True  # an unresolved intrinsic: cannot tell, so it must match the expected statement exactly
        service = action.split(':', 1)[0].lower()
        return service.startswith('s3') or any(fnmatch.fnmatchcase(name, service)
                                               for name in ('s3', 's3express', 's3-object-lambda'))

    def shape(s):  # every field but Effect; list-valued fields compare the same as one item or a one-item list
        return {k: sorted(as_list(v), key=json.dumps) if k in ('Action', 'NotAction', 'Resource', 'NotResource') else v
                for k, v in s.items() if k != 'Effect'}
    s3 = [shape(s) for s in found if s['Effect'] == 'Allow'
          and ('NotAction' in s or any(may_touch_s3(a) for a in as_list(s.get('Action', []))))]
    assert s3 == [{'Sid': 'ReadCodePackage', 'Action': ['s3:GetObject'], 'Resource': [package_object]}], \
        'S3 access beyond the code package object: ' + json.dumps(s3)


def flat_json(node):
    """Resolve a CloudFormation Fn::Join string (tokens become 'REF') and parse it as JSON."""
    if isinstance(node, str):
        return json.loads(node)
    parts = node['Fn::Join'][1]
    return json.loads(''.join(p if isinstance(p, str) else 'REF' for p in parts))


def test_runtime_invoke_policy_names_only_the_portal_role(template):
    partition, t = template
    if partition == 'aws':
        policy = flat_json(list(t.find_resources('AWS::BedrockAgentCore::ResourcePolicy').values())[0]['Properties']['Policy'])
    else:  # the resource type is not available in the China regions: PutResourcePolicy through a custom resource
        t.resource_count_is('AWS::BedrockAgentCore::ResourcePolicy', 0)
        custom = [r for r in t.find_resources('Custom::AWS').values()
                  if 'PutResourcePolicy' in json.dumps(r['Properties'].get('Create'))]
        assert len(custom) == 1 and 'RuntimeInvokePolicyJson' not in t.to_json().get('Outputs', {})
        create = flat_json(custom[0]['Properties']['Create'])
        assert create['service'] == 'bedrock-agentcore-control' and create['action'] == 'PutResourcePolicy'
        policy = flat_json(create['parameters']['policy'])
    st = policy['Statement'][0]
    assert st['Principal'] == {'AWS': '{}:iam::123456789012:role/PortalTask'.format(PARTITIONS[partition][1])}
    assert st['Action'] == 'bedrock-agentcore:InvokeAgentRuntime'


def test_secret_policy_allows_put_not_get(template):
    policy = list(template[1].find_resources('AWS::SecretsManager::ResourcePolicy').values())[0]['Properties']['ResourcePolicy']
    assert 'secretsmanager:GetSecretValue' not in json.dumps(policy)
    assert 'secretsmanager:PutSecretValue' in json.dumps(policy)


def test_security_group_egress_is_https_only(template):
    group = list(template[1].find_resources('AWS::EC2::SecurityGroup').values())[0]['Properties']
    assert {(r['IpProtocol'], r['FromPort'], r['ToPort']) for r in group['SecurityGroupEgress']} == {('tcp', 443, 443)}
    assert 'SecurityGroupIngress' not in group


def test_internal_mode_restricts_egress_to_listed_cidrs(tmp_path):
    t = synth('aws-cn', tmp_path, allowed_cidrs=['10.20.0.0/16'], vpc_cidr='10.0.0.0/16')
    group = list(t.find_resources('AWS::EC2::SecurityGroup').values())[0]['Properties']
    assert {r['CidrIp'] for r in group['SecurityGroupEgress']} == {'10.0.0.0/16', '10.20.0.0/16'}
    env = list(t.find_resources('AWS::BedrockAgentCore::Runtime').values())[0]['Properties']['EnvironmentVariables']
    assert env['MODEL_ENDPOINT_ALLOWED_CIDRS'] == '10.20.0.0/16'


def test_config_validation(tmp_path):
    from monitoring.agent_stack import AgentConfig
    with pytest.raises(ValueError, match='AGENT_VPC_ID.*AGENT_SUBNET_IDS'):
        AgentConfig(vpc_id='x', subnet_ids=[], package_dir=str(tmp_path), mcp_runtime_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/a',
                    mcp_runtime_url='https://x', portal_task_role_arn='arn:aws:iam::123456789012:role/P').validate()
    with pytest.raises(ValueError, match='AGENT_VPC_CIDR'):
        synth('aws', tmp_path, allowed_cidrs=['10.0.0.0/8'])


def test_validator_rules_copy_matches_source():
    base = Path(__file__).resolve().parents[2] / 'remediation'
    assert (base / 'guard' / 'rules.guard').read_text() == (base / 'validator' / 'rules.guard').read_text()
