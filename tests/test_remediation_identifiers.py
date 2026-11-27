"""
RemediationResolver must not guess which resource an identifier names
(AWS Security Agent f-adfca6b1): "=" was split off for every service, so a
secret named "team=x" resolved to "x", and aggregate labels such as
EBS::Snapshots or Account::AlarmTagging were substituted into commands as if
they were resource names, with no unresolved-placeholder warning.
"""
import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from utils.RemediationResolver import resolve, splitIdentifier  # noqa: E402


@pytest.mark.parametrize('identifier, service, name', [
    ('Secretsmanager::team=x', 'secretsmanager', 'team=x'),
    ('Route53::HostedZone=example.com', 'route53', 'example.com'),
    ('mysql::DBInstanceIdentifier=db1', 'rds', 'db1'),
    ('Ecs::Cluster::default', 'ecs', 'default'),
    ('Backup::Vault::Default', 'backup', 'Default'),
])
def test_resource_identifiers_resolve_to_their_name(identifier, service, name):
    assert splitIdentifier(identifier, service) == (name, None)


@pytest.mark.parametrize('identifier, service', [
    ('EBS::Snapshots', 'ec2'),
    ('EC2::Regional', 'ec2'),
    ('CostExplorer', 'ec2'),
    ('Account::AlarmTagging', 'cloudwatch'),
    ('Backup::Account::us-east-1', 'backup'),
    ('Route53::Resolver=us-east-1', 'route53'),
    ('SecretsRDS::General', 'rds'),
    ('Macie', 's3'),
])
def test_aggregate_identifiers_name_no_resource(identifier, service):
    assert splitIdentifier(identifier, service) == (None, None)


def test_aggregate_leaves_a_visible_placeholder():
    command, unresolved = resolve('aws ec2 modify-snapshot-attribute --snapshot-id {ResourceId}',
                                  'EBS::Snapshots', 'us-east-1', '111122223333', 'ec2')
    assert '{ResourceId}' in command and unresolved == ['ResourceId']


def _literalResultKeys():
    """(service, key) for every constant string a service stores in its advise() dict."""
    for path in sorted((ROOT / 'services').glob('*/*.py')):
        service = path.parent.name.rstrip('_')
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                        and target.value.id == 'objs' and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)):
                    yield service, target.slice.value


def test_every_literal_result_key_is_treated_as_an_aggregate():
    # A key fixed in source cannot name a resource discovered in the account.
    keys = list(_literalResultKeys())
    assert keys
    assert [(s, k) for s, k in keys if splitIdentifier(k, s) != (None, None)] == []
