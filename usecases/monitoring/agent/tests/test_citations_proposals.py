"""Design 9.1: citation verification, proposals, template library CI, validator Lambda."""

import asyncio
import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import agent_runtime
import citations
import proposal
import template_library
from conftest import FINDING_ID, RUN_ID, collect, make_deps, make_payload
from fake_model import ScriptedModel

REMEDIATION = Path(__file__).resolve().parents[2] / 'remediation'
BP = 'SEC01-BP01'


class Store:
    def __init__(self):
        self.field = 'S3 bucket public access block is Off'

    def run_exists(self, run_id):
        return run_id == RUN_ID

    def finding_exists(self, finding_id):
        return finding_id == FINDING_ID

    def bp_exists(self, bp_id):
        return bp_id == BP

    def finding_field(self, run_id, finding_id, field):
        return self.field if (run_id, finding_id, field) == (RUN_ID, FINDING_ID, 'status_detail') else None

    def recompute_figure(self, label, citation):
        return 12.0 if label == 'open findings' else None


def answer(text='x', cites=None, figures=None):
    return citations.AgentAnswer.model_validate({'answer': text, 'citations': cites or [], 'figures': figures or []})


def verify(ans, records=(), signer=None):
    signer = signer or __import__('invocation_token').LocalEcSigner()
    return citations.verify_answer(ans, Store(), list(records), signer.private_key.public_key())


def test_typed_citation_requires_fields():
    with pytest.raises(Exception):
        answer(cites=[{'type': 'finding', 'run_id': RUN_ID}])
    with pytest.raises(Exception):
        answer(cites=[{'type': 'other'}])


def test_data_citations():
    ok = answer(cites=[{'type': 'run', 'run_id': RUN_ID},
                       {'type': 'finding', 'run_id': RUN_ID, 'finding_id': FINDING_ID, 'field': 'status_detail',
                        'quote': 'PUBLIC access  BLOCK is off'},
                       {'type': 'bp', 'bp_id': BP}])
    assert [c['status'] for c in verify(ok)['citations']] == ['verified'] * 3
    bad = answer(cites=[{'type': 'run', 'run_id': '20200101T000000000000Z-deadbeef'},
                        {'type': 'finding', 'run_id': RUN_ID, 'finding_id': FINDING_ID, 'field': 'status_detail', 'quote': 'not there'},
                        {'type': 'finding', 'run_id': RUN_ID, 'finding_id': 'b' * 64, 'field': 'status_detail', 'quote': 'x'},
                        {'type': 'bp', 'bp_id': 'REL09-BP02'}])
    result = verify(bad)
    assert [c['reason'] for c in result['citations']] == ['run_not_found', 'quote_not_in_field', 'finding_not_found', 'bp_not_found']
    assert not result['any_verified']


def test_figures_and_id_reconciliation():
    ans = answer(text='Run {} has 12 open; see {} and fake {}'.format(RUN_ID, BP, 'a1b2' * 16),
                 cites=[{'type': 'run', 'run_id': RUN_ID}],
                 figures=[{'label': 'open findings', 'value': 12, 'citation': 0},
                          {'label': 'open findings', 'value': 13, 'citation': 0},
                          {'label': 'other', 'value': 1, 'citation': 0}, {'label': 'x', 'value': 1, 'citation': 5}])
    result = verify(ans)
    assert [f['status'] for f in result['figures']] == ['verified', 'mismatch', 'unchecked', 'mismatch']
    notes = {(n['id'], n['note']) for n in result['notes']}
    assert (BP, 'id_in_text_not_cited') in notes and ('a1b2' * 16, 'suspected_fabricated_id') in notes
    assert (RUN_ID, 'id_in_text_not_cited') not in notes


def doc_records(signer, fetched=True, quote_ok=True, url='https://docs.aws.amazon.com/x.html', quote='block public'):
    recorder = citations.ToolRecorder(signer)
    if fetched:
        recorder.record('fetch_aws_doc', {'url': url}, 'text', urls=[url], document_text='Please block public access')
    ans = answer(cites=[{'type': 'doc', 'url': url, 'quote': quote if quote_ok else 'invented sentence'}])
    recorder.finalize(ans.citations)
    return ans, recorder.records


def test_doc_citations_need_signed_fetch_and_quote_check():
    signer = __import__('invocation_token').LocalEcSigner()
    ans, records = doc_records(signer)
    assert verify(ans, records, signer)['citations'][0] == {'status': 'verified', 'reason': 'runtime_checked'}
    ans, records = doc_records(signer, fetched=False)
    assert verify(ans, records, signer)['citations'][0]['reason'] == 'not_fetched_in_this_request'
    ans, records = doc_records(signer, quote_ok=False)
    assert verify(ans, records, signer)['citations'][0]['reason'] == 'quote_not_in_document'
    ans, records = doc_records(signer)
    tampered = copy.deepcopy(records)
    tampered[0]['urls'] = ['https://docs.aws.amazon.com/other.html']  # signature no longer matches
    ans.citations[0].url = 'https://docs.aws.amazon.com/other.html'
    assert verify(ans, tampered, signer)['citations'][0]['reason'] == 'not_fetched_in_this_request'
    ans, records = doc_records(signer, url='https://evil.example.com/x')
    assert verify(ans, records, signer)['citations'][0]['reason'] == 'host_not_allowed'
    ans, records = doc_records(signer)
    assert verify(ans, records, __import__('invocation_token').LocalEcSigner())['citations'][0]['status'] == 'unverified'


# --- proposals -------------------------------------------------------------------------------------------------------------
LIB = template_library.load_library(REMEDIATION / 'templates')


def draft(**overrides):
    base = {'finding_ids': [FINDING_ID], 'target': {'partition': 'aws-cn', 'account_id': '123456789012', 'region': 'cn-north-1',
                                                    'resources': ['/aws/lambda/x']},
            'summary': 'Set retention', 'steps': ['import the log group', 'set retention'], 'impact': 'Old logs expire',
            'rollback': 'Restore previous retention', 'risk_level': 'low', 'artifacts': [],
            'execution': {'template_id': 'logs-retention', 'template_version': 'v1',
                          'parameters': {'LogGroupName': '/aws/lambda/x', 'RetentionInDays': 30},
                          'stack_name': 'ssr-abc123', 'change_set_type': 'UPDATE'}}
    base.update(overrides)
    return proposal.ProposalDraft.model_validate(base)


def passing_validator(text, kind, region):
    return {'status': 'passed'}


def test_valid_library_proposal_is_submittable_and_partition_neutral():
    out = proposal.finalize(draft(), library=LIB, validator=passing_validator)
    assert out['submittable'] and out['partition_status'] == proposal.NEUTRAL and out['risk']['risk_level'] == 'low'


@pytest.mark.parametrize('parameters', [
    {'LogGroupName': '/aws/x' + 'a' * 600, 'RetentionInDays': 30}, {'LogGroupName': 'bad name!', 'RetentionInDays': 30},
    {'LogGroupName': '/aws/x', 'RetentionInDays': 31}, {'LogGroupName': '/aws/x', 'RetentionInDays': '30'},
    {'LogGroupName': '/aws/x', 'RetentionInDays': 30, 'Extra': 1}, {'LogGroupName': '/aws/x'}])
def test_out_of_range_parameters_rejected(parameters):
    d = draft()
    d.execution.parameters = parameters
    out = proposal.finalize(d, library=LIB, validator=passing_validator)
    assert not out['submittable'] and out['validation']['execution']['errors']


def test_unknown_template_and_wrong_change_set_type_and_partition():
    d = draft()
    d.execution.template_id = 'made-up'
    assert not proposal.finalize(d, library=LIB, validator=passing_validator)['submittable']
    d = draft()
    d.execution.change_set_type = 'CREATE'
    assert not proposal.finalize(d, library=LIB, validator=passing_validator)['submittable']
    billing = draft(target={'partition': 'aws-cn', 'account_id': '123456789012', 'region': 'cn-north-1', 'resources': []},
                    execution={'template_id': 'billing-alarm', 'template_version': 'v1', 'stack_name': 'ssr-b1',
                               'change_set_type': 'CREATE', 'parameters': {'AlarmName': 'a', 'ThresholdUsd': 10}})
    out = proposal.finalize(billing, library=LIB, validator=passing_validator)
    assert out['partition_status'] is None and not out['submittable']  # billing metrics do not exist in aws-cn


@pytest.mark.parametrize('text,reason', [
    ('create an IAM role for the function', 'iam'), ('aws ec2 authorize-security-group-ingress --cidr 0.0.0.0/0', 'network_ingress'),
    ('delete the old bucket', 'deletion'), ('switch to a KMS key', 'encryption')])
def test_risk_is_raised_never_lowered(text, reason):
    out = proposal.correct_risk(draft(summary=text, execution=None, artifacts=[{'type': 'cli', 'content': 'noop'}]))
    assert out['risk_level'] == 'medium' and reason in out['reasons'] and out['model_risk_level'] == 'low'
    assert proposal.correct_risk(draft(summary=text, risk_level='high', execution=None))['risk_level'] == 'high'


def test_template_risk_floor_applies():
    d = draft(execution={'template_id': 's3-public-access-block', 'template_version': 'v1', 'stack_name': 'ssr-s3',
                         'change_set_type': 'UPDATE', 'parameters': {'BucketName': 'my-bucket'}}, summary='x', steps=[],
              impact='x', rollback='x')
    assert proposal.correct_risk(d, LIB)['risk_level'] == 'medium'


def test_partition_literals_for_free_form_artifacts():
    good = {'type': 'cloudformation', 'content': 'Resources: {}'}
    bad = {'type': 'cloudformation', 'content': 'Arn: arn:aws:s3:::bucket'}
    assert proposal.label_partition(draft(execution=None, artifacts=[good]), LIB) == proposal.NEUTRAL
    assert proposal.label_partition(draft(execution=None, artifacts=[bad]), LIB) is None
    assert proposal.label_partition(draft(execution=None, artifacts=[bad]), LIB, verified_in_partition=True) == proposal.VERIFIED
    assert proposal.label_partition(draft(execution=None, artifacts=[{'type': 'cli', 'content': 'x'}]), LIB) is None


def test_backend_does_not_trust_agent_validation():
    d = draft(execution=None, artifacts=[{'type': 'cloudformation', 'content': 'Resources: {}'}])
    out = proposal.finalize(d, library=LIB, validator=lambda *a: {'status': 'failed', 'cfn_lint': {'findings': []}})
    assert not out['submittable'] and out['validation']['artifacts'][0]['status'] == 'failed'


def test_operator_drafts_a_proposal_end_to_end(signers):
    args = {'draft': json.loads(draft().model_dump_json())}
    bad = copy.deepcopy(args)
    bad['draft']['execution']['parameters']['RetentionInDays'] = 31
    answer_turn = ('tool', 'AgentAnswer', {'answer': 'drafted', 'citations': [], 'figures': []})
    model = ScriptedModel([('tool', 'draft_proposal', bad), ('tool', 'draft_proposal', args), answer_turn])
    deps = make_deps(signers, model_factory=lambda cfg, key: model, stored_key_reader=lambda: 'k', library=LIB,
                     validator=passing_validator)
    events = asyncio.run(collect(agent_runtime.handle(make_payload(signers, roles=['operator'], mode='proposal'), deps)))
    result = [e for e in events if e['type'] == 'proposal'][0]
    assert result['draft']['execution']['template_id'] == 'logs-retention' and result['rounds'] == 2


def test_draft_rounds_are_capped(signers):
    bad = {'draft': json.loads(draft().model_dump_json())}
    bad['draft']['execution']['parameters']['RetentionInDays'] = 31
    turns = [('tool', 'draft_proposal', bad)] * 4 + [('tool', 'AgentAnswer', {'answer': 'x', 'citations': [], 'figures': []})]
    deps = make_deps(signers, model_factory=lambda cfg, key: ScriptedModel(turns), stored_key_reader=lambda: 'k', library=LIB,
                     validator=passing_validator)
    events = asyncio.run(collect(agent_runtime.handle(make_payload(signers, roles=['admin'], mode='proposal'), deps)))
    proposal_event = [e for e in events if e['type'] == 'proposal'][0]
    assert proposal_event['draft'] is None and proposal_event['rounds'] == 4


# --- template library CI --------------------------------------------------------------------------------------------------
def test_shipped_library_passes_ci():
    assert len(LIB) >= 3
    assert {k: v for k, v in template_library.check_library(REMEDIATION / 'templates').items() if v} == {}


def mutated(tmp_path, mutate_template=None, mutate_schema=None):
    root = tmp_path / 'templates{}'.format(len(list(tmp_path.iterdir())))
    shutil.copytree(REMEDIATION / 'templates' / 'logs-retention', root / 'logs-retention')
    base = root / 'logs-retention' / 'v1'
    if mutate_template:
        (base / 'template.yml').write_text(mutate_template((base / 'template.yml').read_text()))
    if mutate_schema:
        schema = json.loads((base / 'schema.json').read_text())
        mutate_schema(schema)
        (base / 'schema.json').write_text(json.dumps(schema))
    return template_library.check_library(root)['logs-retention@v1']


ADD = """
  Extra:
    Type: %s
    Properties: {}
"""


@pytest.mark.parametrize('resource_type', ['AWS::IAM::Role', 'AWS::IAM::ManagedPolicy', 'Custom::Thing',
                                           'AWS::CloudFormation::CustomResource', 'AWS::CloudFormation::Stack',
                                           'AWS::CloudFormation::Macro', 'AWS::Serverless::Function'])
def test_ci_forbids_resource_types(tmp_path, resource_type):
    problems = mutated(tmp_path, lambda t: t + ADD % resource_type)
    assert any('forbidden resource type' in p for p in problems)


def test_ci_forbids_transform_macro_inline_code_and_literals(tmp_path):
    assert any('Transform' in p for p in mutated(tmp_path, lambda t: t + 'Transform: AWS::Serverless-2016-10-31\n'))
    assert any('Fn::Transform' in p for p in mutated(tmp_path, lambda t: t.replace('LogGroupName: !Ref LogGroupName',
                                                                                  'LogGroupName: {Fn::Transform: {Name: M}}')))
    assert any('inline code' in p for p in mutated(tmp_path, lambda t: t.replace(
        'LogGroupName: !Ref LogGroupName', 'LogGroupName: {ZipFile: "x"}')))
    assert any('partition' in p for p in mutated(tmp_path, lambda t: t + '# arn:aws:s3:::x\n'))


def test_ci_requires_bounded_parameters(tmp_path):
    def loosen(schema):
        del schema['properties']['LogGroupName']['pattern']
        schema['properties']['RetentionInDays'] = {'type': 'integer'}
        schema['additionalProperties'] = True
    problems = mutated(tmp_path, mutate_schema=loosen)
    assert any('LogGroupName' in p for p in problems) and any('RetentionInDays' in p for p in problems)
    assert any('additionalProperties' in p for p in problems)


def test_role_actions_follow_enabled_templates():
    actions = template_library.cfn_role_actions(LIB, ['logs-retention'])
    assert 'logs:PutRetentionPolicy' in actions and not any(a.startswith('s3:') for a in actions)


# --- validator Lambda -------------------------------------------------------------------------------------------------------
@pytest.fixture
def validator(monkeypatch):
    monkeypatch.syspath_prepend(str(REMEDIATION / 'validator'))
    import importlib
    import handler
    importlib.reload(handler)
    guard = os.environ.get('CFN_GUARD_BIN') or shutil.which('cfn-guard')
    monkeypatch.setattr(handler, 'GUARD_BIN', guard or '/nonexistent')
    monkeypatch.setattr(handler, 'RULES_FILE', str(REMEDIATION / 'guard' / 'rules.guard'))
    handler.have_guard = bool(guard)
    return handler


def test_validator_passes_library_templates(validator):
    if not validator.have_guard:
        pytest.skip('cfn-guard binary not available (set CFN_GUARD_BIN)')
    for entry in LIB.values():
        result = validator.handler({'template': entry.template_text, 'region': 'us-east-1'})
        assert result['status'] == 'passed', (entry.key, result)


def test_validator_guard_rules_on_samples(validator):
    if not validator.have_guard:
        pytest.skip('cfn-guard binary not available (set CFN_GUARD_BIN)')
    good = (REMEDIATION / 'guard' / 'tests' / 'good.yml').read_text()
    bad = (REMEDIATION / 'guard' / 'tests' / 'bad.yml').read_text()
    assert validator.run_guard(good)['status'] == 'passed'
    failed = validator.run_guard(bad)
    assert failed['status'] == 'failed' and set(failed['failed_rules']) == {
        'no_open_ingress_inline', 'no_wildcard_admin', 's3_block_public_access', 'iam_role_no_foreign_trust'}


def test_validator_degrades_to_unchecked_not_passed(validator, monkeypatch):
    monkeypatch.setattr(validator, 'GUARD_BIN', '/nonexistent')
    template = (LIB['logs-retention@v1']).template_text
    assert validator.handler({'template': template})['status'] == 'unchecked'
    assert validator.handler({'template': 'x', 'type': 'terraform'})['status'] == 'unchecked'
    assert validator.handler({'template': ''})['status'] == 'unchecked'
    assert validator.handler({'template': template, 'region': 'bad region'})['status'] == 'unchecked'
    assert validator.run_lint('Resources: {Bad: {Type: AWS::NoSuch::Thing}}', 'us-east-1')['status'] == 'failed'
    assert subprocess is not None
