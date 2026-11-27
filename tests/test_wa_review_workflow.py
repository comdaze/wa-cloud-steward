import copy
import hashlib
import json
from pathlib import Path

import pytest

from utils.WAReview import (
    EVIDENCE_PROVENANCE,
    STATUSES,
    ReviewValidationError,
    _catalog_corpus,
    _semantic_sha256,
    prepare_review,
    render_review,
    validate_review,
)
ROOT = Path(__file__).resolve().parent.parent
BUNDLED_CATALOG = ROOT / 'frameworks' / 'WA' / 'catalog.json'


def _catalog():
    return {
        'schema_version': 'test.wa-catalog.v1',
        'valid': True,
        'validation_errors': [],
        'source': {
            'url': 'https://docs.aws.amazon.com/wellarchitected/latest/framework/toc-contents.json',
            'retrieved_at': '2026-01-01T00:00:00Z',
            'sha256': 'a' * 64,
        },
        'counts': {'areas': 2, 'questions': 2, 'best_practices': 2},
        'areas': [
            {'area_id': 'ops', 'area_name': 'Operational Excellence', 'area_type': 'pillar'},
            {'area_id': 'sec', 'area_name': 'Security', 'area_type': 'pillar'},
        ],
        'questions': [
            {'question_id': 'OPS01', 'question_title': 'How do you operate?', 'area_id': 'ops'},
            {'question_id': 'SEC01', 'question_title': 'How do you secure?', 'area_id': 'sec'},
        ],
        'best_practices': [
            {
                'bp_id': 'OPS01-BP01',
                'bp_title': 'Operate deliberately',
                'question_id': 'OPS01',
                'area_id': 'ops',
            },
            {
                'bp_id': 'SEC01-BP01',
                'bp_title': 'Secure deliberately',
                'question_id': 'SEC01',
                'area_id': 'sec',
            },
        ],
    }


def _write_inputs(tmp_path):
    summary = {
        'scan': {
            'account_id': '111122223333',
            'regions': ['cn-northwest-1', 'cn-north-1'],
        }
    }
    api = {
        '__metadata': {
            'accountId': '111122223333',
            'regions': ['cn-north-1', 'cn-northwest-1'],
        },
        'ec2': {
            'summary': {'SyntheticCheck': {}},
            'detail': {'resource-name-that-must-not-leak': {'id': 'i-secret'}},
        },
    }
    paths = {}
    for name, value in (
        ('summary', summary), ('api', api), ('catalog', _catalog()),
    ):
        path = tmp_path / '{}.json'.format(name)
        path.write_text(json.dumps(value), encoding='utf-8')
        paths[name] = path
    return paths


def _prepared(tmp_path, mode='full', pillars=None, repository=None):
    paths = _write_inputs(tmp_path)
    output = tmp_path / 'review'
    packet = prepare_review(
        paths['summary'],
        paths['api'],
        BUNDLED_CATALOG,
        output,
        mode=mode,
        pillars=pillars,
        repository=repository,
        workload_name='Payments workload',
        business_criticality='high',
        offline=True,
    )
    review = json.loads((output / 'wa-review.template.json').read_text(encoding='utf-8'))
    return packet, review, output, paths


def _complete(review):
    completed = copy.deepcopy(review)
    completed['review_date'] = '2026-01-01'
    for item in completed['questions']:
        item.update({
            'status': 'Implemented',
            'risk': None,
            'evidence': [{
                'provenance': 'Verified live',
                'detail': 'api-full.json: ec2/SyntheticCheck',
                'explicit_negative': False,
            }],
            'rationale': 'The declared evidence demonstrates the practice.',
        })
    for item in completed['best_practices']:
        item.update({
            'status': 'Implemented',
            'risk': None,
            'evidence': [{
                'provenance': 'Verified live',
                'detail': 'api-full.json: ec2/SyntheticCheck',
                'explicit_negative': False,
            }],
            'rationale': 'The declared evidence demonstrates the best practice.',
            'recommendation': 'Keep the control under version control.',
        })
    for item in completed['scorecard']:
        item.update({
            'score': 4,
            'key_strength': 'Controls are versioned.',
            'key_gap': 'Runtime verification remains manual.',
        })
    completed['report']['executive_summary'] = {
        'summary': 'The workload has consistent preventive controls.',
        'overall_maturity': 4,
    }
    completed['report']['architecture'] = {
        'summary': 'Requests enter a service and are stored in a managed data store.',
        'mermaid': 'flowchart LR\n  user[User] --> service[Service]',
    }
    completed['report']['tradeoffs'] = ['Additional logging increases storage cost.']
    completed['report']['eisenhower_priorities'] = {
        'do_first': [], 'plan': [], 'delegate': [], 'defer': [],
    }
    completed['report']['remediation_plan'] = []
    completed['report']['next_steps'] = ['Revalidate evidence next quarter.']
    return completed


def _finding(risk='High'):
    return {
        'finding_id': 'F-001',
        'title': 'Test finding',
        'description': 'A control has an evidence-backed gap.',
        'status': 'Partially Implemented',
        'impact': 'Severe',
        'likelihood': 'Medium',
        'risk': risk,
        'partition_applicability': 'Partition-neutral',
        'evidence': [{
            'provenance': 'Verified live',
            'detail': 'api-full.json: ec2/SyntheticCheck',
            'explicit_negative': False,
        }],
        'recommendation': 'Add the missing control.',
        'effort': 'Two days',
        'remediation': {
            'steps': [
                'Enable the control in a test account through IaC.',
                'Roll the change out to production after approval.',
            ],
            'verification': 'Re-run the scanner check and confirm it passes.',
            'rollback': 'Revert the IaC change set.',
            'references': ['https://docs.amazonaws.cn/en_us/wellarchitected/latest/framework/welcome.html'],
        },
        'question_id': 'SEC01',
        'bp_id': 'SEC01-BP01',
    }


def _mark_security_gap(review):
    security_question = next(item for item in review['questions'] if item['question_id'] == 'SEC01')
    security_question.update({
        'status': 'Partially Implemented',
        'risk': 'High',
        'evidence': _finding()['evidence'],
        'rationale': 'The synthetic live check reports a gap.',
    })
    security_bp = next(item for item in review['best_practices'] if item['bp_id'] == 'SEC01-BP01')
    security_bp.update({
        'status': 'Partially Implemented',
        'risk': 'High',
        'evidence': _finding()['evidence'],
        'rationale': 'The synthetic live check reports a gap.',
        'recommendation': 'Add the missing control.',
    })
    review['findings'] = [_finding()]
    review['report']['eisenhower_priorities']['plan'] = ['F-001']
    review['report']['remediation_plan'] = [{
        'finding_id': 'F-001',
        'phase': 'foundation',
        'partition_applicability': 'Partition-neutral',
        'action': 'Add the missing control.',
        'smart_goal': 'Deploy and verify the control within 14 days.',
        'owner': 'Platform team',
        'effort': 'Two days',
    }]
    return review


def test_prepare_review_writes_deterministic_safe_packet_and_templates(tmp_path):
    repository = tmp_path / 'repository'
    repository.mkdir()
    (repository / 'template.yaml').write_text('Resources: {}\n', encoding='utf-8')
    outside = tmp_path / 'outside.tf'
    outside.write_text('secret = "must-not-be-read"\n', encoding='utf-8')
    (repository / 'outside.tf').symlink_to(outside)

    packet, review, output, paths = _prepared(tmp_path, repository=repository)

    assert packet['vocabulary']['statuses'] == list(STATUSES)
    assert packet['vocabulary']['evidence_provenance'] == list(EVIDENCE_PROVENANCE)
    assert packet['scope']['regions'] == ['cn-north-1', 'cn-northwest-1']
    assert packet['scope']['partition'] == 'aws-cn'
    assert packet['corpus']['provenance']['retrieval_method'] == 'provided_or_bundled_catalog'
    assert packet['corpus']['questions'][0]['interview_domains']
    assert packet['corpus']['counts'] == {
        'areas': 7, 'questions': 57, 'best_practices': 261,
    }
    assert packet['scope']['repository']['files'] == [{
        'path': 'template.yaml',
        'sha256': hashlib.sha256(b'Resources: {}\n').hexdigest(),
        'size_bytes': 14,
        'line_count': 1,
    }]
    assert packet['scope']['repository']['skipped_outside_symlinks'] == ['outside.tf']
    packet_text = (output / 'review-packet.json').read_text(encoding='utf-8')
    assert 'resource-name-that-must-not-leak' not in packet_text
    assert 'i-secret' not in packet_text
    assert packet['inputs']['api_full']['sha256'] == hashlib.sha256(paths['api'].read_bytes()).hexdigest()
    assert review['mode'] == 'full'
    assert {path.name for path in output.iterdir()} == {
        'review-packet.json',
        'interview-questionnaire.md',
        'interview-answers.template.json',
        'wa-review.template.json',
        'corpus-source.json',
    }
    assert output.stat().st_mode & 0o777 == 0o700
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in output.iterdir())

    first_packet = packet_text
    prepare_review(
        paths['summary'], paths['api'], BUNDLED_CATALOG, output,
        repository=repository,
        workload_name='Payments workload',
        business_criticality='high',
        offline=True,
    )
    assert (output / 'review-packet.json').read_text(encoding='utf-8') == first_packet


def test_validate_review_accepts_complete_full_review(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)

    assert validate_review(_complete(review), packet) is True


def test_validate_review_rejects_missing_best_practice(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    removed = review['best_practices'].pop()['bp_id']

    with pytest.raises(ReviewValidationError, match='missing IDs: {}'.format(removed)):
        validate_review(review, packet)


def test_validate_review_rejects_bad_status(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['questions'][0]['status'] = 'Mostly Implemented'

    with pytest.raises(ReviewValidationError, match='illegal status'):
        validate_review(review, packet)


def test_validate_review_rejects_not_implemented_without_negative_evidence(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['best_practices'][0].update({
        'status': 'Not Implemented',
        'risk': 'Medium',
        'evidence': [{
            'provenance': 'Not observed within declared scope',
            'detail': 'The supplied files do not mention this control.',
            'explicit_negative': False,
        }],
    })

    with pytest.raises(ReviewValidationError, match='without explicit negative evidence'):
        validate_review(review, packet)


def test_validate_review_rejects_risk_matrix_mismatch(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['findings'] = [_finding(risk='Low')]
    review['report']['eisenhower_priorities']['plan'] = ['F-001']

    with pytest.raises(ReviewValidationError, match='risk matrix mismatch: expected High'):
        validate_review(review, packet)


def test_validate_review_rejects_implemented_with_indeterminate_evidence(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['questions'][0]['evidence'] = [{
        'provenance': 'Cannot determine',
        'detail': 'No evidence is available.',
        'explicit_negative': False,
    }]

    with pytest.raises(ReviewValidationError, match='cannot be Implemented with indeterminate evidence'):
        validate_review(review, packet)


def test_validate_review_rejects_code_citation_outside_frozen_inventory(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['questions'][0]['evidence'] = [{
        'provenance': 'Observed in code/IaC',
        'detail': 'outside.py:1',
        'explicit_negative': False,
    }]

    with pytest.raises(ReviewValidationError, match='outside the frozen repository inventory'):
        validate_review(review, packet)


def test_validate_review_rejects_mutated_lens_snapshot(tmp_path):
    paths = _write_inputs(tmp_path)
    lens = {
        'valid': True,
        'validation_errors': [],
        'lens_name': 'Synthetic Lens',
        'source': {
            'url': 'https://docs.aws.amazon.com/wellarchitected/latest/test-lens/',
            'retrieved_at': '2026-01-01T00:00:00Z',
            'sha256': 'c' * 64,
        },
        'counts': {'areas': 1, 'questions': 2, 'best_practices': 2},
        'areas': [{'area_id': 'lens', 'area_name': 'Lens Area'}],
        'questions': [
            {'question_id': 'LENS01', 'question_title': 'One', 'area_id': 'lens'},
            {'question_id': 'LENS02', 'question_title': 'Two', 'area_id': 'lens'},
        ],
        'best_practices': [
            {'bp_id': 'LENS01-BP01', 'bp_title': 'One', 'question_id': 'LENS01', 'area_id': 'lens'},
            {'bp_id': 'LENS02-BP01', 'bp_title': 'Two', 'question_id': 'LENS02', 'area_id': 'lens'},
        ],
    }
    lens_path = tmp_path / 'lens.json'
    lens_path.write_text(json.dumps(lens))
    output = tmp_path / 'review'
    packet = prepare_review(paths['summary'], paths['api'], None, output, mode='lens', lens_manifest=lens_path)
    review = _complete(json.loads((output / 'wa-review.template.json').read_text()))
    snapshot_path = output / 'corpus-source.json'
    snapshot = json.loads(snapshot_path.read_text())
    snapshot['manifest']['questions'].pop()
    snapshot['manifest']['best_practices'].pop()
    snapshot['manifest']['counts']['questions'] -= 1
    snapshot['manifest']['counts']['best_practices'] -= 1
    snapshot_path.write_text(json.dumps(snapshot))
    packet['inputs']['corpus_source']['sha256'] = hashlib.sha256(snapshot_path.read_bytes()).hexdigest()
    packet['corpus']['questions'].pop()
    packet['corpus']['best_practices'].pop()
    packet['corpus']['counts']['questions'] -= 1
    packet['corpus']['counts']['best_practices'] -= 1
    review['questions'].pop()
    review['best_practices'].pop()
    review['scorecard'][0]['questions_assessed'] -= 1
    review['packet_sha256'] = _semantic_sha256(packet)

    with pytest.raises(ReviewValidationError, match='lens snapshot differs from the bound external manifest'):
        validate_review(review, packet)


def test_validate_review_rejects_relabelled_mode_and_partition(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    packet = copy.deepcopy(packet)
    packet['mode'] = 'bogus'
    packet['scope']['partition'] = 'aws'
    review['mode'] = 'bogus'
    review['packet_sha256'] = _semantic_sha256(packet)

    with pytest.raises(ReviewValidationError) as error:
        validate_review(review, packet)

    message = str(error.value)
    assert 'unsupported mode' in message
    assert 'partition does not match its Regions' in message


def test_validate_review_rejects_mutated_offline_source_snapshot(tmp_path):
    packet, review, output, _ = _prepared(tmp_path)
    snapshot_path = output / 'corpus-source.json'
    snapshot = json.loads(snapshot_path.read_text())
    snapshot['catalog']['best_practices'].pop()
    snapshot['catalog']['counts']['best_practices'] -= 1
    snapshot_path.write_text(json.dumps(snapshot))
    packet = copy.deepcopy(packet)
    packet['inputs']['corpus_source']['sha256'] = hashlib.sha256(snapshot_path.read_bytes()).hexdigest()
    packet['corpus']['best_practices'].pop()
    packet['corpus']['counts']['best_practices'] -= 1
    review = _complete(review)
    review['best_practices'].pop()
    review['packet_sha256'] = _semantic_sha256(packet)

    with pytest.raises(ReviewValidationError, match='offline snapshot differs from the bound bundled catalog'):
        validate_review(review, packet)


def test_validate_review_rejects_malformed_code_line_range(tmp_path):
    repository = tmp_path / 'repository'
    repository.mkdir()
    (repository / 'app.py').write_text('line one\nline two\n', encoding='utf-8')
    packet, review, _, _ = _prepared(tmp_path, repository=repository)
    review = _complete(review)
    review['questions'][0]['evidence'] = [{
        'provenance': 'Observed in code/IaC',
        'detail': 'app.py:1-2-999999',
        'explicit_negative': False,
    }]

    with pytest.raises(ReviewValidationError, match='must cite a repository path and line'):
        validate_review(review, packet)


def test_validate_review_rejects_code_line_range_outside_frozen_file(tmp_path):
    repository = tmp_path / 'repository'
    repository.mkdir()
    (repository / 'app.py').write_text('line one\nline two\n', encoding='utf-8')
    packet, review, _, _ = _prepared(tmp_path, repository=repository)
    review = _complete(review)
    review['questions'][0]['evidence'] = [{
        'provenance': 'Observed in code/IaC',
        'detail': 'app.py:1-999999',
        'explicit_negative': False,
    }]

    with pytest.raises(ReviewValidationError, match='line range outside the frozen file'):
        validate_review(review, packet)


def test_validate_review_requires_finding_at_question_risk_floor(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    security_question = next(item for item in review['questions'] if item['question_id'] == 'SEC01')
    security_question['risk'] = 'Critical'

    with pytest.raises(ReviewValidationError, match='Question SEC01 finding coverage does not match its status/risk'):
        validate_review(review, packet)


def test_validate_review_rejects_unverified_china_remediation(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    review['report']['remediation_plan'][0]['partition_applicability'] = 'Requires verification'

    with pytest.raises(ReviewValidationError, match='not validated for the target partition'):
        validate_review(review, packet)


def test_catalog_validation_rejects_missing_provenance():
    catalog = _catalog()
    catalog.pop('source')

    with pytest.raises(ValueError, match='source provenance'):
        _catalog_corpus(catalog)


def test_validate_review_rejects_packet_corpus_truncated_from_bound_source(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    packet = copy.deepcopy(packet)
    packet['corpus']['best_practices'].pop()
    packet['corpus']['counts']['best_practices'] -= 1
    review = _complete(review)
    review['best_practices'].pop()
    review['packet_sha256'] = _semantic_sha256(packet)

    with pytest.raises(ReviewValidationError, match='does not match the bound validated source'):
        validate_review(review, packet)


def test_validate_review_rejects_unknown_live_evidence_reference(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['questions'][0]['evidence'][0]['detail'] = 'api-full.json: ec2/InventedCheck'

    with pytest.raises(ReviewValidationError, match='unknown frozen live-evidence reference'):
        validate_review(review, packet)


def test_validate_review_enforces_question_rollup_and_risk_floor(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    security_question = next(item for item in review['questions'] if item['question_id'] == 'SEC01')
    security_question['status'] = 'Not Applicable'
    security_question['risk'] = None

    with pytest.raises(ReviewValidationError) as error:
        validate_review(review, packet)

    assert 'status must roll up to Partially Implemented' in str(error.value)


def test_lens_mode_requires_external_manifest(tmp_path):
    paths = _write_inputs(tmp_path)

    with pytest.raises(ValueError, match='requires an external validated lens manifest'):
        prepare_review(
            paths['summary'], paths['api'], None, tmp_path / 'review', mode='lens'
        )


def test_validate_review_rejects_unavailable_partition_finding_in_plan(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    review['findings'][0]['partition_applicability'] = 'Unavailable in target partition'
    review['findings'][0]['partition_evidence'] = 'AWS China service availability documentation.'
    review['report']['remediation_plan'][0]['partition_applicability'] = 'Unavailable in target partition'

    with pytest.raises(ReviewValidationError) as error:
        validate_review(review, packet)

    assert 'must be deferred' in str(error.value)
    assert 'remediation is not validated for the target partition' in str(error.value)


@pytest.mark.parametrize('selector', ['sec', 'Security'])
def test_pillar_mode_filters_by_exact_area_id_or_name(tmp_path, selector):
    packet, review, _, _ = _prepared(tmp_path, mode='pillar', pillars=[selector])

    assert [item['area_id'] for item in packet['corpus']['areas']] == ['sec']
    assert len(packet['corpus']['questions']) == 11
    assert {item['area_id'] for item in packet['corpus']['questions']} == {'sec'}
    assert len(packet['corpus']['best_practices']) == 52
    assert {item['area_id'] for item in packet['corpus']['best_practices']} == {'sec'}
    assert validate_review(_complete(review), packet) is True


def test_quick_mode_freezes_and_validates_every_question_without_bp_ledger(tmp_path):
    packet, review, output, _ = _prepared(tmp_path, mode='quick')
    review = _complete(review)

    assert packet['corpus']['counts']['questions'] == 57
    assert packet['corpus']['best_practices'] == []
    assert validate_review(review, packet) is True
    destination = output / 'quick-review.md'
    render_review(review, packet, destination)
    quick = destination.read_text(encoding='utf-8')
    assert 'Full BP Ledger' not in quick and '## Best Practices with Gaps' not in quick


def test_lens_mode_accepts_external_manifest(tmp_path):
    paths = _write_inputs(tmp_path)
    lens = {
        'valid': True,
        'validation_errors': [],
        'lens_name': 'Synthetic Lens',
        'source': {
            'url': 'https://docs.aws.amazon.com/wellarchitected/latest/test-lens/',
            'retrieved_at': '2026-01-01T00:00:00Z',
            'sha256': 'b' * 64,
        },
        'counts': {'areas': 1, 'questions': 1, 'best_practices': 1},
        'areas': [{'area_id': 'lens', 'area_name': 'Lens Area'}],
        'questions': [
            {'question_id': 'LENS01', 'question_title': 'Lens question', 'area_id': 'lens'},
        ],
        'best_practices': [{
            'bp_id': 'LENS01-BP01',
            'bp_title': 'Lens best practice',
            'question_id': 'LENS01',
            'area_id': 'lens',
        }],
    }
    lens_path = tmp_path / 'lens.json'
    lens_path.write_text(json.dumps(lens), encoding='utf-8')
    output = tmp_path / 'review'

    packet = prepare_review(
        paths['summary'], paths['api'], None, output,
        mode='lens', lens_manifest=lens_path,
    )
    review = json.loads((output / 'wa-review.template.json').read_text(encoding='utf-8'))

    assert packet['workload']['lens'] == 'Synthetic Lens'
    assert [item['question_id'] for item in packet['corpus']['questions']] == ['LENS01']
    assert packet['inputs']['lens_manifest']['path'] == str(lens_path.resolve())
    assert validate_review(_complete(review), packet) is True


def test_validate_review_rejects_gap_without_risk_or_finding(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _complete(review)
    review['best_practices'][0].update({
        'status': 'Partially Implemented',
        'risk': None,
    })

    with pytest.raises(ReviewValidationError) as error:
        validate_review(review, packet)

    message = str(error.value)
    assert 'requires a risk level' in message
    assert 'Risk-assigned BP gaps are not covered by findings' in message


def test_renderer_writes_all_required_sections(tmp_path):
    packet, review, output, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    destination = output / 'wa-review.md'

    assert render_review(review, packet, destination) == str(destination.resolve())
    markdown = destination.read_text(encoding='utf-8')
    assert 'Status distribution:' in markdown
    assert 'Corpus retrieved at:' in markdown
    assert '**Date**: 2026-01-01' in markdown
    assert 'Partition-neutral' in markdown
    for heading in (
        '# Well-Architected Review: Payments workload',
        '**Classification: CONFIDENTIAL**',
        '## Coverage Audit',
        '## Executive Summary',
        '## Architecture Overview',
        '```mermaid',
        '## Pillar Scorecard',
        '## Per-Question Assessment',
        '| `OPS01` |',
        '| `SEC01` |',
        '## Best Practices with Gaps',
        '## Appendix A: Full BP Ledger',
        'OPS01-BP01',
        'SEC01-BP01',
        '## Critical and High Risk Findings',
        '## Medium Risk Findings',
        '## Low Risk Findings',
        '## Cross-Pillar Trade-offs',
        '## Prioritize Improvements — Eisenhower Matrix',
        '## Prioritized Remediation Plan',
        '## Next Steps',
    ):
        assert heading in markdown


def test_findings_require_actionable_remediation(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    del review['findings'][0]['remediation']
    with pytest.raises(ReviewValidationError, match='missing remediation'):
        validate_review(review, packet)

    review['findings'][0]['remediation'] = {
        'steps': [], 'verification': '', 'rollback': 'Revert.', 'references': ['http://insecure.example'],
    }
    with pytest.raises(ReviewValidationError) as error:
        validate_review(review, packet)
    message = str(error.value)
    assert 'remediation.steps must be a non-empty array' in message
    assert 'remediation is missing verification' in message
    assert 'https:// URLs' in message


def test_renderer_writes_english_and_chinese_reports_with_remediation(tmp_path):
    packet, review, output, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    destination = output / 'wa-review.md'

    render_review(review, packet, destination)

    english = destination.read_text(encoding='utf-8')
    chinese = (output / 'wa-review.zh-CN.md').read_text(encoding='utf-8')
    assert '**Remediation steps**' in english
    assert '1. Enable the control in a test account through IaC.' in english
    assert '- **Verification**: Re-run the scanner check and confirm it passes.' in english
    assert '- **Rollback**: Revert the IaC change set.' in english
    assert '# Well-Architected 评审：Payments workload' in chinese
    assert '**整改步骤**' in chinese and '- **回滚方案**: Revert the IaC change set.' in chinese
    assert '## 严重和高风险发现' in chinese and '部分实现' in chinese
    assert '`wa-review.md`' in chinese


def test_renderer_can_write_a_single_language(tmp_path):
    packet, review, output, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    destination = output / 'only-zh.md'
    written = render_review(review, packet, destination, languages=('zh-CN',))
    assert written.endswith('only-zh.zh-CN.md')
    assert not destination.exists()


def test_renderer_is_compact_and_keeps_every_bp_in_the_appendix(tmp_path):
    packet, review, output, _ = _prepared(tmp_path)
    review = _mark_security_gap(_complete(review))
    review['findings'][0]['evidence'] = [dict(review['findings'][0]['evidence'][0]) for _ in range(5)]
    undetermined = next(item for item in review['questions'] if item['question_id'] == 'OPS01')
    undetermined.update({'status': 'Cannot Determine', 'risk': None, 'evidence': [{
        'provenance': 'Cannot determine', 'detail': 'No evidence.', 'explicit_negative': False}]})
    for bp in review['best_practices']:
        if bp['bp_id'].startswith('OPS01-'):
            bp.update({'status': 'Cannot Determine', 'risk': None, 'evidence': undetermined['evidence']})
    destination = output / 'wa-review.md'
    render_review(review, packet, destination)
    markdown = destination.read_text(encoding='utf-8')
    body, appendix = markdown.split('## Appendix A: Full BP Ledger')
    assert '### OPS01' not in markdown and '### SEC01 —' not in markdown
    assert '**Cannot Determine (1 questions)**: `OPS01`' in body
    assert '| `SEC01-BP01` | ' in body and '`F-001`' in body.split('## Best Practices with Gaps')[1].split('##')[0]
    assert all('`{}`'.format(bp['bp_id']) in appendix for bp in packet['corpus']['best_practices'])
    assert '; 2 more in wa-review.json' in body
    assert '- **Risk**: High (impact Severe × likelihood Medium) · **Status**: Partially Implemented' in body
    chinese = (output / 'wa-review.zh-CN.md').read_text(encoding='utf-8')
    assert '## 附录 A：最佳实践完整清单' in chinese and '**无法判断（1 题）**：`OPS01`' in chinese


def test_architecture_accepts_mermaid_or_legacy_plantuml(tmp_path):
    packet, review, output, _ = _prepared(tmp_path)
    review = _complete(review)
    review['report']['architecture'] = {'summary': 'Legacy diagram.', 'plantuml': '@startuml\nA -> B\n@enduml'}
    assert validate_review(review, packet) is True
    render_review(review, packet, output / 'legacy.md', languages=('en',))
    assert '```plantuml' in (output / 'legacy.md').read_text(encoding='utf-8')
    review['report']['architecture'] = {'summary': 'Bad diagram.', 'mermaid': 'not a diagram'}
    with pytest.raises(ReviewValidationError, match='Mermaid diagram type'):
        validate_review(review, packet)
    review['report']['architecture'] = {'summary': 'No diagram.'}
    with pytest.raises(ReviewValidationError, match='mermaid \\(preferred\\) or plantuml'):
        validate_review(review, packet)
    template = json.loads((output / 'wa-review.template.json').read_text(encoding='utf-8'))
    assert template['report']['architecture']['mermaid'].startswith('flowchart')


# Security Agent f-e4552ba4: citations were resolved against the packet's own
# evidence index and repository inventory, so editing them and recomputing
# packet_sha256 let invented check IDs and files pass.
def test_validate_review_rejects_invented_scanner_check_in_packet_index(tmp_path):
    packet, review, _, _ = _prepared(tmp_path)
    packet = copy.deepcopy(packet)
    packet['scope']['evidence_index']['scanner_checks'].append('ec2/InventedCheck')
    review = _complete(review)
    review['questions'][0]['evidence'][0]['detail'] = 'api-full.json: ec2/InventedCheck'
    review['packet_sha256'] = _semantic_sha256(packet)
    with pytest.raises(ReviewValidationError, match='evidence index does not match the bound scan inputs'):
        validate_review(review, packet)


def test_validate_review_rejects_invented_file_in_packet_inventory(tmp_path):
    repository = tmp_path / 'repo'
    repository.mkdir()
    (repository / 'main.tf').write_text('resource "x" "y" {}\n', encoding='utf-8')
    packet, review, _, _ = _prepared(tmp_path, repository=repository)
    packet = copy.deepcopy(packet)
    packet['scope']['repository']['files'].append(
        {'path': 'invented.tf', 'sha256': '0' * 64, 'size_bytes': 1, 'line_count': 99})
    review = _complete(review)
    review['questions'][0]['evidence'] = [{
        'provenance': 'Observed in code/IaC', 'detail': 'invented.tf:10', 'explicit_negative': False,
    }]
    review['packet_sha256'] = _semantic_sha256(packet)
    with pytest.raises(ReviewValidationError, match='Declared repository changed after packet creation'):
        validate_review(review, packet)


def test_validate_review_rejects_repository_changed_after_prepare(tmp_path):
    repository = tmp_path / 'repo'
    repository.mkdir()
    (repository / 'main.tf').write_text('resource "x" "y" {}\n', encoding='utf-8')
    packet, review, _, _ = _prepared(tmp_path, repository=repository)
    (repository / 'main.tf').write_text('resource "x" "y" {}\n# edited\n', encoding='utf-8')
    with pytest.raises(ReviewValidationError, match='Declared repository changed after packet creation'):
        validate_review(_complete(review), packet)


def test_validate_review_accepts_unchanged_repository(tmp_path):
    repository = tmp_path / 'repo'
    repository.mkdir()
    (repository / 'main.tf').write_text('resource "x" "y" {}\n', encoding='utf-8')
    packet, review, _, _ = _prepared(tmp_path, repository=repository)
    assert validate_review(_complete(review), packet) is True
