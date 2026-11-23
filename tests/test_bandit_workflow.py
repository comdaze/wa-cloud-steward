from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / '.github' / 'workflows' / 'bandit.yml'


def test_bandit_workflow_is_reproducible_and_excludes_test_code():
    workflow = WORKFLOW.read_text(encoding='utf-8')

    assert "python-version: '3.12'" in workflow
    assert "'bandit[sarif]==1.8.6'" in workflow
    assert '-x ./tests,./utils/ContentEnrichment/tests' in workflow


def test_bandit_workflow_publishes_an_artifact_without_code_scanning():
    workflow = WORKFLOW.read_text(encoding='utf-8')

    assert 'actions/upload-artifact@v4' in workflow
    assert 'github/codeql-action/upload-sarif' not in workflow
    assert 'security-events:' not in workflow
