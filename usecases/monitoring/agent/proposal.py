"""Remediation proposal schema, backend re-validation, risk correction and partition labeling (design 6).

The agent returns a ``ProposalDraft``. The portal backend calls ``finalize`` with its own validator results: nothing the
agent says about validation is trusted. There is no execution code (4C is blocked on Q8).
"""

import re
import sys
from pathlib import Path
from typing import Callable, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

_HERE = Path(__file__).resolve().parent
for candidate in (_HERE / 'remediation', _HERE.parent / 'remediation'):  # bundled copy, then repository layout
    if (candidate / 'template_library.py').is_file():
        sys.path.insert(0, str(candidate))
        break
import template_library  # noqa: E402

RISK = ('low', 'medium', 'high')
ACCOUNT = r'^\d{12}$'
REGION = r'^[a-z]{2}(?:-[a-z]+)+-\d+$'
STACK_NAME = r'^[A-Za-z][A-Za-z0-9-]{0,127}$'
MAX_ARTIFACT_CHARS = 20000
MAX_VALIDATOR_ROUNDS = 3  # design 6.1 (draft_proposal retries)

VERIFIED = 'Verified in target partition'
NEUTRAL = 'Partition-neutral'


class Target(BaseModel):
    partition: Literal['aws', 'aws-cn']
    account_id: str = Field(pattern=ACCOUNT)
    region: str = Field(pattern=REGION)
    resources: List[str] = Field(default_factory=list, max_length=50)


class Artifact(BaseModel):
    type: Literal['cli', 'cloudformation', 'cdk', 'terraform']
    content: str = Field(max_length=MAX_ARTIFACT_CHARS)


class Execution(BaseModel):
    template_id: str
    template_version: str
    parameters: dict
    stack_name: str = Field(pattern=STACK_NAME)
    change_set_type: Literal['CREATE', 'UPDATE', 'IMPORT']


class ProposalDraft(BaseModel):
    """What the model submits through draft_proposal. Identity, validation and status are filled by the backend."""
    finding_ids: List[str] = Field(min_length=1, max_length=50)
    target: Target
    summary: str = Field(max_length=2000)
    steps: List[str] = Field(max_length=30)
    impact: str = Field(max_length=2000)
    rollback: str = Field(max_length=2000)
    risk_level: Literal['low', 'medium', 'high']
    artifacts: List[Artifact] = Field(default_factory=list, max_length=10)
    execution: Optional[Execution] = None


# --- risk correction (design 6.2) -------------------------------------------------------------------------------------
# shortcut: keyword rules over the proposal text. They can only raise the level, so a miss leaves the model's own
# estimate in place; replace with structured change analysis when 4C produces real change sets.
RISK_RULES = (
    ('iam', re.compile(r'AWS::IAM::|\biam\b|\bassume-?role\b|trust policy|\bsts:', re.I)),
    ('network_ingress', re.compile(
        r'0\.0\.0\.0/0|::/0|security.?group|\bingress\b|authorize-security-group|\bnacl\b|network acl|public.?access', re.I)),
    ('deletion', re.compile(r'\bdelete|\bterminate|\bremove\b|\bpurge|\bdestroy|DeletionPolicy:\s*Delete|\bdrop\b', re.I)),
    ('encryption', re.compile(r'\bkms\b|encrypt|ServerSideEncryption|\bsse\b|cmk', re.I)),
)


def correct_risk(draft: ProposalDraft, library: Optional[Dict] = None) -> Dict:
    """Return {'risk_level', 'model_risk_level', 'reasons'}; never lower than the model's own level."""
    text = '\n'.join([draft.summary, draft.impact, draft.rollback, *draft.steps, *(a.content for a in draft.artifacts)])
    reasons = [name for name, pattern in RISK_RULES if pattern.search(text)]
    level = draft.risk_level
    floor = 'medium' if reasons else 'low'
    if draft.execution and library:
        entry = template_library.get_entry(library, draft.execution.template_id, draft.execution.template_version)
        if entry:
            floor = max(floor, entry.meta['risk_floor'], key=RISK.index)
            if entry.meta['risk_floor'] != 'low':
                reasons.append('template_floor')
    return {'risk_level': max(level, floor, key=RISK.index), 'model_risk_level': level, 'reasons': reasons}


# --- partition labeling (design 6.3, AGT-B3) ----------------------------------------------------------------------------
def partition_literals(text: str) -> List[str]:
    return sorted(set(m.group(0) for m in template_library.PARTITION_LITERALS.finditer(text)))


def label_partition(draft: ProposalDraft, library: Optional[Dict], verified_in_partition: bool = False) -> Optional[str]:
    """Return VERIFIED, NEUTRAL, or None. None means the proposal cannot be submitted for approval."""
    partition = draft.target.partition
    if draft.execution:
        entry = template_library.get_entry(library or {}, draft.execution.template_id, draft.execution.template_version)
        if entry is None or partition not in entry.meta['partitions']:
            return None
        return VERIFIED if partition in entry.meta['verified_partitions'] else NEUTRAL
    templates = [a for a in draft.artifacts if a.type == 'cloudformation']
    if verified_in_partition:
        return VERIFIED
    if templates and all(not partition_literals(a.content) for a in templates):
        return NEUTRAL
    return None


# --- backend re-validation -----------------------------------------------------------------------------------------------
Validator = Callable[[str, str, str], dict]  # (template_text, artifact_type, region) -> validator Lambda result


def finalize(draft: ProposalDraft, *, library: Dict, validator: Validator,
             verified_in_partition: bool = False) -> Dict:
    """Backend step: re-check the draft with the backend's own validator and library. Returns the stored fields."""
    validation = {'artifacts': [], 'execution': None, 'errors': []}
    for artifact in draft.artifacts:
        if artifact.type == 'cloudformation':
            result = validator(artifact.content, 'cloudformation', draft.target.region)
        else:
            result = {'status': 'unchecked', 'error': '{} is not validated'.format(artifact.type)}
        validation['artifacts'].append({'type': artifact.type, 'status': result.get('status', 'unchecked'),
                                        'detail': {k: v for k, v in result.items() if k != 'status'}})
    if draft.execution:
        entry = template_library.get_entry(library, draft.execution.template_id, draft.execution.template_version)
        if entry is None:
            errors = ['unknown template {}@{}'.format(draft.execution.template_id, draft.execution.template_version)]
        else:
            errors = template_library.validate_parameters(entry, draft.execution.parameters)
            if draft.execution.change_set_type not in entry.meta['change_set_types']:
                errors.append('change_set_type {} is not allowed for this template'.format(draft.execution.change_set_type))
        validation['execution'] = {'status': 'failed' if errors else 'passed', 'errors': errors}
        validation['errors'].extend(errors)
    risk = correct_risk(draft, library)
    label = label_partition(draft, library, verified_in_partition)
    failed = any(a['status'] == 'failed' for a in validation['artifacts'])
    return {'fields': draft.model_dump(), 'risk': risk, 'partition_status': label, 'validation': validation,
            'submittable': label is not None and not failed and not validation['errors']}
