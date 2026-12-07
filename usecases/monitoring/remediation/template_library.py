"""Versioned remediation template library (design 6.4). Loading, parameter validation and the library CI checks.

There is no execution code here: phase 4C (approval and execution) is blocked on open question Q8. The library is the
only source of templates a future pipeline may run; the model picks an entry and fills parameters, nothing more.

Entry layout: ``templates/<template_id>/<version>/{template.yml, schema.json, meta.json}``.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent / 'templates'
TEMPLATE_ID = re.compile(r'^[a-z0-9]+(-[a-z0-9]+)*$')
VERSION = re.compile(r'^v[0-9]+$')
CHANGE_SET_TYPES = {'CREATE', 'UPDATE', 'IMPORT'}
RISK_LEVELS = ('low', 'medium', 'high')
PARTITIONS = ('aws', 'aws-cn')

FORBIDDEN_TYPE_PREFIXES = ('AWS::IAM::', 'Custom::', 'AWS::Serverless::')
FORBIDDEN_TYPES = {'AWS::CloudFormation::CustomResource', 'AWS::CloudFormation::Stack', 'AWS::CloudFormation::Macro'}
FORBIDDEN_KEYS = {'Transform': 'Transform', 'Fn::Transform': 'Fn::Transform', 'ZipFile': 'Lambda inline code (ZipFile)'}
PARTITION_LITERALS = re.compile(r'arn:aws(-cn|-us-gov)?:|amazonaws\.com')
META_FIELDS = ('template_id', 'version', 'title', 'check_ids', 'change_set_types', 'requires_import', 'iam_actions',
               'resource_types', 'partitions', 'verified_partitions', 'risk_floor')


class _CfnLoader(yaml.SafeLoader):
    """SafeLoader that understands CloudFormation short-form tags (!Ref, !Sub, !GetAtt, ...)."""


def _tag(loader, suffix, node):
    name = 'Ref' if suffix == 'Ref' else ('Fn::' + suffix)
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
        if suffix == 'GetAtt':
            value = value.split('.', 1)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {name: value}


_CfnLoader.add_multi_constructor('!', _tag)


def parse_template(text: str) -> dict:
    data = yaml.load(text, Loader=_CfnLoader)  # noqa: S506 - SafeLoader subclass
    if not isinstance(data, dict):
        raise ValueError('template is not a mapping')
    return data


@dataclass(frozen=True)
class Entry:
    template_id: str
    version: str
    template_text: str
    template: dict
    schema: dict
    meta: dict

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.template_text.encode('utf-8')).hexdigest()

    @property
    def key(self) -> str:
        return '{}@{}'.format(self.template_id, self.version)


def load_library(root: Optional[Path] = None) -> Dict[str, Entry]:
    """Return {'<id>@<version>': Entry}."""
    root = Path(root) if root else ROOT
    entries = {}
    for template_file in sorted(root.glob('*/*/template.yml')):
        directory = template_file.parent
        text = template_file.read_text(encoding='utf-8')
        entry = Entry(template_id=directory.parent.name, version=directory.name, template_text=text,
                      template=parse_template(text), schema=json.loads((directory / 'schema.json').read_text()),
                      meta=json.loads((directory / 'meta.json').read_text()))
        entries[entry.key] = entry
    return entries


def get_entry(library: Dict[str, Entry], template_id: str, version: str) -> Optional[Entry]:
    return library.get('{}@{}'.format(template_id, version))


def validate_parameters(entry: Entry, parameters: Any) -> List[str]:
    """Schema errors for model-supplied parameters. Unknown keys, wrong types and out-of-range values are rejected."""
    if not isinstance(parameters, dict):
        return ['parameters must be an object']
    validator = Draft202012Validator(entry.schema)
    return sorted('{}: {}'.format('/'.join(str(p) for p in e.absolute_path) or '(root)', e.message[:200])
                  for e in validator.iter_errors(parameters))


def _walk(node: Any) -> Iterator[Any]:
    yield node
    if isinstance(node, dict):
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def template_resource_types(template: dict) -> List[str]:
    return sorted({r.get('Type', '') for r in (template.get('Resources') or {}).values() if isinstance(r, dict)})


def check_entry(entry: Entry) -> List[str]:
    """Library CI (design 6.4). Returns a list of problems; empty means the entry may ship."""
    problems = []
    meta, template = entry.meta, entry.template
    if not TEMPLATE_ID.match(entry.template_id) or not VERSION.match(entry.version):
        problems.append('bad directory name {}/{}'.format(entry.template_id, entry.version))
    for field in META_FIELDS:
        if field not in meta:
            problems.append('meta.json missing {}'.format(field))
    if problems:
        return problems
    if meta['template_id'] != entry.template_id or meta['version'] != entry.version:
        problems.append('meta.json id/version differ from the directory')
    if not meta['change_set_types'] or not set(meta['change_set_types']) <= CHANGE_SET_TYPES:
        problems.append('bad change_set_types')
    if meta['risk_floor'] not in RISK_LEVELS:
        problems.append('bad risk_floor')
    if not set(meta['partitions']) <= set(PARTITIONS) or not meta['partitions']:
        problems.append('partitions must be a non-empty subset of {}'.format(PARTITIONS))
    if not set(meta['verified_partitions']) <= set(meta['partitions']):
        problems.append('verified_partitions must be a subset of partitions')
    if not meta['iam_actions'] or any(not re.fullmatch(r'[a-z0-9-]+:[A-Za-z0-9*]+', a) for a in meta['iam_actions']):
        problems.append('iam_actions must list explicit service:Action names')

    for resource_type in template_resource_types(template):
        if resource_type in FORBIDDEN_TYPES or resource_type.startswith(FORBIDDEN_TYPE_PREFIXES):
            problems.append('forbidden resource type {}'.format(resource_type))
    if sorted(meta['resource_types']) != template_resource_types(template):
        problems.append('meta.resource_types must equal the template resource types')
    for node in _walk(template):
        if isinstance(node, dict):
            for key, reason in FORBIDDEN_KEYS.items():
                if key in node:
                    problems.append('forbidden: {}'.format(reason))
    if PARTITION_LITERALS.search(entry.template_text):
        problems.append('hard-coded partition or domain literal (use AWS::Partition / AWS::URLSuffix)')

    parameters = template.get('Parameters') or {}
    properties = (entry.schema.get('properties') or {})
    if set(parameters) != set(properties):
        problems.append('schema.json properties must equal template Parameters')
    if entry.schema.get('additionalProperties') is not False:
        problems.append('schema.json must set additionalProperties: false')
    if sorted(entry.schema.get('required', [])) != sorted(n for n, p in parameters.items() if 'Default' not in p):
        problems.append('schema.json required must list the parameters without a default')
    for name, rule in properties.items():
        kind = rule.get('type')
        bounded = 'enum' in rule or ('minimum' in rule and 'maximum' in rule)
        if kind == 'string' and not ('enum' in rule or ('pattern' in rule and 'maxLength' in rule)):
            problems.append('parameter {} needs a pattern with maxLength, or an enum'.format(name))
        elif kind in ('integer', 'number') and not bounded:
            problems.append('parameter {} needs an enum or a minimum and maximum'.format(name))
        elif kind not in ('string', 'integer', 'number'):
            problems.append('parameter {} has an unsupported type'.format(name))
    return problems


def check_library(root: Optional[Path] = None) -> Dict[str, List[str]]:
    return {key: check_entry(entry) for key, entry in load_library(root).items()}


def cfn_role_actions(library: Dict[str, Entry], enabled: List[str]) -> List[str]:
    """Union of the IAM actions the enabled entries declare (input for the 4C CfnRole; not used until 4C starts)."""
    return sorted({a for key, e in library.items() if e.template_id in enabled for a in e.meta['iam_actions']})


if __name__ == '__main__':
    results = check_library()
    for key, problems in results.items():
        print(key, 'OK' if not problems else problems)
    raise SystemExit(1 if any(results.values()) else 0)
