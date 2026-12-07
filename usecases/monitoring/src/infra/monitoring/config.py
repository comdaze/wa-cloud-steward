"""Deployment parameters (design 10), read from the environment by deploy.sh and app.py."""

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

ARN_PATTERN = re.compile(
    r'^arn:aws(-cn|-us-gov)?:iam::\d{12}:(role|user)/[A-Za-z0-9+=,.@_/-]*[A-Za-z0-9+=,.@_-]\*?$')
ORG_PATTERN = re.compile(r'^o-[a-z0-9]{10,32}$')
GIT_REF_PATTERN = re.compile(r'^[0-9a-f]{7,40}$')
DOMAIN_PATTERN = re.compile(r'^[a-z0-9-]+(\.[a-z0-9-]+)+$')
ROLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_+=,.@-]{1,64}$')
IMAGE_PATTERN = re.compile(r'^\d{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(\.cn)?/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$')

SCAN_TASK_ROLE_NAME = 'ServiceScreenerMonitorScanTask'
STACK_NAME = 'ServiceScreenerMonitoring'
IMAGE_STACK_NAME = 'ServiceScreenerMonitoringImage'
AUDIT_STACK_NAME = 'ServiceScreenerMonitoringAudit'


def _csv(name):
    return [item.strip() for item in os.environ.get(name, '').split(',') if item.strip()]


@dataclass
class MonitoringConfig:
    organization_id: str
    config_writer_arns: List[str]
    allowed_email_domains: List[str]
    scanner_git_ref: str
    scanner_image: str
    report_reader_arns: List[str] = field(default_factory=list)
    target_role_names: List[str] = field(default_factory=lambda: ['ServiceScreenerRole'])
    max_vcpus: int = 16
    kms_key_arn: Optional[str] = None
    vpc_id: Optional[str] = None
    subnet_ids: List[str] = field(default_factory=list)
    public_subnets: bool = True
    log_retention_days: int = 365
    audit_trail: bool = True

    @classmethod
    def from_env(cls, require_image=True):
        errors = []
        organization_id = os.environ.get('ORGANIZATION_ID', '').strip()
        if not ORG_PATTERN.fullmatch(organization_id):
            errors.append('ORGANIZATION_ID is required, e.g. o-abcdefghij')
        writers = _csv('CONFIG_WRITER_ARNS')
        if not writers or any(ARN_PATTERN.fullmatch(arn) is None for arn in writers):
            errors.append('CONFIG_WRITER_ARNS is required: comma-separated IAM role/user ARNs')
        readers = _csv('REPORT_READER_ARNS') or writers
        if any(ARN_PATTERN.fullmatch(arn) is None for arn in readers):
            errors.append('REPORT_READER_ARNS must be IAM role/user ARNs')
        domains = [d.lower() for d in _csv('ALLOWED_EMAIL_DOMAINS')]
        if not domains or any(DOMAIN_PATTERN.fullmatch(d) is None for d in domains):
            errors.append('ALLOWED_EMAIL_DOMAINS is required, e.g. example.com')
        git_ref = os.environ.get('SCANNER_GIT_REF', '').strip()
        if not GIT_REF_PATTERN.fullmatch(git_ref):
            errors.append('SCANNER_GIT_REF must be a commit SHA')
        image = os.environ.get('SCANNER_IMAGE', '').strip()
        if require_image and not IMAGE_PATTERN.fullmatch(image):
            errors.append('SCANNER_IMAGE must be an ECR image referenced by digest (deploy.sh sets it)')
        roles = _csv('TARGET_ROLE_NAMES') or ['ServiceScreenerRole']
        if any(ROLE_NAME_PATTERN.fullmatch(name) is None for name in roles):
            errors.append('TARGET_ROLE_NAMES has an invalid role name')
        try:
            max_vcpus = int(os.environ.get('MAX_VCPUS', '16'))
            if not 2 <= max_vcpus <= 256:
                raise ValueError
        except ValueError:
            errors.append('MAX_VCPUS must be an integer from 2 to 256')
            max_vcpus = 16
        try:
            retention = int(os.environ.get('LOG_RETENTION_DAYS', '365'))
        except ValueError:
            errors.append('LOG_RETENTION_DAYS must be an integer')
            retention = 365
        if errors:
            raise ValueError('; '.join(errors))
        return cls(
            organization_id=organization_id, config_writer_arns=writers, allowed_email_domains=domains,
            scanner_git_ref=git_ref, scanner_image=image, report_reader_arns=readers, target_role_names=roles,
            max_vcpus=max_vcpus, kms_key_arn=os.environ.get('KMS_KEY_ARN', '').strip() or None,
            vpc_id=os.environ.get('VPC_ID', '').strip() or None, subnet_ids=_csv('SUBNET_IDS'),
            public_subnets=os.environ.get('SUBNETS_ARE_PUBLIC', 'true').lower() in ('1', 'true', 'yes'),
            log_retention_days=retention,
            audit_trail=os.environ.get('CONFIG_AUDIT_TRAIL', 'true').lower() not in ('0', 'false', 'no'),
        )
