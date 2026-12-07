"""Identifiers, time helpers, S3 layout and partition helpers."""

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

ACCOUNT_PATTERN = re.compile(r'^\d{12}$')
REGION_PATTERN = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d+$')
RUN_ID_PATTERN = re.compile(r'^\d{8}T\d{12}Z-[0-9a-f]{8}$')
PLAN_ID_PATTERN = re.compile(r'^[A-Za-z0-9_-]{1,48}$')

RETENTION_DAYS_DETAIL = 31
RETENTION_DAYS_TREND = 365

RUN_STATUSES = ('RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED', 'TIMED_OUT')
FINDING_STATUSES = ('open', 'resolved', 'suppressed', 'out_of_scope')


def utc_now():
    return datetime.now(timezone.utc)


def iso(value):
    """ISO-8601 UTC with microseconds, so string order is time order."""
    return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def parse_iso(text):
    if not text:
        return None
    text = str(text)
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def epoch_after(days, now=None):
    return int(((now or utc_now()) + timedelta(days=days)).timestamp())


def new_run_id(now=None):
    """Same format as run_batch.new_run_id: UTC time to microseconds + 8 hex."""
    return '{}-{}'.format((now or utc_now()).strftime('%Y%m%dT%H%M%S%fZ'), uuid.uuid4().hex[:8])


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def stable_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()


def partition_of_region(region):
    if region.startswith('cn-'):
        return 'aws-cn'
    if region.startswith('us-gov-'):
        return 'aws-us-gov'
    return 'aws'


def console_host(partition):
    return 'console.amazonaws.cn' if partition == 'aws-cn' else 'console.aws.amazon.com'


def s3_object_console_url(partition, region, bucket, key):
    """Console page of an object; opening it needs a signed-in console session."""
    from urllib.parse import quote
    return 'https://{}/s3/object/{}?region={}&prefix={}'.format(
        console_host(partition), bucket, region, quote(key, safe=''))


# ---- S3 layout (design 4.5) ----

def run_prefix(run_id):
    return 'runs/{}/'.format(run_id)


def account_prefix(run_id, account_id):
    return 'runs/{}/accounts/{}/'.format(run_id, account_id)


def key_plan(run_id):
    return run_prefix(run_id) + 'plan.json'


def key_accounts(run_id):
    return run_prefix(run_id) + 'accounts.json'


def key_catalog_prefix(run_id):
    return run_prefix(run_id) + 'catalog/'


def key_suppressions(run_id, account_id):
    return account_prefix(run_id, account_id) + 'suppressions.json'


def key_result(run_id, account_id):
    return account_prefix(run_id, account_id) + 'result.json'


def key_trend_summary(run_id, suffix='json'):
    return run_prefix(run_id) + 'trend-summary.' + suffix


RESULT_KEY_PATTERN = re.compile(r'^runs/(\d{8}T\d{12}Z-[0-9a-f]{8})/accounts/(\d{12})/result\.json$')


def parse_result_key(key):
    match = RESULT_KEY_PATTERN.fullmatch(key or '')
    if match is None:
        return None
    return match.group(1), match.group(2)


# Files the scan container uploads for each account (design 4.5).
ACCOUNT_ARTIFACTS = (
    'api-full.json', 'api-evaluation.json',
    'summary-report.json', 'summary-report.md', 'summary-report.zh-CN.md',
    'remediation-report.json', 'remediation-report.md', 'remediation-report.zh-CN.md',
    'report.zip', 'scan.log',
)
REQUIRED_FOR_INGEST = ('remediation-report.json', 'api-evaluation.json')
