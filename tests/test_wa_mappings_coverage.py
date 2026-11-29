"""
High-severity failures seen in the 2026-11-29 skill end-to-end scans of the
test accounts (456370280007 aws-cn, 383570952416 aws) were missing from
frameworks/WA/check-mappings.json, so they reached only the remediation
report's unmapped section and never the WA review.
"""
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAPPINGS = json.loads((ROOT / 'frameworks' / 'WA' / 'check-mappings.json').read_text(encoding='utf-8'))
MAP = json.loads((ROOT / 'frameworks' / 'WA' / 'map.json').read_text(encoding='utf-8'))

EXPECTED = {
    'iam.rootMfaActive': 'FND02-BP01',
    's3.S3AccountPublicAccessBlock': 'FND02-BP07',
    'cloudtrail.OrganizationTrailEnabled': 'FND05-BP03',
    'guardduty.RuntimeMonitoringDisabled': 'FND05-BP07',
    'guardduty.EksRuntimeMonitoringDisabled': 'FND05-BP07',
    'cognito.cognitoMfaNotEnforced': 'FND02-BP02',
    'cognito.cognitoWeakPasswordPolicy': 'FND02-BP02',
    'ec2.NACLSensitivePort': 'SEC05-BP02',
    'wafv2.wafv2CloudFrontWithoutWebAcl': 'SEC05-BP03',
    'bedrock.bedrockAgentWithoutGuardrail': 'SEC11-BP02',
    'bedrock.bedrockKBNoEncryption': 'SEC08-BP01',
    'iam.missingPolicyConditions': 'SEC03-BP01',
    'rds.CrossRegionBackupNotEnabled': 'REL13-BP02',
    'ec2.ELBMultiAZ': 'REL10-BP01',
    'acm.acmCertRenewalFailed': 'SEC09-BP01',
    # Fire since the API Gateway CloudWatch fix (they silently passed before).
    'apigateway.CloudWatchAlarms': 'REL06-BP03',
    'apigateway.PerformanceMonitoring': 'PERF05-BP01',
}


@pytest.mark.parametrize('check, bp', sorted(EXPECTED.items()))
def test_high_severity_checks_reach_the_wa_review(check, bp):
    assert check in MAPPINGS.get(bp, [])


def test_map_json_is_built_from_the_mappings():
    from frameworks.WA.catalog import build_framework_map
    import sys
    sys.path.insert(0, str(ROOT))
    catalog = json.loads((ROOT / 'frameworks' / 'WA' / 'catalog.json').read_text(encoding='utf-8'))
    assert build_framework_map(catalog, MAPPINGS) == MAP
