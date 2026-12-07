"""Finding identity (design 5.1).

A finding is one (account, Region, service, check ID, resource). The R-xxx
numbers of the remediation report are re-assigned on every run and are never
part of the key; check titles and severities can change without a new key.
"""

import hashlib


def resource_segment(check_id, resource):
    """An empty resource is an account-level problem keyed on the check ID."""
    resource = '' if resource is None else str(resource)
    return resource if resource else check_id


def finding_id(account_id, region, service, check_id, resource):
    text = '{}|{}|{}|{}|{}'.format(account_id, region, service, check_id, resource_segment(check_id, resource))
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def iter_report_findings(report, account_id):
    """Yield one dict per affected resource of a remediation-report.json."""
    for entry in report.get('entries') or []:
        service = str(entry.get('service') or '')
        check_id = str(entry.get('check_id') or '')
        if not service or not check_id:
            continue
        for row in entry.get('affected_resources') or []:
            region = str(row.get('region') or '')
            resource = resource_segment(check_id, row.get('resource'))
            yield {
                'finding_id': finding_id(account_id, region, service, check_id, resource),
                'account_id': account_id,
                'region': region,
                'service': service,
                'check_id': check_id,
                'resource': resource,
                'severity': str(entry.get('severity') or '?'),
                'category': str(entry.get('category') or '?'),
                'bp_ids': list(entry.get('bp_ids') or []),
            }
