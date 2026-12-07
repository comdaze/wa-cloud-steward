"""Trend points per plan and scope (design 5.9)."""

from collections import Counter

NUMERIC = ('open', 'suppressed', 'not_evaluated', 'new', 'new_high', 'resolved', 'reopened',
           'hri', 'mri', 'coverage_gaps')
MAPS = ('by_severity', 'by_service', 'by_category')


def empty_counts():
    counts = {key: 0 for key in NUMERIC}
    counts.update({key: {} for key in MAPS})
    return counts


def add_counts(total, counts):
    for key in NUMERIC:
        total[key] = int(total.get(key) or 0) + int((counts or {}).get(key) or 0)
    for key in MAPS:
        merged = Counter(total.get(key) or {})
        merged.update({k: int(v) for k, v in ((counts or {}).get(key) or {}).items()})
        total[key] = dict(sorted(merged.items()))
    return total


def scope_keys(account_id, ancestors):
    """ORG, every ancestor OU (not the root), and the account itself."""
    keys = ['ORG']
    keys.extend('OU#{}'.format(ou) for ou in ancestors or [] if str(ou).startswith('ou-'))
    keys.append('ACCT#{}'.format(account_id))
    return keys


def build_points(accounts, carried):
    """Aggregate account counts into trend points.

    accounts: list of {'account_id', 'ancestors', 'status', 'counts'}; a
    failed account uses ``carried[account_id]`` (its last successful counts
    for this plan) and marks every point it contributes to as partial.
    Returns scope -> {'counts', 'partial', 'accounts', 'carried_forward'}.
    """
    points = {}
    for account in accounts:
        account_id = account['account_id']
        failed = account.get('status') != 'SUCCEEDED'
        counts = account.get('counts')
        carried_forward = False
        if failed:
            counts = carried.get(account_id)
            carried_forward = counts is not None
        for scope in scope_keys(account_id, account.get('ancestors')):
            point = points.setdefault(scope, {'counts': empty_counts(), 'partial': False,
                                              'accounts': 0, 'carried_forward': []})
            point['accounts'] += 1
            if failed:
                point['partial'] = True
                if carried_forward:
                    point['carried_forward'].append(account_id)
            if counts:
                # A carried-forward account contributes no "new"/"resolved" events.
                contribution = dict(counts)
                if carried_forward:
                    for key in ('new', 'new_high', 'resolved', 'reopened'):
                        contribution[key] = 0
                add_counts(point['counts'], contribution)
    for point in points.values():
        point['carried_forward'].sort()
    return points


def annotations(current, previous):
    """Mark a point where the scanner, the WA catalog or the account set changed."""
    if not previous:
        return []
    notes = []
    for field in ('scanner_git_ref', 'wa_catalog_sha256', 'account_set_hash'):
        if previous.get(field) and current.get(field) != previous.get(field):
            notes.append(field)
    return notes
