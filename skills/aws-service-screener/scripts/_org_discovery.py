#!/usr/bin/env python3
"""Read-only AWS Organizations discovery helper for run_org_scan.py.

The organization runner executes this file with the repository Python so boto3
is available even when the Skill itself is started with a system Python.

API calls are limited to:

- sts:GetCallerIdentity
- organizations:DescribeOrganization
- organizations:ListAccounts
- organizations:ListParents, only with --resolve-ancestors

The JSON written to stdout contains account IDs, names, states, and parent IDs.
It never contains credentials or account e-mail addresses.
"""

import argparse
import json
import sys

import boto3
import botocore
from botocore.config import Config


def is_active(account):
    """Organizations is replacing Status with State; accept either field."""
    state = str(account.get('State') or account.get('Status') or '').upper()
    return state == 'ACTIVE'


def resolve_ancestors(client, child_id, cache):
    """Return parent IDs from the direct parent up to the root."""
    chain = []
    current = child_id
    while True:
        if current not in cache:
            parents = client.list_parents(ChildId=current).get('Parents', [])
            cache[current] = parents[0] if parents else None
        parent = cache[current]
        if not parent:
            return chain
        chain.append(parent['Id'])
        if parent.get('Type') == 'ROOT':
            return chain
        current = parent['Id']


def discover(profile, region, include_ancestors):
    session = boto3.Session(profile_name=profile, region_name=region)
    config = Config(retries={'mode': 'standard', 'max_attempts': 10})
    identity = session.client('sts', config=config).get_caller_identity()
    client = session.client('organizations', config=config)
    organization = client.describe_organization()['Organization']

    accounts = []
    for page in client.get_paginator('list_accounts').paginate():
        for account in page.get('Accounts', []):
            accounts.append({
                'id': account['Id'],
                'name': account.get('Name', ''),
                'state': str(account.get('State') or account.get('Status') or '').upper(),
                'active': is_active(account),
            })

    if include_ancestors:
        cache = {}
        for account in accounts:
            account['ancestors'] = resolve_ancestors(client, account['id'], cache)

    arn = str(identity.get('Arn') or '')
    return {
        'identity': {
            'account_id': str(identity.get('Account') or ''),
            'arn_partition': arn.split(':')[1] if arn.count(':') >= 1 else '',
        },
        'organization': {
            'id': organization.get('Id', ''),
            'management_account_id': organization.get('MasterAccountId', ''),
            'feature_set': organization.get('FeatureSet', ''),
        },
        'accounts': sorted(accounts, key=lambda item: item['id']),
    }


def main():
    parser = argparse.ArgumentParser(description='Read-only AWS Organizations account discovery')
    parser.add_argument('--profile', required=True)
    parser.add_argument('--region', required=True)
    parser.add_argument('--resolve-ancestors', action='store_true')
    args = parser.parse_args()
    try:
        result = discover(args.profile, args.region, args.resolve_ancestors)
    except botocore.exceptions.ClientError as error:
        code = error.response.get('Error', {}).get('Code', 'Unknown')
        message = error.response.get('Error', {}).get('Message', '')
        print('organization discovery failed: {} {}'.format(code, message).strip(), file=sys.stderr)
        return 2
    except botocore.exceptions.BotoCoreError as error:
        print('organization discovery failed: {}'.format(error), file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, ensure_ascii=False)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
