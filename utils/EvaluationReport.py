"""api-evaluation.json: which checks ran for each resource.

api-full.json lists only failed results, so it cannot tell "passed" from
"did not run". The continuous-monitoring lifecycle (usecases/monitoring)
reads this file to decide whether a finding that is missing from a scan was
fixed, was deleted, or simply was not evaluated.

Shape (schema_version 1)::

    {"schema_version": 1, "account_id": "111122223333",
     "services": {"ec2": {"us-east-1": {
         "inventory_complete": true,
         "resources": {"EC2::i-0123": {"evaluated": [...], "not_evaluated": [], "unknown": false}}}}}}
"""

import json
import os

SCHEMA_VERSION = 1


def collect_evaluation(fork_dir, account_id, services):
    """Merge the per-service ``<service>.evaluation.json`` files from __fork.

    A requested service without a readable file (its worker crashed) is
    written with no Regions, which the lifecycle reads as "not evaluated".
    """
    result = {'schema_version': SCHEMA_VERSION, 'account_id': str(account_id), 'services': {}}
    for service in services:
        path = os.path.join(fork_dir, '{}.evaluation.json'.format(service))
        try:
            with open(path, encoding='utf-8') as source:
                regions = json.load(source)
        except (OSError, ValueError):
            regions = {}
        result['services'][service] = regions if isinstance(regions, dict) else {}
    return result


def write_evaluation(fork_dir, account_dir, account_id, services):
    if not account_dir:
        return None
    os.makedirs(account_dir, exist_ok=True)
    path = os.path.join(account_dir, 'api-evaluation.json')
    temporary = path + '.partial'
    with open(temporary, 'w', encoding='utf-8') as output:
        json.dump(collect_evaluation(fork_dir, account_id, services), output)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
    return path
