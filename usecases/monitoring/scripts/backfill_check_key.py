#!/usr/bin/env python3
"""Backfill ``check_key`` on existing STATE items (phase 2 design 3.2, migration step 1).

A new GSI only indexes items that already carry its key attribute. Ingest and Finalizer write ``check_key``
from step 1 on; this script adds it to the STATE items written before. It only touches STATE items without
the attribute, so it is safe to run more than once and while the pipeline is running (the update is
conditional, a concurrent whole-item write that already set the attribute wins).

  backfill_check_key.py --table <FindingsTable name> [--region R] [--dry-run]

Prints the number of items updated. Run it again: the count must be 0 before the MCP server is released.
Uses the caller's AWS credentials (dynamodb:Scan, dynamodb:UpdateItem on the Findings table).
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src' / 'shared'))

from monitor.store import STATE_SK, check_key  # noqa: E402


def backfill(table, dry_run=False):
    """Returns ``{'scanned': n, 'updated': n, 'skipped': n}``; ``table`` is a boto3 Table resource."""
    from boto3.dynamodb.conditions import Attr
    from botocore.exceptions import ClientError
    scanned = updated = skipped = 0
    kwargs = {'FilterExpression': Attr('sk').eq(STATE_SK) & Attr('check_key').not_exists(),
              'ProjectionExpression': 'pk, sk, service, check_id'}
    while True:
        response = table.scan(**kwargs)
        for item in response.get('Items', []):
            scanned += 1
            if not item.get('service') or not item.get('check_id'):
                skipped += 1
                continue
            if dry_run:
                updated += 1
                continue
            try:
                table.update_item(
                    Key={'pk': item['pk'], 'sk': item['sk']}, UpdateExpression='SET check_key = :k',
                    ConditionExpression='attribute_exists(pk) AND attribute_not_exists(check_key)',
                    ExpressionAttributeValues={':k': check_key(item['service'], item['check_id'])})
                updated += 1
            except ClientError as error:
                if error.response.get('Error', {}).get('Code') != 'ConditionalCheckFailedException':
                    raise
                skipped += 1  # written concurrently with check_key (or deleted)
        if not response.get('LastEvaluatedKey'):
            return {'scanned': scanned, 'updated': updated, 'skipped': skipped}
        kwargs['ExclusiveStartKey'] = response['LastEvaluatedKey']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--table', required=True, help='Findings table name')
    parser.add_argument('--region')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(argv)
    import boto3
    table = boto3.resource('dynamodb', region_name=args.region).Table(args.table)
    result = backfill(table, args.dry_run)
    print('{}scanned={scanned} updated={updated} skipped={skipped}'.format('DRY RUN ' if args.dry_run else '',
                                                                        **result))
    return 0


if __name__ == '__main__':
    sys.exit(main())
