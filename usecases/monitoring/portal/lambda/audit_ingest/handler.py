"""AuditIngest (design 7.2): CloudTrail log files (S3 event) and Runtime logs (Logs subscription) -> Audit table."""

import os

import boto3
from audit_core import ingest_calls, ingest_status, parse_cloudtrail, parse_runtime_logs


def handler(event, context, table=None, s3=None):
    table = table or boto3.resource('dynamodb').Table(os.environ['AUDIT_TABLE'])
    try:
        calls = []
        if 'awslogs' in event:
            calls = parse_runtime_logs(event)
        for record in event.get('Records', []):
            bucket, key = record['s3']['bucket']['name'], record['s3']['object']['key']
            if 'CloudTrail-Digest' in key or not key.endswith('.json.gz'):
                continue
            body = (s3 or boto3.client('s3')).get_object(Bucket=bucket, Key=key)['Body'].read()
            calls.extend(parse_cloudtrail(body))
        written = ingest_calls(table, calls)
    except Exception as error:
        ingest_status(table, False, type(error).__name__)
        raise
    ingest_status(table, True)
    return {'calls': len(calls), 'written': written}
