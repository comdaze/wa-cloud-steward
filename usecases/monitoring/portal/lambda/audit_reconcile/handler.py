"""AuditReconcile (design 7.1): hourly, append ``reconcile`` records for operations without a result."""

import os

import boto3
from audit_core import reconcile


def handler(event, context, table=None):
    table = table or boto3.resource('dynamodb').Table(os.environ['AUDIT_TABLE'])
    return {'reconciled': reconcile(table)}
