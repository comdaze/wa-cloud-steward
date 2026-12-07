"""Lambda runtime helpers: environment, logging without findings, async alerts."""

import json
import logging
import os

LOGGER = logging.getLogger('monitor')
LOGGER.setLevel(logging.INFO)


def env(name, default=None):
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError('environment variable {} is required'.format(name))
    return value


def log(event, **fields):
    """Structured log line: counts and IDs only, never finding details or resource names."""
    LOGGER.info(json.dumps(dict(fields, event=event), sort_keys=True, default=str))


def invoke_alert(payload, lambda_client=None, function_name=None):
    """Fire-and-forget invoke of the Alert Lambda."""
    import boto3
    client = lambda_client or boto3.client('lambda')
    client.invoke(FunctionName=function_name or env('ALERT_FUNCTION'), InvocationType='Event',
                  Payload=json.dumps(payload, default=str).encode('utf-8'))


def invoke_finalizer(payload, lambda_client=None, function_name=None):
    import boto3
    client = lambda_client or boto3.client('lambda')
    client.invoke(FunctionName=function_name or env('FINALIZER_FUNCTION'), InvocationType='Event',
                  Payload=json.dumps(payload, default=str).encode('utf-8'))


def partition():
    return os.environ.get('PARTITION') or ('aws-cn' if os.environ.get('AWS_REGION', '').startswith('cn-') else 'aws')
