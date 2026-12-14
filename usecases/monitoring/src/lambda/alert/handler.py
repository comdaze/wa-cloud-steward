"""Alert (design 6): SNS e-mail and allow-listed webhooks, one send per channel.

Event: {"type": <alerts.ALERT_TYPES>, "plan_id": ..., "run_id" | "event_id": ..., ...context}

A failed send releases its dedupe claim. When a channel failed for a reason that may clear (anything but a
rejection by the webhook rules), the handler raises AlertDeliveryError after trying every channel, so the
Lambda's async retry delivers the event again and sends only the channels that are still unsent.
"""

import json
import os
import functools
import http.client
import re
import socket
import sys
import time
import urllib.request
from urllib.parse import urlparse

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, '..', '..', 'shared'),):
    if os.path.isdir(_path) and _path not in sys.path:
        sys.path.insert(0, _path)

from monitor import alerts  # noqa: E402
from monitor.common import PLAN_ID_PATTERN  # noqa: E402
from monitor.runtime import env, log, partition  # noqa: E402

SECRET_PREFIX = 'service-screener-monitor/webhook/'  # nosec B105 - a name prefix, not a secret
RETRIES = 3
TIMEOUT_SECONDS = 10


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise alerts.WebhookRejected('webhook redirects are not followed')


def _metric(name, channel_type):
    """CloudWatch embedded metric format: no extra IAM permission needed."""
    print(json.dumps({
        '_aws': {'Timestamp': int(time.time() * 1000), 'CloudWatchMetrics': [{
            'Namespace': 'ServiceScreenerMonitor', 'Dimensions': [['ChannelType']],
            'Metrics': [{'Name': name, 'Unit': 'Count'}]}]},
        'ChannelType': channel_type, name: 1}))


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a pre-resolved IP; SNI, certificate check and Host stay on the original name."""

    pinned_ip = None

    def connect(self):
        sock = socket.create_connection((self.pinned_ip, self.port or 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, ip):
        super().__init__()
        self._ip = ip

    def https_open(self, req):
        def connection(host, **kwargs):
            conn = _PinnedHTTPSConnection(host, **kwargs)
            conn.pinned_ip = self._ip
            return conn
        return self.do_open(connection, req)


def topic_arn(plan_id):
    if PLAN_ID_PATTERN.fullmatch(plan_id or '') is None:
        return None
    return 'arn:{}:sns:{}:{}:{}{}'.format(partition(), env('AWS_REGION'), env('ACCOUNT_ID'),
                                          os.environ.get('TOPIC_PREFIX', 'ServiceScreenerMonitor-'), plan_id)


def ascii_subject(alert_type, plan_id):
    subject = '[Service Screener] {} {}'.format(plan_id or 'monitor', alert_type)
    return re.sub(r'[^\x20-\x7e]', '', subject)[:100]


def message_for(event):
    alert_type = event['type']
    if alert_type == alerts.TYPE_SUMMARY:
        failed = sum(1 for a in event.get('accounts') or [] if a.get('status') != 'SUCCEEDED')
        return (alerts.summary_title(event['plan_id'], event.get('totals') or {}, failed, event.get('retry_of')),
                alerts.summary_body(event))
    return alerts.event_message(alert_type, event)


def send_webhook(config, title, body, opener=None, resolver=None):
    platform = alerts.validate_webhook(config)[0]
    url, data = alerts.webhook_request(config, title, body)
    # Resolve at send time and connect to that address (design 6.4); an injected opener (tests)
    # is still preceded by the address check.
    ip = alerts.resolve_public(urlparse(url).hostname, resolver=resolver)
    opener = opener or urllib.request.build_opener(_NoRedirect(), _PinnedHTTPSHandler(ip))
    request = urllib.request.Request(url, data=data, method='POST',
                                     headers={'Content-Type': 'application/json; charset=utf-8'})
    with opener.open(request, timeout=TIMEOUT_SECONDS) as response:  # nosec B310 - host allow-listed above
        payload = response.read()
        if not alerts.response_ok(platform, response.status, payload):
            raise RuntimeError('{} webhook returned an error'.format(platform))
    return platform


def _with_retries(send, sleep=time.sleep):
    last = None
    for attempt in range(RETRIES):
        try:
            return send()
        except alerts.WebhookUnresolved as error:  # DNS may come back: retried like any transient failure
            last = error
        except alerts.WebhookRejected:
            raise
        except Exception as error:
            last = error
        if attempt < RETRIES - 1:
            sleep(2 ** attempt)
    raise last


class AlertDeliveryError(Exception):
    """Some channel failed for a reason that may clear. Raised after every channel was tried, so the Lambda's
    async retry delivers the event again (design 6.2); channels already sent stay deduplicated (6.3)."""

    def __init__(self, result, retryable):
        super().__init__('alert delivery failed for {}'.format(', '.join(retryable)))
        self.result, self.retryable = result, retryable


def channels_for(event, store):
    """[(channel_id, kind, target)] for an event; kind is 'sns' or 'webhook'."""
    plan_ids = []
    if event.get('plan_id'):
        plan_ids = [event['plan_id']]
    else:
        plan_ids = [plan['plan_id'] for plan in store.list_plans() if plan.get('enabled', True)]
    channels, seen = [], set()
    for plan_id in plan_ids:
        plan = store.get_plan(plan_id) or {}
        notifications = plan.get('notifications') or {}
        if notifications.get('emails'):
            arn = topic_arn(plan_id)
            if arn and arn not in seen:
                seen.add(arn)
                channels.append(('sns:' + plan_id, 'sns', arn))
        for name in notifications.get('webhooks') or []:
            if name not in seen:
                seen.add(name)
                channels.append(('webhook:' + name, 'webhook', name))
    return channels


WEBHOOK_NAME_PATTERN = re.compile(r'^[a-z0-9][a-z0-9-]{1,62}$')


def send_test(event, secrets, opener, sleep, resolver):
    """Portal "send test message" (design 6.4): one named channel, no dedupe, no plan lookup."""
    name = event.get('channel')
    if not isinstance(name, str) or WEBHOOK_NAME_PATTERN.fullmatch(name) is None:
        raise ValueError('invalid channel name')
    channel_id = 'webhook:' + name
    try:
        config = json.loads(secrets.get_secret_value(SecretId=SECRET_PREFIX + name)['SecretString'])
        _with_retries(lambda: send_webhook(config, 'Service Screener test', 'Test message from the portal.',
                                           opener, resolver), sleep)
    except Exception as error:
        log('alert_test_failed', channel=channel_id, error=type(error).__name__)
        return {'sent': [], 'failed': [channel_id]}
    return {'sent': [channel_id], 'failed': []}


def handler(event, context, store=None, sns=None, secrets=None, opener=None, sleep=time.sleep, resolver=None):
    from monitor.store import Store
    import boto3
    if (event or {}).get('type') == 'test':
        return send_test(event, secrets or boto3.client('secretsmanager'), opener, sleep, resolver)
    if (event or {}).get('type') not in alerts.ALERT_TYPES:
        raise ValueError('unknown alert type')
    store = store or Store()
    sns = sns or boto3.client('sns')
    secrets = secrets or boto3.client('secretsmanager')
    title, body = message_for(event)
    event_id = event.get('run_id') or event.get('event_id') or '{}-{}'.format(
        event['type'], int(time.time() // 3600))
    if event['type'] == alerts.TYPE_SUMMARY and event.get('retry_of'):
        event_id = event['run_id']
    sent, failed, retryable = [], [], []
    for channel_id, kind, target in channels_for(event, store):
        key = alerts.idempotency_key(event_id, channel_id, event['type'])
        if not store.claim_alert(key):
            continue
        try:
            if kind == 'sns':
                _with_retries(lambda: sns.publish(TopicArn=target, Subject=ascii_subject(event['type'],
                                                                                         event.get('plan_id')),
                                                  Message='{}\n\n{}'.format(title, body)), sleep)
                channel_type = 'email'
            else:
                secret = secrets.get_secret_value(SecretId=SECRET_PREFIX + target)['SecretString']
                config = json.loads(secret)
                channel_type = _with_retries(lambda: send_webhook(config, title, body, opener, resolver), sleep)
        except Exception as error:
            # A failed send never consumes the dedupe key: a later delivery of this event sends it (design 6.3).
            failed.append(channel_id)
            store.release_alert(key)
            if isinstance(error, alerts.WebhookRejected) and not isinstance(error, alerts.WebhookUnresolved):
                _metric('AlertRejected', kind)
                log('alert_rejected', channel=channel_id, reason=str(error))
            else:
                retryable.append(channel_id)
                _metric('AlertDeliveryFailed', kind)
                log('alert_failed', channel=channel_id, error=type(error).__name__)
            continue
        sent.append(channel_id)
        _metric('AlertDelivered', channel_type)
    log('alert_done', type=event['type'], plan_id=event.get('plan_id'), sent=len(sent), failed=len(failed))
    result = {'sent': sent, 'failed': failed}
    if retryable:
        raise AlertDeliveryError(result, retryable)
    return result
