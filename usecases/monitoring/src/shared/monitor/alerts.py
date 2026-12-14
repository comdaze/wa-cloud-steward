"""Alert text and webhook payloads (design 6).

Messages carry counts, check IDs and console links only: never resource
names and never pre-signed URLs.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import socket
import time
from urllib.parse import quote, urlparse

SEVERITY_NAMES = {'H': '高', 'M': '中', 'L': '低', 'I': '提示', '?': '未知'}

# Webhook platform -> the only allowed host, and the payload size limit (bytes).
WEBHOOK_PLATFORMS = {
    'wecom': {'host': 'qyapi.weixin.qq.com', 'limit': 4000},
    'dingtalk': {'host': 'oapi.dingtalk.com', 'limit': 18000},
    'feishu': {'host': 'open.feishu.cn', 'limit': 18000},
    'slack': {'host': 'hooks.slack.com', 'limit': 3500},
}
TRUNCATED = '\n…（内容过长已截断，详见链接）'

TYPE_SUMMARY = 'summary'
TYPE_MISSED = 'missed_run'
TYPE_TIMEOUT = 'timeout'
TYPE_STUCK = 'stuck'
TYPE_RECOVERED = 'recovered'
TYPE_EXCEPTION_EXPIRING = 'exception_expiring'
TYPE_PLAN_INVALID = 'plan_invalid'
TYPE_DISPATCH_FAILED = 'dispatch_failed'
TYPE_PREVIOUS_RUNNING = 'previous_running'
ALERT_TYPES = (TYPE_SUMMARY, TYPE_MISSED, TYPE_TIMEOUT, TYPE_STUCK, TYPE_RECOVERED, TYPE_EXCEPTION_EXPIRING,
               TYPE_PLAN_INVALID, TYPE_DISPATCH_FAILED, TYPE_PREVIOUS_RUNNING)


class WebhookRejected(ValueError):
    pass


class WebhookUnresolved(WebhookRejected):
    """The allow-listed host did not resolve. Unlike the other rejections this may clear on its own (a resolver
    outage), so the Alert Lambda retries it; it stays a WebhookRejected for the portal's save-time check."""


def idempotency_key(run_or_event_id, channel, alert_type):
    return '{}|{}|{}'.format(run_or_event_id, channel, alert_type)


def summary_title(plan_id, totals, failed_accounts, retry_of=None):
    parts = []
    if totals.get('new_high'):
        parts.append('新增高风险 {}'.format(totals['new_high']))
    if totals.get('resolved'):
        parts.append('已修复 {}'.format(totals['resolved']))
    if failed_accounts:
        parts.append('失败账号 {}'.format(failed_accounts))
    body = '、'.join(parts) if parts else '无变化'
    prefix = '[Service Screener] {}'.format(plan_id)
    if retry_of:
        prefix += '（重试 {}）'.format(retry_of)
    return '{}：{}'.format(prefix, body)


def summary_body(context):
    """Plain-text body of a per-run summary.

    context keys: plan_id, run_id, status, started_at, completed_at, totals,
    accounts (list of {account_id, status, counts, error}), new_high_checks,
    previous_totals, scanner_git_ref, scanner_changed, wa_catalog, partial,
    links ({'run', 'trend_summary'}), marker_stack_accounts.
    """
    totals = context.get('totals') or {}
    previous = context.get('previous_totals') or {}
    lines = [
        '计划：{}'.format(context['plan_id']),
        '运行：{}（{}）'.format(context['run_id'], context.get('status')),
        '开始：{}  结束：{}'.format(context.get('started_at'), context.get('completed_at') or '-'),
        '',
        '未修复 {}（上次 {}），新增 {}，其中高风险 {}，已修复 {}，重新出现 {}'.format(
            totals.get('open', 0), previous.get('open', '-'), totals.get('new', 0), totals.get('new_high', 0),
            totals.get('resolved', 0), totals.get('reopened', 0)),
        '按严重度：{}'.format('，'.join('{} {}'.format(SEVERITY_NAMES.get(k, k), v)
                                     for k, v in sorted((totals.get('by_severity') or {}).items())) or '无'),
        '抑制 {}，未评估 {}（上次 {}），覆盖缺口 {}（上次 {}）'.format(
            totals.get('suppressed', 0), totals.get('not_evaluated', 0), previous.get('not_evaluated', '-'),
            totals.get('coverage_gaps', 0), previous.get('coverage_gaps', '-')),
    ]
    by_service = totals.get('by_service') or {}
    if by_service:
        top = sorted(by_service.items(), key=lambda pair: (-pair[1], pair[0]))[:10]
        lines.append('按服务（前 10）：{}'.format('，'.join('{} {}'.format(k, v) for k, v in top)))
    if context.get('partial'):
        lines.append('趋势点为 partial：失败账号沿用上次成功的计数')
    new_high = context.get('new_high_checks') or []
    if new_high:
        lines.extend(['', '新增高风险检查：'])
        for item in new_high[:30]:
            lines.append('- {} / {} / 账号 {}：{} 个资源'.format(
                item['service'], item['check_id'], item['account_id'], item['resources']))
        if len(new_high) > 30:
            lines.append('- …另有 {} 项'.format(len(new_high) - 30))
    accounts = context.get('accounts') or []
    lines.extend(['', '账号：{} 个，成功 {}，失败 {}'.format(
        len(accounts), sum(1 for a in accounts if a.get('status') == 'SUCCEEDED'),
        sum(1 for a in accounts if a.get('status') != 'SUCCEEDED'))])
    for account in accounts:
        if account.get('status') == 'SUCCEEDED':
            counts = account.get('counts') or {}
            lines.append('- {}：未修复 {}，新增 {}，已修复 {}'.format(
                account['account_id'], counts.get('open', 0), counts.get('new', 0), counts.get('resolved', 0)))
        else:
            lines.append('- {}：失败（{}）'.format(account['account_id'], (account.get('error') or '')[:200]))
    markers = context.get('marker_stack_accounts') or []
    if markers:
        lines.append('失败账号里可能留下空的 ssv2-* 标记栈，确认后请手动删除：{}'.format('，'.join(markers)))
    catalog = context.get('wa_catalog') or {}
    lines.extend([
        '',
        '扫描器版本：{}{}'.format(context.get('scanner_git_ref') or '-',
                             '（与上次不同）' if context.get('scanner_changed') else ''),
        'WA catalog：{}{}{}'.format((catalog.get('sha256') or '-')[:12],
                                    '（与上次不同）' if context.get('catalog_changed') else '',
                                    '，刷新失败，使用镜像自带版本' if catalog.get('refresh_failed') else ''),
    ])
    links = context.get('links') or {}
    for label, key in (('运行目录', 'run'), ('趋势摘要', 'trend_summary')):
        if links.get(key):
            lines.append('{}（需登录控制台）：{}'.format(label, links[key]))
    return '\n'.join(lines)


def event_message(alert_type, context):
    """(title, body) for watchdog and dispatcher alerts."""
    plan_id = context.get('plan_id') or '-'
    if alert_type == TYPE_MISSED:
        return ('[Service Screener] {}：漏扫'.format(plan_id),
                '计划 {} 应在 {} 启动，宽限 1 小时后仍没有新运行。请检查 EventBridge Scheduler 和它的 DLQ。'.format(
                    plan_id, context.get('next_expected_at')))
    if alert_type == TYPE_TIMEOUT:
        return ('[Service Screener] {}：运行超时'.format(plan_id),
                '运行 {} 已超过预计时长 {} 小时仍未完成，已标记为 TIMED_OUT 并释放计划锁。'.format(
                    context.get('run_id'), context.get('expected_hours')))
    if alert_type == TYPE_STUCK:
        return ('[Service Screener] {}：入库卡住'.format(plan_id),
                '{}'.format(context.get('detail') or '入库队列的 DLQ 有消息或计划锁已过期。'))
    if alert_type == TYPE_RECOVERED:
        return ('[Service Screener] {}：已恢复'.format(plan_id),
                '之前的 {} 告警已恢复。'.format(context.get('recovered_type')))
    if alert_type == TYPE_EXCEPTION_EXPIRING:
        items = context.get('exceptions') or []
        lines = ['以下例外{}：'.format('今天到期' if context.get('today') else '将在 7 天内到期')]
        lines.extend('- {}：账号 {}，{} / {}，到期 {}'.format(
            item['exception_id'], item['account_id'], item['service'], item['check_id'], item['expires_at'])
            for item in items)
        return ('[Service Screener] 例外到期提醒', '\n'.join(lines))
    if alert_type == TYPE_PLAN_INVALID:
        return ('[Service Screener] {}：计划校验失败'.format(plan_id),
                '计划没有应用：{}'.format(context.get('error')))
    if alert_type == TYPE_DISPATCH_FAILED:
        return ('[Service Screener] {}：启动失败'.format(plan_id),
                '运行 {} 没有启动：{}'.format(context.get('run_id') or '-', context.get('error')))
    if alert_type == TYPE_PREVIOUS_RUNNING:
        return ('[Service Screener] {}：上一轮未完成'.format(plan_id),
                '运行 {} 仍在进行，本次计划触发已放弃。'.format(context.get('running_run_id')))
    raise ValueError('unknown alert type {}'.format(alert_type))


# ---- webhooks ----

def validate_webhook(config):
    """Check a webhook secret value; return (platform, url, secret)."""
    if not isinstance(config, dict):
        raise WebhookRejected('webhook secret must be a JSON object')
    platform = config.get('type')
    if platform not in WEBHOOK_PLATFORMS:
        raise WebhookRejected('unsupported webhook type {!r}'.format(platform))
    url = config.get('url')
    parsed = urlparse(url if isinstance(url, str) else '')
    if parsed.scheme != 'https' or parsed.hostname != WEBHOOK_PLATFORMS[platform]['host'] \
            or parsed.port not in (None, 443) or parsed.username or parsed.password:
        raise WebhookRejected('webhook host is not allowed for {}'.format(platform))
    secret = config.get('secret')
    if secret is not None and not isinstance(secret, str):
        raise WebhookRejected('webhook secret must be a string')
    return platform, url, secret


def _getaddrinfo(host, port):
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def resolve_public(host, port=443, resolver=None):
    """Resolve ``host`` and return one public address (design 6.4, DNS rebinding).

    The host allow-list checks names only. Every resolved address must be globally routable:
    private, loopback, link-local (the instance metadata address), CGNAT, multicast and reserved
    ranges are rejected, so a name that later resolves inside the VPC cannot be used to reach it."""
    try:
        infos = (resolver or _getaddrinfo)(host, port)
    except OSError:
        raise WebhookUnresolved('webhook host does not resolve')
    addresses = []
    for info in infos:
        text = info[4][0].split('%')[0]
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            raise WebhookRejected('webhook host resolved to an invalid address')
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if not address.is_global or address.is_multicast:
            raise WebhookRejected('webhook host resolves to a non-public address')
        addresses.append(address)
    if not addresses:
        raise WebhookUnresolved('webhook host does not resolve')
    addresses.sort(key=lambda value: value.version)  # IPv4 first
    return str(addresses[0])


def truncate(text, limit):
    data = text.encode('utf-8')
    if len(data) <= limit:
        return text
    marker = TRUNCATED.encode('utf-8')
    cut = data[:max(0, limit - len(marker))].decode('utf-8', errors='ignore')
    return cut + TRUNCATED


def webhook_request(config, title, body, now=None):
    """(url, json_bytes) for one webhook platform."""
    platform, url, secret = validate_webhook(config)
    limit = WEBHOOK_PLATFORMS[platform]['limit']
    text = truncate('{}\n\n{}'.format(title, body), limit)
    timestamp_ms = int((now if now is not None else time.time()) * 1000)
    if platform == 'wecom':
        payload = {'msgtype': 'text', 'text': {'content': text}}
    elif platform == 'dingtalk':
        if secret:
            string_to_sign = '{}\n{}'.format(timestamp_ms, secret).encode('utf-8')
            sign = base64.b64encode(hmac.new(secret.encode('utf-8'), string_to_sign, hashlib.sha256).digest())
            url = '{}{}timestamp={}&sign={}'.format(url, '&' if '?' in url else '?', timestamp_ms,
                                                    quote(sign.decode('ascii'), safe=''))
        payload = {'msgtype': 'text', 'text': {'content': text}}
    elif platform == 'feishu':
        payload = {'msg_type': 'text', 'content': {'text': text}}
        if secret:
            timestamp = timestamp_ms // 1000
            key = '{}\n{}'.format(timestamp, secret).encode('utf-8')
            payload['timestamp'] = str(timestamp)
            payload['sign'] = base64.b64encode(hmac.new(key, b'', hashlib.sha256).digest()).decode('ascii')
    else:
        payload = {'text': text}
    return url, json.dumps(payload, ensure_ascii=False).encode('utf-8')


def response_ok(platform, status, body_bytes):
    """Platforms return HTTP 200 with an error code in the body."""
    if status != 200:
        return False
    if platform == 'slack':
        return True
    try:
        data = json.loads(body_bytes.decode('utf-8') or '{}')
    except ValueError:
        return False
    if platform in ('wecom', 'dingtalk'):
        return data.get('errcode', 0) == 0
    if platform == 'feishu':
        return data.get('code', data.get('StatusCode', 0)) == 0
    return True


def assert_no_resource_names(text, resources):
    """Test helper: none of the resource names appear in an alert text."""
    for resource in resources:
        if resource and resource in text:
            raise AssertionError('alert text contains resource name {!r}'.format(resource))
    if 'X-Amz-Signature' in text or 'X-Amz-Credential' in text:
        raise AssertionError('alert text contains a pre-signed URL')
