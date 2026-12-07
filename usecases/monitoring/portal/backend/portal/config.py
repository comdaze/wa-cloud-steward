"""Portal settings from the container environment (portal/CONTRACT.md)."""

import os
import re
from dataclasses import dataclass, field

DOMAIN_PATTERN = re.compile(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$')
ROLES = ('viewer', 'operator', 'approver', 'admin')


def _csv(env, name):
    return [item.strip() for item in env.get(name, '').split(',') if item.strip()]


def _flag(env, name, default=False):
    value = env.get(name)
    return default if value is None else value.strip().lower() in ('1', 'true', 'yes')


@dataclass
class Settings:
    domain: str
    identity_store_id: str
    identity_store_region: str
    region: str = ''
    partition: str = 'aws'
    idle_minutes: int = 30
    absolute_minutes: int = 480
    roles_refresh_minutes: int = 15
    role_mapping_override: bool = False
    initial_mapping: dict = field(default_factory=dict)
    webhook_prefix: str = 'service-screener-monitor/webhook/'
    static_dir: str = '/app/static'
    export_bucket: str = ''
    dispatcher_function: str = ''
    alert_function: str = ''
    schedule_group: str = 'ServiceScreenerMonitor'
    plan_sync_dlq_url: str = ''
    allowed_email_domains: list = field(default_factory=list)
    mcp_audit_enabled: bool = False
    access_portal_url: str = ''
    sessions_table: str = 'sessions'
    audit_table: str = 'audit'
    settings_table: str = 'settings'
    secure_cookies: bool = True
    export_max_rows: int = 50000

    @property
    def origin(self):
        return 'https://' + self.domain

    @classmethod
    def from_env(cls, env=None):
        env = env if env is not None else os.environ
        domain = env.get('PORTAL_DOMAIN_NAME', '').strip().lower()
        if not DOMAIN_PATTERN.fullmatch(domain):
            raise RuntimeError('PORTAL_DOMAIN_NAME must be a host name')
        if not env.get('IDENTITY_STORE_ID') or not env.get('IDENTITY_STORE_REGION'):
            raise RuntimeError('IDENTITY_STORE_ID and IDENTITY_STORE_REGION are required')
        region = env.get('AWS_REGION') or env.get('AWS_DEFAULT_REGION') or ''
        return cls(
            domain=domain, identity_store_id=env['IDENTITY_STORE_ID'], identity_store_region=env['IDENTITY_STORE_REGION'],
            region=region, partition=env.get('PARTITION') or ('aws-cn' if region.startswith('cn-') else 'aws'),
            idle_minutes=int(env.get('SESSION_IDLE_MINUTES', '30')),
            absolute_minutes=int(env.get('SESSION_ABSOLUTE_MINUTES', '480')),
            role_mapping_override=_flag(env, 'ROLE_MAPPING_OVERRIDE'),
            initial_mapping={role: _csv(env, role.upper() + '_GROUP_IDS') for role in ROLES},
            webhook_prefix=env.get('WEBHOOK_SECRET_PREFIX', 'service-screener-monitor/webhook/'),
            static_dir=env.get('STATIC_DIR', '/app/static'), export_bucket=env.get('EXPORT_BUCKET') or env.get('BUCKET', ''),
            dispatcher_function=env.get('DISPATCHER_FUNCTION', ''), alert_function=env.get('ALERT_FUNCTION', ''),
            schedule_group=env.get('SCHEDULE_GROUP', 'ServiceScreenerMonitor'),
            plan_sync_dlq_url=env.get('PLAN_SYNC_DLQ_URL', ''),
            allowed_email_domains=_csv(env, 'ALLOWED_EMAIL_DOMAINS'),
            mcp_audit_enabled=_flag(env, 'MCP_AUDIT_ENABLED'), access_portal_url=env.get('IDC_ACCESS_PORTAL_URL', ''),
            sessions_table=env.get('SESSIONS_TABLE', 'sessions'), audit_table=env.get('AUDIT_TABLE', 'audit'),
            settings_table=env.get('SETTINGS_TABLE', 'settings'))
