"""Wiring: everything the routes use, built from settings (fakes plug in for tests)."""

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Any

from .agent_store import AgentCitationStore, bp_ids_source
from .audit import AuditLog
from .channels import Channels
from .config import Settings
from .cursors import CursorCodec
from .roles import IdentityDirectory, MappingStore
from .saml import IdpMetadata, SamlProvider
from .sessions import SessionStore
from .security import RateLimiter


@dataclass
class Deps:
    settings: Settings
    store: Any            # monitor.store.Store (phase 1 + phase 2 read methods)
    agent_citations: Any  # phase 4 PortalStore for citation verification (portal.agent_store)
    sessions: SessionStore
    audit: AuditLog
    directory: IdentityDirectory
    mapping: MappingStore
    saml: SamlProvider
    cursors: CursorCodec
    channels: Channels
    s3: Any
    lambda_client: Any
    scheduler: Any
    sqs: Any
    dynamodb_client: Any
    limiter: RateLimiter = field(default_factory=RateLimiter)


def derive_cursor_key(secret_value):
    return hmac.new(secret_value.encode('utf-8'), b'portal-cursor-v1', hashlib.sha256).digest()


def build_deps(settings=None, env=None):
    import os
    import boto3
    from monitor.store import Store
    env = env if env is not None else os.environ
    settings = settings or Settings.from_env(env)
    session = boto3.session.Session()
    secrets = session.client('secretsmanager')
    dynamodb = session.resource('dynamodb')
    client = session.client('dynamodb')
    idp = IdpMetadata.parse(secrets.get_secret_value(SecretId=env['IDP_METADATA_SECRET_ARN'])['SecretString'].encode())
    sp = SamlProvider(idp, settings.origin + '/saml/metadata', settings.origin + '/saml/acs')
    cursor_key = derive_cursor_key(secrets.get_secret_value(SecretId=env['SP_KEY_SECRET_ARN'])['SecretString'])
    audit_table = dynamodb.Table(settings.audit_table)
    store = Store(dynamodb=dynamodb, s3=session.client('s3'), env=dict(env))
    deps = Deps(
        settings=settings, store=store,
        agent_citations=AgentCitationStore(
            store, bp_ids=bp_ids_source(store, env.get('WA_CATALOG_PATH', '/app/wa-catalog.json'))),
        sessions=SessionStore(dynamodb.Table(settings.sessions_table), settings.idle_minutes, settings.absolute_minutes),
        audit=AuditLog(audit_table, client),
        directory=IdentityDirectory(session.client('identitystore', region_name=settings.identity_store_region),
                                    settings.identity_store_id),
        mapping=MappingStore(dynamodb.Table(settings.settings_table), settings.initial_mapping,
                             settings.role_mapping_override),
        saml=sp, cursors=CursorCodec(cursor_key), channels=Channels(secrets, settings.webhook_prefix),
        s3=session.client('s3'), lambda_client=session.client('lambda'), scheduler=session.client('scheduler'),
        sqs=session.client('sqs'), dynamodb_client=client)
    return deps
