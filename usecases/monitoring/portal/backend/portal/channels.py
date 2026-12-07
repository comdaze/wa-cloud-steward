"""Webhook notification channels (design 6.4): secrets in Secrets Manager, never read back."""

import json
import re

from monitor import alerts

NAME_PATTERN = re.compile(r'^[a-z0-9][a-z0-9-]{1,62}$')


class ChannelError(Exception):
    def __init__(self, status, code, message=''):
        super().__init__(message or code)
        self.status, self.code, self.message = status, code, message or code


def _code(error):
    return getattr(error, 'response', {}).get('Error', {}).get('Code')


class Channels:
    def __init__(self, secrets, prefix, resolver=None):
        self.secrets, self.prefix, self.resolver = secrets, prefix, resolver

    def secret_id(self, name):
        if not isinstance(name, str) or NAME_PATTERN.fullmatch(name) is None:
            raise ChannelError(400, 'invalid_name', 'name must match ^[a-z0-9][a-z0-9-]{1,62}$')
        return self.prefix + name

    def exists(self, name):
        try:
            return self.secrets.describe_secret(SecretId=self.secret_id(name)).get('DeletedDate') is None
        except ChannelError:
            return False
        except Exception as error:
            if _code(error) == 'ResourceNotFoundException':
                return False
            raise

    def list(self):
        names, token = [], None
        while True:
            kwargs = {'Filters': [{'Key': 'name', 'Values': [self.prefix]}], 'MaxResults': 100}
            if token:
                kwargs['NextToken'] = token
            response = self.secrets.list_secrets(**kwargs)
            for item in response.get('SecretList', []):
                if item.get('DeletedDate') is None and item['Name'].startswith(self.prefix):
                    names.append(item['Name'][len(self.prefix):])
            token = response.get('NextToken')
            if not token:
                return sorted(names)

    def create(self, name, kind, url, secret=None):
        secret_id = self.secret_id(name)
        config = {'type': kind, 'url': url}
        if secret:
            config['secret'] = secret
        try:
            alerts.validate_webhook(config)
            from urllib.parse import urlparse
            alerts.resolve_public(urlparse(url).hostname, resolver=self.resolver)  # resolved once at save time
        except alerts.WebhookRejected as error:
            raise ChannelError(400, 'webhook_rejected', str(error))
        value = json.dumps(config)
        try:
            description = self.secrets.describe_secret(SecretId=secret_id)
        except Exception as error:
            if _code(error) != 'ResourceNotFoundException':
                raise
            self.secrets.create_secret(Name=secret_id, SecretString=value)
            return
        if description.get('DeletedDate') is None:
            raise ChannelError(409, 'channel_exists', 'a channel with this name already exists')
        # Scheduled for deletion (7-day window): restore it, then store the new value.
        self.secrets.restore_secret(SecretId=secret_id)
        self.secrets.put_secret_value(SecretId=secret_id, SecretString=value)

    def delete(self, name):
        try:
            self.secrets.delete_secret(SecretId=self.secret_id(name), RecoveryWindowInDays=7)
        except ChannelError:
            raise
        except Exception as error:
            if _code(error) == 'ResourceNotFoundException':
                raise ChannelError(404, 'not_found')
            raise
