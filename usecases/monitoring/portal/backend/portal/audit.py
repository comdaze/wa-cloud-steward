"""Portal audit writer (design 7.1): intent first, result in the same transaction as the change."""

import logging

from boto3.dynamodb.types import TypeSerializer

from . import audit_core as core

LOGGER = logging.getLogger('portal.audit')
_SERIALIZER = TypeSerializer()


class AuditUnavailable(Exception):
    """The ``intent`` record could not be written: the operation must not run."""


def serialize(item):
    return {key: _SERIALIZER.serialize(value) for key, value in item.items()}


class AuditLog:
    def __init__(self, table, client, clock=core.utc_now):
        self.table = table
        self.client = client
        self.clock = clock

    def record(self, event, phase, event_id, ctx, target=None, result=None, details=None, **extra):
        return core.build_record(event, phase, event_id, actor=ctx.get('actor'), target=target, result=result,
                                 details=details, now=self.clock(), source_ip=ctx.get('ip'),
                                 user_agent=(ctx.get('user_agent') or '')[:200], session=ctx.get('session'), **extra)

    def intent(self, event, ctx, target=None, details=None):
        """Write the intent record; raises AuditUnavailable (the caller aborts the operation)."""
        event_id = core.new_event_id()
        try:
            core.put_record(self.table, self.record(event, 'intent', event_id, ctx, target, details=details))
        except Exception as error:
            LOGGER.error('audit intent failed event=%s error=%s', event, type(error).__name__)
            raise AuditUnavailable(event)
        return event_id

    def single(self, event, ctx, target=None, result='ok', details=None):
        """Events without an operation around them (login, logout, denied)."""
        event_id = core.new_event_id()
        try:
            core.put_record(self.table, self.record(event, 'result', event_id, ctx, target, result, details))
        except Exception as error:
            LOGGER.error('audit write failed event=%s error=%s', event, type(error).__name__)
        return event_id

    def result(self, event, event_id, ctx, ok=True, target=None, details=None):
        """Result record for operations outside DynamoDB. A failure is logged for reconciliation."""
        try:
            core.put_record(self.table, self.record(event, 'result', event_id, ctx, target, 'ok' if ok else 'failed',
                                                    details))
        except Exception as error:
            LOGGER.error('audit result lost event=%s id=%s error=%s', event, event_id, type(error).__name__)

    def transact(self, event, event_id, ctx, operations, target=None, details=None):
        """Config write and its ``result`` record commit together or not at all.

        ``operations``: DynamoDB TransactWriteItems entries (low-level form, see ``serialize``).
        Raises the client error when the transaction is cancelled; a ``failed`` result is then
        written on its own."""
        record = self.record(event, 'result', event_id, ctx, target, 'ok', details)
        audit = {'Put': {'TableName': self.table.name, 'Item': serialize(record),
                         'ConditionExpression': 'attribute_not_exists(pk)'}}
        try:
            self.client.transact_write_items(TransactItems=list(operations) + [audit])
        except Exception:
            self.result(event, event_id, ctx, ok=False, target=target, details=details)
            raise
