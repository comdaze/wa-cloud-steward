"""list_exceptions: read the Exceptions table (a small table; Scan is allowed on it only)."""

from typing import Optional

from common import EXCEPTION_STATUSES, READ_ONLY, AccountId, Cursor, Deps, Limit, respond
from typing import Annotated
from pydantic import Field

# Fixed field set: no requester or other personal data (design 4.3). Checked against
# monitor.exceptions.new_exception / decide: the stored attributes are exception_id, account_id, service,
# check_id, resource_id, reason, requested_by, requested_at, status, expires_at, approved_by, decided_at.
FIELDS = ('exception_id', 'account_id', 'service', 'check_id', 'resource', 'status', 'reason', 'approved_by',
          'created_at', 'expires_at')

ExceptionStatus = Annotated[Optional[str], Field(pattern='^(' + '|'.join(EXCEPTION_STATUSES) + ')$')]


def exception_row(item):
    return {
        'exception_id': item.get('exception_id'), 'account_id': item.get('account_id'),
        'service': item.get('service'), 'check_id': item.get('check_id'),
        'resource': item.get('resource_id'),  # None means the whole check in the account
        'status': item.get('status'), 'reason': item.get('reason'), 'approved_by': item.get('approved_by'),
        'created_at': item.get('requested_at'), 'expires_at': item.get('expires_at'),
    }


def register(mcp, deps: Deps):
    @mcp.tool(name='list_exceptions', annotations=READ_ONLY)
    def list_exceptions(account_id: Optional[AccountId] = None, status: ExceptionStatus = None,
                        cursor: Cursor = None, limit: Limit = 50):
        """Accepted-risk exceptions that suppress findings: scope (account, check, optional resource),
        status, reason, approver, creation and expiry time. The requester is not returned."""
        params = {'account_id': account_id, 'status': status, 'cursor': cursor, 'limit': limit}
        items = [exception_row(item) for item in deps.store.list_exceptions()
                 if (not account_id or item.get('account_id') == account_id)
                 and (not status or item.get('status') == status)]
        items.sort(key=lambda row: row['exception_id'] or '')
        data = deps.offset_page('list_exceptions', params, items, cursor, limit, 'exceptions',
                                {'total': len(items)})
        return respond(data, '{} of {} exceptions'.format(len(data['exceptions']), len(items)))
