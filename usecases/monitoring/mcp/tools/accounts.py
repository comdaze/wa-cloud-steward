"""list_accounts and list_organizational_units: read the account registry in the Runs table."""

from common import READ_ONLY, Cursor, Deps, Limit, respond


def _ous(entry):
    """OU IDs of an account, nearest parent first, without the root (``r-...``)."""
    return [ou for ou in entry.get('ancestors') or [] if str(ou).startswith('ou-')]


def register(mcp, deps: Deps):
    @mcp.tool(name='list_accounts', annotations=READ_ONLY)
    def list_accounts(cursor: Cursor = None, limit: Limit = 50):
        """List the monitored accounts: ID, ancestor OUs (nearest first), whether the account left the
        organization, and the latest run that scanned it. Counts only, no resource names."""
        params = {'cursor': cursor, 'limit': limit}
        registry = deps.store.registry()
        rows = [{
            'account_id': account_id, 'ancestor_ous': _ous(entry), 'left_org': bool(entry.get('left_org')),
            'left_org_at': entry.get('left_org_at'), 'last_run_id': entry.get('last_run_id'),
            'last_seen_at': entry.get('last_seen_at'),
            'source': {'run_id': entry.get('last_run_id')} if entry.get('last_run_id') else None,
        } for account_id, entry in sorted(registry.items())]
        data = deps.offset_page('list_accounts', params, rows, cursor, limit, 'accounts', {'total': len(rows)})
        return respond(data, '{} of {} accounts'.format(len(data['accounts']), len(rows)))

    @mcp.tool(name='list_organizational_units', annotations=READ_ONLY)
    def list_organizational_units():
        """The OU tree seen through the account registry: OU IDs, parents and account counts. OU names are
        not stored yet (design 12), only IDs."""
        parents, direct, total = {}, {}, {}
        for entry in deps.store.registry().values():
            chain = list(entry.get('ancestors') or [])  # nearest parent first, ending at the root
            for index, ou in enumerate(chain):
                parents.setdefault(ou, chain[index + 1] if index + 1 < len(chain) else None)
                total[ou] = total.get(ou, 0) + 1
            if chain:
                direct[chain[0]] = direct.get(chain[0], 0) + 1
        nodes = [{'id': ou, 'type': 'ROOT' if ou.startswith('r-') else 'OU', 'parent_id': parents[ou],
                  'accounts_direct': direct.get(ou, 0), 'accounts_total': total[ou]} for ou in sorted(parents)]
        return respond({'nodes': nodes, 'names_available': False}, '{} organizational units'.format(len(nodes)))
