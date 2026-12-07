"""explain_check: the build-time check index (reporter.json files and the WA catalog)."""

import json
from pathlib import Path

from common import READ_ONLY, CheckId, Deps, ServiceName, respond

SEVERITY_NAMES = {'H': 'High', 'M': 'Medium', 'L': 'Low', 'I': 'Info'}
_CACHE = {}


def load_index(path):
    path = str(path)
    if path not in _CACHE:
        _CACHE[path] = json.loads(Path(path).read_text(encoding='utf-8'))
    return _CACHE[path]


def register(mcp, deps: Deps):
    @mcp.tool(name='explain_check', annotations=READ_ONLY)
    def explain_check(service: ServiceName, check_id: CheckId):
        """Explain one check: title, description, severity, category, the Well-Architected best practices it
        maps to (title, risk, official link) and the remediation command template. Static data packaged at
        build time; it says nothing about any account."""
        index = load_index(deps.check_index_path)
        entry = (index.get('checks') or {}).get('{}.{}'.format(service, check_id))
        if entry is None:
            return respond({'service': service, 'check_id': check_id, 'status': 'unknown_check'}, 'unknown check')
        bps = [dict(index['best_practices'][bp_id], bp_id=bp_id) for bp_id in entry.get('bp_ids') or []
               if bp_id in index.get('best_practices', {})]
        data = dict(entry, service=service, check_id=check_id,
                    severity_name=SEVERITY_NAMES.get(entry.get('severity')), best_practices=bps,
                    source={'bp_ids': [bp['bp_id'] for bp in bps], 'catalog_sha256': index.get('catalog_sha256')})
        data.pop('bp_ids', None)
        return respond(data, '{}.{}: {}'.format(service, check_id, entry.get('title')))
