"""The portal-side store behind phase 4 citation checks (``agent/citations.py`` ``PortalStore``).

Everything is read through the shared ``monitor.store.Store`` (phase 2 read API), so a citation is checked
against the same data the portal and the MCP tools show.
"""

import re

RUN_ID = re.compile(r'^\d{8}T\d{12}Z-[0-9a-f]{8}$')
FINDING_ID = re.compile(r'^[0-9a-f]{64}$')


class AgentCitationStore:
    def __init__(self, store, bp_ids=()):
        """``bp_ids``: the Well-Architected best-practice ids of the check index (``mcp/build.py`` output,
        ``best_practices``), a collection or a callable returning one."""
        self.store = store
        self._bp_ids = bp_ids

    def run_exists(self, run_id):
        return bool(RUN_ID.match(run_id or '')) and self.store.get_run(run_id) is not None

    def _state(self, finding_id):
        if not FINDING_ID.match(finding_id or ''):
            return None
        return self.store.observations(finding_id)['state']

    def finding_exists(self, finding_id):
        return self._state(finding_id) is not None

    def finding_field(self, run_id, finding_id, field):
        """The stored text of a STATE field when both the run and the finding exist, else None."""
        state = self._state(finding_id)
        if state is None or state.get(field) is None or not self.run_exists(run_id):
            return None
        value = state[field]
        return value if isinstance(value, str) else str(value)

    def bp_exists(self, bp_id):
        ids = self._bp_ids() if callable(self._bp_ids) else self._bp_ids
        return bp_id in ids

    def recompute_figure(self, label, citation):
        """Run citations: a numeric ``totals`` entry named ``label`` of the stored run. Anything else is unchecked (None)."""
        if getattr(citation, 'type', None) != 'run':
            return None
        value = ((self.store.get_run(citation.run_id) or {}).get('totals') or {}).get(label)
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None
