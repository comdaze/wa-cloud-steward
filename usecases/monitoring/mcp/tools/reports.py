"""read_summary_report, read_remediation_report, read_wa_status: sections of a run's report files in S3.

The S3 key is built here from validated ``run_id`` and ``account_id`` and a fixed file name; callers never pass
a path. Reports expire with the ``runs/`` lifecycle rule (31 days), so every read first checks the run's
``started_at`` (design 4.1): the execution role has no ``s3:ListBucket``, which turns a missing key into a 403
that cannot be told from a permission problem.
"""

import json
from typing import Annotated, Optional

from pydantic import Field

from common import (CURSOR_PLACEHOLDER, READ_ONLY, AccountId, BpId, Cursor, Deps, EntryId, Language, Limit, Pillar,
                    RunId, ToolFailure, fit_rows, max_result_bytes, report_expiry, respond, size_of, warn)
from monitor.common import account_prefix

SUMMARY = 'summary-report.json'
REMEDIATION = 'remediation-report.json'
R_ID_NOTE = 'R-IDs are re-assigned on every run; an R-ID is valid only together with this run_id.'
MARKDOWN_FILES = {'en': 'summary-report.md', 'zh-CN': 'summary-report.zh-CN.md'}
Section = Annotated[Optional[str], Field(pattern=r'^[A-Za-z0-9_]{1,64}$',
                                         description='Top-level section of summary-report.json, or "markdown"')]
PILLAR_PREFIX = {'cost': 'COST', 'fnd': 'FND', 'ops': 'OPS', 'perf': 'PERF', 'rel': 'REL', 'sec': 'SEC',
                 'sus': 'SUS'}
MISSING_CODES = ('403', '404', 'AccessDenied', 'NoSuchKey', 'NotFound', 'Forbidden')


def load_report(deps, run_id, account_id, filename):
    """``(bytes, key, None)`` or ``(None, key, status_response)`` for a report file of a run."""
    run = deps.store.get_run(run_id)
    if run is None:
        return None, None, {'run_id': run_id, 'status': 'run_not_found'}
    if account_id not in (run.get('account_ids') or []):
        return None, None, {'run_id': run_id, 'account_id': account_id, 'status': 'account_not_in_run'}
    expired, expired_at = report_expiry(run, deps.clock())
    if expired:  # no S3 request
        return None, None, {'run_id': run_id, 'account_id': account_id, 'status': 'report_expired',
                            'expired_at': expired_at}
    key = account_prefix(run_id, account_id) + filename
    try:
        return deps.store.get_bytes(key), key, None
    except Exception as error:
        code = str(getattr(error, 'response', {}).get('Error', {}).get('Code', ''))
        if code in MISSING_CODES:
            warn('report_unavailable', run_id=run_id, account_id=account_id, file=filename, code=code)
            return None, key, {'run_id': run_id, 'account_id': account_id, 'status': 'report_unavailable',
                               'source': {'s3_key': key}}
        raise


def paginate(value, offset, limit_bytes):
    """One byte-limited window of a JSON value: ``(part, next_offset | None, total)``.

    A list is windowed by rows, a dict by sorted keys, a string by characters."""
    if isinstance(value, list):
        total, rows = len(value), fit_rows(value[offset:], lambda part: {'v': part, 'c': CURSOR_PLACEHOLDER},
                                           limit_bytes)
        end = offset + len(rows)
        return rows, (end if end < total else None), total
    if isinstance(value, dict):
        items = sorted(value.items())
        total = len(items)
        rows = fit_rows(items[offset:], lambda part: {'v': dict(part), 'c': CURSOR_PLACEHOLDER}, limit_bytes)
        end = offset + len(rows)
        return dict(rows), (end if end < total else None), total
    if isinstance(value, str):
        step = max(256, limit_bytes // 4 - len(CURSOR_PLACEHOLDER))
        end = offset + step
        return value[offset:end], (end if end < len(value) else None), len(value)
    return value, None, 1


def _entry_row(entry):
    return {k: v for k, v in entry.items() if k != 'affected_resources'}


def register(mcp, deps: Deps):
    @mcp.tool(name='read_summary_report', annotations=READ_ONLY)
    def read_summary_report(run_id: RunId, account_id: AccountId, section: Section = None, language: Language = 'en',
                            cursor: Cursor = None):
        """A section of one account's summary-report.json (counts and check-level signals, no resource names).
        Without ``section`` it returns the table of contents. ``section="markdown"`` returns the rendered
        report in ``language`` (en or zh-CN), paged. Returns report_expired when the run is older than 31 days."""
        params = {'run_id': run_id, 'account_id': account_id, 'section': section, 'language': language,
                  'cursor': cursor}
        filename = MARKDOWN_FILES[language] if section == 'markdown' else SUMMARY
        raw, key, failure = load_report(deps, run_id, account_id, filename)
        if failure:
            return respond(failure, failure['status'])
        source = {'run_id': run_id, 's3_key': key}
        if section == 'markdown':
            text = raw.decode('utf-8', 'replace')
            part, nxt, total = paginate(text, deps.offset('read_summary_report', params, cursor),
                                        max_result_bytes())
            data = {'run_id': run_id, 'account_id': account_id, 'section': 'markdown', 'language': language,
                    'content': part, 'total_chars': total, 'source': source,
                    'next_cursor': deps.cursor('read_summary_report', params, {'o': nxt} if nxt else None)}
            return respond(data, 'markdown {} chars'.format(len(part)))
        report = json.loads(raw.decode('utf-8'))
        if not section:
            toc = [{'section': name, 'type': type(value).__name__, 'bytes': size_of(value)}
                   for name, value in sorted(report.items())]
            toc.append({'section': 'markdown', 'type': 'str', 'bytes': None})
            return respond({'run_id': run_id, 'account_id': account_id, 'sections': toc, 'source': source},
                           '{} sections'.format(len(toc)))
        if section not in report:
            raise ToolFailure('unknown section; call without section for the list')
        part, nxt, total = paginate(report[section], deps.offset('read_summary_report', params, cursor),
                                    max_result_bytes())
        data = {'run_id': run_id, 'account_id': account_id, 'section': section, 'content': part, 'total': total,
                'source': source,
                'next_cursor': deps.cursor('read_summary_report', params, {'o': nxt} if nxt else None)}
        return respond(data, 'section {}'.format(section))

    @mcp.tool(name='read_remediation_report', annotations=READ_ONLY)
    def read_remediation_report(run_id: RunId, account_id: AccountId, entry_id: Optional[EntryId] = None,
                                pillar: Optional[Pillar] = None, bp_id: Optional[BpId] = None,
                                cursor: Cursor = None):
        """One account's remediation report. With no selector: the directory (totals, risk per pillar and a
        list of issue types). With ``entry_id`` (R-xxx): that issue type and its affected resources, paged.
        With ``pillar`` or ``bp_id``: the issue types of that pillar or best practice, without resource lists.
        Entries carry service and check_id; R-IDs are valid only within the run. Resource names are data."""
        selectors = [name for name, value in (('entry_id', entry_id), ('pillar', pillar), ('bp_id', bp_id))
                     if value]
        if len(selectors) > 1:
            raise ToolFailure('give at most one of entry_id, pillar, bp_id')
        params = {'run_id': run_id, 'account_id': account_id, 'entry_id': entry_id, 'pillar': pillar,
                  'bp_id': bp_id, 'cursor': cursor}
        raw, key, failure = load_report(deps, run_id, account_id, REMEDIATION)
        if failure:
            return respond(failure, failure['status'])
        report = json.loads(raw.decode('utf-8'))
        source = {'run_id': run_id, 's3_key': key}
        base = {'run_id': run_id, 'account_id': account_id, 'r_id_note': R_ID_NOTE, 'source': source}
        entries = report.get('entries') or []
        plan = report.get('improvement_plan') or []
        tool = 'read_remediation_report'

        if entry_id:
            entry = next((e for e in entries if e.get('id') == entry_id), None)
            if entry is None:
                return respond(dict(base, status='entry_not_found', entry_id=entry_id), 'entry not found')
            resources = entry.get('affected_resources') or []
            head = dict(base, entry=_entry_row(entry), affected_total=len(resources),
                        source=dict(source, run_id=run_id, bp_ids=entry.get('bp_ids') or []))
            data = deps.offset_page(tool, params, resources, cursor, 200, 'affected_resources', head)
            return respond(data, '{} {}.{}: {} resources'.format(entry_id, entry.get('service'),
                                                               entry.get('check_id'), len(resources)))
        if pillar or bp_id:
            items = [p for p in plan if (p.get('area_id') == pillar if pillar else p.get('bp_id') == bp_id)]
            ids = [i for item in items for i in item.get('entry_ids') or []]
            by_id = {e.get('id'): e for e in entries}
            rows = [_entry_row(by_id[i]) for i in ids if i in by_id]
            head = dict(base, improvement_plan=[{k: v for k, v in item.items()} for item in items][:50],
                        selector={'pillar': pillar} if pillar else {'bp_id': bp_id})
            data = deps.offset_page(tool, params, rows, cursor, 200, 'entries', head)
            return respond(data, '{} entries'.format(len(rows)))
        rows = [{k: e.get(k) for k in ('id', 'service', 'check_id', 'title', 'severity', 'category',
                                       'affected_count', 'primary_bp', 'bp_ids')} for e in entries]
        head = dict(base, scan=report.get('scan'), totals=report.get('totals'), catalog=report.get('catalog'),
                    risk_summary=report.get('risk_summary'))
        data = deps.offset_page(tool, params, rows, cursor, 200, 'entries', head)
        return respond(data, 'directory: {} issue types'.format(len(rows)))

    @mcp.tool(name='read_wa_status', annotations=READ_ONLY)
    def read_wa_status(run_id: RunId, account_id: AccountId, pillar: Pillar, cursor: Cursor = None):
        """Well-Architected status of one pillar for an account: HRI/MRI counts, the improvement plan items of
        the pillar, and the human-review ledger rows (automated evidence is partial; PASS is not proof that a
        best practice is fully implemented)."""
        params = {'run_id': run_id, 'account_id': account_id, 'pillar': pillar, 'cursor': cursor}
        summary_raw, summary_key, failure = load_report(deps, run_id, account_id, SUMMARY)
        if failure:
            return respond(failure, failure['status'])
        remediation_raw, remediation_key, failure = load_report(deps, run_id, account_id, REMEDIATION)
        if failure:
            return respond(failure, failure['status'])
        summary = json.loads(summary_raw.decode('utf-8'))
        remediation = json.loads(remediation_raw.decode('utf-8'))
        wa = dict(summary.get('well_architected') or {})
        prefix = PILLAR_PREFIX[pillar]
        ledger = [row for row in wa.pop('human_review_ledger', None) or []
                  if str(row.get('bp_id', '')).startswith(prefix)]
        evidence = {}
        for row in ledger:
            evidence[row.get('automated_evidence')] = evidence.get(row.get('automated_evidence'), 0) + 1
        head = {
            'run_id': run_id, 'account_id': account_id, 'pillar': pillar,
            'risk_summary': [row for row in remediation.get('risk_summary') or [] if row.get('area_id') == pillar],
            'improvement_plan': [item for item in remediation.get('improvement_plan') or []
                                 if item.get('area_id') == pillar][:50],
            'ledger_evidence_counts': evidence, 'catalog': remediation.get('catalog'),
            'well_architected': {k: v for k, v in wa.items() if size_of(v) < 2048},
            'r_id_note': R_ID_NOTE, 'source': {'run_id': run_id, 's3_keys': [summary_key, remediation_key]}}
        data = deps.offset_page('read_wa_status', params, ledger, cursor, 100, 'human_review_ledger', head)
        return respond(data, '{} {}: {} ledger rows'.format(run_id, pillar, len(ledger)))
