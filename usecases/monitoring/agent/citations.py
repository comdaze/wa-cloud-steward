"""Structured citations and verification helpers (design 4.3).

Runtime side: ``AgentAnswer`` (the Strands structured-output model), ``ToolRecorder`` (signed tool-call records for
documentation fetches) and the quote check against fetched text.
Portal-backend side: ``verify_answer`` re-checks everything against the portal's own store; nothing the Runtime says is
trusted without a signature (documentation citations) or a store lookup (data citations).
"""

import hashlib
import json
import re
import time
from typing import Annotated, Any, Dict, List, Literal, Optional, Protocol, Tuple, Union

from pydantic import BaseModel, Field

import invocation_token

RUN_ID = re.compile(r'\b\d{8}T\d{12}Z-[0-9a-f]{8}\b')
FINDING_ID = re.compile(r'\b[0-9a-f]{64}\b')
BP_ID = re.compile(r'\b[A-Z]{3,4}\d{2}-BP\d{2}\b')
# Phase 2 4.4: R-xxx ids only mean something inside one run; they are not citable objects, so they are not reconciled.
CITABLE_PATTERNS = (('run', RUN_ID), ('finding', FINDING_ID), ('bp', BP_ID))


class RunCitation(BaseModel):
    type: Literal['run']
    run_id: str


class FindingCitation(BaseModel):
    type: Literal['finding']
    run_id: str
    finding_id: str
    field: str
    quote: str


class BpCitation(BaseModel):
    type: Literal['bp']
    bp_id: str


class DocCitation(BaseModel):
    type: Literal['doc']
    url: str
    quote: str


# Tagged union on ``type`` (design 4.3: no loose "one of" shapes).
Citation = Annotated[Union[RunCitation, FindingCitation, BpCitation, DocCitation], Field(discriminator='type')]


class Figure(BaseModel):
    label: str
    value: float
    citation: int = Field(ge=0, description='Index into citations')


class AgentAnswer(BaseModel):
    """Final answer. Every statistic in ``answer`` must appear in ``figures`` with the citation that supports it."""
    answer: str
    citations: List[Citation] = Field(default_factory=list)
    figures: List[Figure] = Field(default_factory=list)


def _sha(value: Any) -> str:
    data = value if isinstance(value, bytes) else (value if isinstance(value, str) else json.dumps(
        value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)).encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def _norm(text: str) -> str:
    return re.sub(r'\s+', ' ', text).strip().lower()


def quote_in(quote: str, text: str) -> bool:
    return bool(_norm(quote)) and _norm(quote) in _norm(text)


class ToolRecorder:
    """Per-request record of documentation tool calls, signed with the citation-record key (not the token key)."""

    def __init__(self, signer: invocation_token.Signer, clock=time.time):
        self.signer = signer
        self.clock = clock
        self.records: List[dict] = []
        self._documents: Dict[str, str] = {}

    def _sign(self, body: dict) -> dict:
        signature = self.signer.sign(invocation_token.canonical_json(body))
        record = dict(body, sig=invocation_token._b64e(signature))
        self.records.append(record)
        return record

    def record(self, tool: str, args: dict, result: str, urls=(), document_text: Optional[str] = None) -> dict:
        body = {'tool': tool, 'args_sha256': _sha(args), 'result_sha256': _sha(result),
                'fetched_at': int(self.clock()), 'urls': sorted(set(urls))}
        if document_text is not None:
            for url in body['urls']:
                self._documents[url] = document_text
        return self._sign(body)

    def finalize(self, citations: List[Any]) -> List[dict]:
        """Add a signed 'quote_check' record for each doc citation (substring check against the fetched text)."""
        for citation in citations:
            if getattr(citation, 'type', None) == 'doc':
                ok = citation.url in self._documents and quote_in(citation.quote, self._documents[citation.url])
                self._sign({'tool': 'quote_check', 'args_sha256': _sha({'url': citation.url, 'quote': citation.quote}),
                            'result_sha256': _sha('ok' if ok else 'fail'), 'fetched_at': int(self.clock()),
                            'urls': [citation.url], 'ok': ok})
        return self.records


def verify_record(record: dict, public_key) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    body = {k: v for k, v in record.items() if k != 'sig'}
    try:
        raw = invocation_token._b64d(record['sig'])
        der = encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
        public_key.verify(der, invocation_token.canonical_json(body), ec.ECDSA(hashes.SHA256()))
        return len(raw) == 64
    except (KeyError, ValueError, InvalidSignature, TypeError):
        return False


class PortalStore(Protocol):
    """What the backend must offer (implemented by portal/backend/portal/agent_store.py; the Runtime never sees it)."""

    def run_exists(self, run_id: str) -> bool: ...
    def finding_field(self, run_id: str, finding_id: str, field: str) -> Optional[str]: ...
    def bp_exists(self, bp_id: str) -> bool: ...
    def finding_exists(self, finding_id: str) -> bool: ...
    def recompute_figure(self, label: str, citation: Any) -> Optional[float]:
        """Return the stored value when the figure is directly computable, else None."""


def parse_answer(raw: Any) -> Tuple[Optional[AgentAnswer], Optional[str]]:
    try:
        data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        return AgentAnswer.model_validate(data), None
    except Exception as exc:  # noqa: BLE001 - any failure means "no structured citations"
        return None, type(exc).__name__


def verify_answer(answer: AgentAnswer, store: PortalStore, records: List[dict], record_public_key,
                  doc_hosts=('docs.aws.amazon.com', 'docs.amazonaws.cn')) -> dict:
    """Return {'citations': [{status, reason}], 'figures': [...], 'notes': [...]}; unverified items are marked, not dropped."""
    from urllib.parse import urlsplit
    good = [r for r in records if verify_record(r, record_public_key)]
    statuses = []
    for citation in answer.citations:
        status, reason = 'verified', ''
        if citation.type == 'run':
            if not store.run_exists(citation.run_id):
                status, reason = 'unverified', 'run_not_found'
        elif citation.type == 'finding':
            stored = store.finding_field(citation.run_id, citation.finding_id, citation.field)
            if stored is None:
                status, reason = 'unverified', 'finding_not_found'
            elif not quote_in(citation.quote, stored):
                status, reason = 'unverified', 'quote_not_in_field'
        elif citation.type == 'bp':
            if not store.bp_exists(citation.bp_id):
                status, reason = 'unverified', 'bp_not_found'
        else:
            host = (urlsplit(citation.url).hostname or '').lower()
            fetched = any(r['tool'] == 'fetch_aws_doc' and citation.url in r.get('urls', []) for r in good)
            checked = any(r['tool'] == 'quote_check' and r['args_sha256'] == _sha(
                {'url': citation.url, 'quote': citation.quote}) and r.get('ok') for r in good)
            if urlsplit(citation.url).scheme != 'https' or host not in doc_hosts:
                status, reason = 'unverified', 'host_not_allowed'
            elif not fetched:
                status, reason = 'unverified', 'not_fetched_in_this_request'
            elif not checked:
                status, reason = 'unverified', 'quote_not_in_document'
            else:
                reason = 'runtime_checked'  # shown as "Runtime 已核对", distinct from data citations
        statuses.append({'status': status, 'reason': reason})

    figures = []
    for figure in answer.figures:
        entry = {'label': figure.label, 'status': 'unchecked'}
        if figure.citation >= len(answer.citations):
            entry['status'] = 'mismatch'
        else:
            stored = store.recompute_figure(figure.label, answer.citations[figure.citation])
            if stored is not None:
                entry['status'] = 'verified' if abs(stored - figure.value) < 1e-9 else 'mismatch'
        figures.append(entry)

    notes = []
    cited = {'run': set(), 'finding': set(), 'bp': set()}
    for c in answer.citations:
        if c.type == 'run':
            cited['run'].add(c.run_id)
        elif c.type == 'finding':
            cited['finding'].add(c.finding_id)
            cited['run'].add(c.run_id)
        elif c.type == 'bp':
            cited['bp'].add(c.bp_id)
    exists = {'run': store.run_exists, 'finding': store.finding_exists, 'bp': store.bp_exists}
    for kind, pattern in CITABLE_PATTERNS:
        for literal in sorted(set(pattern.findall(answer.answer))):
            if not exists[kind](literal):
                notes.append({'id': literal, 'note': 'suspected_fabricated_id'})
            elif literal not in cited[kind]:
                notes.append({'id': literal, 'note': 'id_in_text_not_cited'})
    return {'citations': statuses, 'figures': figures, 'notes': notes,
            'any_verified': any(s['status'] == 'verified' for s in statuses)}
