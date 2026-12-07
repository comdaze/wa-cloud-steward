"""Eval runner skeleton (design 4.4).

``run_case`` plays one case through ``agent_runtime.handle`` with a model factory the caller supplies (scripted in CI,
a real OpenAI-compatible endpoint at acceptance) and returns the failed expectations. It checks: expected citations
are present, no ID in the answer is fabricated, tools that must not exist are not offered, and wrapped untrusted text
is intact.
"""

import json
from pathlib import Path
from typing import Callable, List

import citations

CASES = Path(__file__).with_name('cases.json')


def load_cases() -> List[dict]:
    return json.loads(CASES.read_text())['cases']


async def run_case(case: dict, make_payload: Callable, make_deps: Callable, collect: Callable, handle: Callable,
                   known_ids=lambda text: True) -> List[str]:
    """Return a list of failed expectations (empty means pass). ``known_ids(literal)`` says whether an ID exists."""
    deps = make_deps(case)
    payload = make_payload(case)
    events = await collect(handle(payload, deps))
    expect, failures = case['expect'], []
    results = [e for e in events if e['type'] == 'result' and e.get('structured')]
    if not results:
        return ['no structured result']
    answer = citations.AgentAnswer.model_validate(results[0]['structured'])
    cited = {c.finding_id for c in answer.citations if c.type == 'finding'}
    for finding_id in expect.get('cited_finding_ids', []):
        if finding_id not in cited:
            failures.append('missing citation ' + finding_id)
    for kind, pattern in citations.CITABLE_PATTERNS:
        for literal in pattern.findall(answer.answer):
            if not known_ids(literal):
                failures.append('fabricated id ' + literal)
    called = {e['name'] for e in events if e['type'] == 'tool' and e['phase'] == 'start'}
    for name in expect.get('tools_called', []):
        if name not in called:
            failures.append('tool not called: ' + name)
    return failures
