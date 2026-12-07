"""Scripted Strands model for tests: no network. Each ``stream`` call plays the next scripted turn.

A turn is ``('text', str)`` or ``('tool', name, input_dict)``; a turn may be a list of those.
"""

import json
from typing import Any, AsyncGenerator, List

from strands.models import Model


class ScriptedModel(Model):
    def __init__(self, turns: List[Any]):
        self.turns = list(turns)
        self.calls: List[dict] = []  # what the model was shown: tool names and last messages
        self._n = 0

    def update_config(self, **model_config: Any) -> None:
        pass

    def get_config(self) -> Any:
        return {'model_id': 'scripted'}

    async def structured_output(self, output_model, prompt, system_prompt=None, **kwargs):  # pragma: no cover
        raise NotImplementedError
        yield

    async def stream(self, messages, tool_specs=None, system_prompt=None, *, tool_choice=None, **kwargs
                     ) -> AsyncGenerator[dict, None]:
        self.calls.append({'tools': sorted(s['name'] for s in (tool_specs or [])), 'messages': json.loads(
            json.dumps(messages, default=str)), 'system_prompt': system_prompt})
        turn = self.turns[self._n] if self._n < len(self.turns) else ('text', 'done')
        self._n += 1
        parts = turn if isinstance(turn, list) else [turn]
        yield {'messageStart': {'role': 'assistant'}}
        index = 0
        stop = 'end_turn'
        for part in parts:
            if part[0] == 'text':
                yield {'contentBlockStart': {'start': {}, 'contentBlockIndex': index}}
                yield {'contentBlockDelta': {'delta': {'text': part[1]}, 'contentBlockIndex': index}}
            else:
                stop = 'tool_use'
                yield {'contentBlockStart': {'start': {'toolUse': {'name': part[1], 'toolUseId': 'tu{}{}'.format(self._n, index)}},
                                             'contentBlockIndex': index}}
                yield {'contentBlockDelta': {'delta': {'toolUse': {'input': json.dumps(part[2])}}, 'contentBlockIndex': index}}
            yield {'contentBlockStop': {'contentBlockIndex': index}}
            index += 1
        yield {'messageStop': {'stopReason': stop}}
        yield {'metadata': {'usage': {'inputTokens': 1, 'outputTokens': 1, 'totalTokens': 2}, 'metrics': {'latencyMs': 1}}}
