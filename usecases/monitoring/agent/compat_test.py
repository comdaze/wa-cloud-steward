"""Pre-deployment model compatibility test for customers (design 5.1): chat, tool call, streaming.

    MODEL_API_KEY=... python compat_test.py https://llm.example.com/v1 my-model [--allow-cidr 10.1.0.0/16]

Runs the same three checks and the same SSRF rules as the portal self-test. The key is read from the environment so it
never appears in the shell history or process list.
"""

import argparse
import asyncio
import json
import os
import sys

import model_config
import net_guard


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('base_url')
    parser.add_argument('model_id')
    parser.add_argument('--allow-cidr', action='append', default=[], help='internal-mode CIDR (ModelEndpointAllowedCidrs)')
    parser.add_argument('--port', action='append', type=int, default=[443])
    args = parser.parse_args(argv)
    key = os.environ.get('MODEL_API_KEY', '')
    if not key:
        print('set MODEL_API_KEY', file=sys.stderr)
        return 2
    policy = net_guard.EndpointPolicy(allowed_ports=tuple(args.port), allowed_cidrs=tuple(args.allow_cidr))
    try:
        result = asyncio.run(model_config.run_selftest({'base_url': args.base_url, 'model_id': args.model_id}, key, policy))
    except (net_guard.EndpointError, model_config.ConfigError) as exc:
        result = {'ok': False, 'checks': {'config': {'ok': False, 'category': getattr(exc, 'category', 'bad_config')}}}
    print(json.dumps(result, indent=2))
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
