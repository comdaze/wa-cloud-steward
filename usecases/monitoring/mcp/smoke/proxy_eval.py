"""Drive an mcp-proxy-for-aws build over stdio against a local FastMCP server.

usage: proxy_eval.py PROXY_CMD... -- URL MODE
Dummy AWS credentials are set for the child: the local server ignores SigV4.
"""
import asyncio
import os
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from fastmcp.skills import SkillsClientExtension


async def main(cmd, url, mode):
    env = dict(os.environ, AWS_ACCESS_KEY_ID='AKIDEXAMPLEEXAMPLE00', AWS_SECRET_ACCESS_KEY='dummy-secret',
               AWS_REGION='us-east-1', AWS_DEFAULT_REGION='us-east-1')
    for k in ('AWS_PROFILE', 'AWS_DEFAULT_PROFILE', 'AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE',
              'AWS_SESSION_TOKEN'):
        env.pop(k, None)
    t = StdioTransport(command=cmd[0], args=cmd[1:] + [url, '--region', 'us-east-1', '--service',
                                                       'bedrock-agentcore'], env=env)
    out = {}
    try:
        async with Client(t, timeout=60, mode=mode, extensions=[SkillsClientExtension()]) as c:
            out['tools'] = sorted(x.name for x in await c.list_tools())
            try:
                r = await c.list_skills()
                out['skills/list'] = 'OK %d skill(s)' % len(r)
            except Exception as e:
                out['skills/list'] = 'FAIL %s %s' % (type(e).__name__, str(e)[:120])
            try:
                sk = await c.read_skill('skill://aws-service-screener/SKILL.md')
                out['read_skill'] = 'OK %d files verified' % len(sk.files)
            except Exception as e:
                out['read_skill'] = 'FAIL %s %s' % (type(e).__name__, str(e)[:120])
    except Exception as e:
        out['connect'] = 'FAIL %s %s' % (type(e).__name__, str(e)[:200])
    print(mode, out)


i = sys.argv.index('--')
asyncio.run(main(sys.argv[1:i], sys.argv[i + 1], sys.argv[i + 2]))
