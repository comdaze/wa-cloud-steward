"""Checks 5/6: drive mcp-proxy-for-aws-cli (stdio) with the FastMCP client (Skills client side).

usage: proxy_client.py PROXY_BIN URL REGION [auto|legacy|2026-07-28]   (credentials from the caller's environment)
"""
import asyncio, os, sys
from fastmcp import Client
from fastmcp.skills import SkillsClientExtension
from fastmcp.client.transports import StdioTransport


async def main(proxy, url, region, mode="auto"):
    t = StdioTransport(command=proxy, args=[url, "--region", region, "--service", "bedrock-agentcore"], env=dict(os.environ))
    async with Client(t, timeout=120, mode=mode, extensions=[SkillsClientExtension()]) as c:
        print("connected, mode", mode)
        print("tools:", [x.name for x in await c.list_tools()])
        for name, fn in [("list_skills_mcp", lambda: c.list_skills_mcp()), ("list_skills", lambda: c.list_skills())]:
            try:
                r = await fn(); print(name, "OK", repr(r)[:300])
            except Exception as e:
                print(name, "FAIL", type(e).__name__, str(e)[:400])
        try:
            sk = await c.read_skill("skill://aws-service-screener/SKILL.md")
            print("read_skill OK: files", len(sk.files), "name", sk.name, "(digest+size verified by client)")
        except Exception as e:
            print("read_skill FAIL", type(e).__name__, str(e)[:600])

asyncio.run(main(*sys.argv[1:5]))
