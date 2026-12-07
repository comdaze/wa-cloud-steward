"""Check 6: FastMCP Skills client (read_skill) straight to the Runtime with a SigV4 httpx auth.

usage: direct_client.py URL REGION [auto|legacy|2026-07-28]
"""
import asyncio, sys
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.skills import SkillsClientExtension
import httpx2 as httpx   # fastmcp 4.2.7 imports httpx2


class SigV4(httpx.Auth):
    requires_request_body = True
    def __init__(self, region):
        self.region = region; self.creds = boto3.Session().get_credentials().get_frozen_credentials()
    def auth_flow(self, request):
        keep = {k: v for k, v in request.headers.items() if k.lower() not in ("connection", "accept-encoding")}
        aws = AWSRequest(method=request.method, url=str(request.url), data=request.content, headers=keep)
        SigV4Auth(self.creds, "bedrock-agentcore", self.region).add_auth(aws)
        for k, v in aws.headers.items(): request.headers[k] = v
        yield request


async def main(url, region, mode="auto"):
    t = StreamableHttpTransport(url, auth=SigV4(region))
    async with Client(t, timeout=120, mode=mode, extensions=[SkillsClientExtension()]) as c:
        print("connected, mode", mode)
        print("tools:", [x.name for x in await c.list_tools()])
        sk = await c.list_skills(); print("list_skills OK:", [s.uri for s in sk])
        s = await c.read_skill(sk[0].uri)
        print("read_skill OK: name", s.name, "files", len(s.files), "(size+sha256 of every file verified by client)")

asyncio.run(main(*sys.argv[1:4]))
