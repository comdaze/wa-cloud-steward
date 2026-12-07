"""Raw MCP requests to a local server or an AgentCore Runtime (SigV4). Prints status, key headers, body.

usage: probe.py URL [--region R] [--base BASE_URL_FOR_PING] check1|check2|check4|check8|all
Credentials come from the environment (the caller's aws_access prefix); nothing is read or printed here.
"""
import argparse, hashlib, json, sys, time, uuid
import boto3, httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

NEW = "2026-07-28"; OLD = "2025-11-25"
SKILLS = "io.modelcontextprotocol/skills"


def envelope(version=NEW):
    return {"io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {"extensions": {SKILLS: {}}},
            "io.modelcontextprotocol/clientInfo": {"name": "ssmon-probe", "version": "0"}}


class P:
    def __init__(self, url, region=None, service="bedrock-agentcore"):
        self.url, self.region, self.service = url, region, service
        self.c = httpx.Client(timeout=120)
        self.creds = boto3.Session().get_credentials().get_frozen_credentials() if region else None

    def send(self, method, url, body=None, headers=None):
        headers = dict(headers or {})
        data = json.dumps(body).encode() if body is not None else b""
        if self.region:
            req = AWSRequest(method=method, url=url, data=data, headers=headers)
            SigV4Auth(self.creds, self.service, self.region).add_auth(req)
            headers = dict(req.headers)
        return self.c.request(method, url, content=data or None, headers=headers)

    def rpc(self, method, params=None, version=NEW, extra=None, session=None, id=1):
        h = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
        p = dict(params or {})
        if version == NEW:
            h["mcp-protocol-version"] = NEW
            h["mcp-method"] = method
            nm = (params or {}).get("name") or (params or {}).get("uri")
            if nm and method in ("tools/call", "resources/read", "prompts/get", "skills/get"):
                h["mcp-name"] = nm
            p["_meta"] = envelope()
        elif version:
            h["mcp-protocol-version"] = version
        if session: h["mcp-session-id"] = session
        h.update(extra or {})
        body = {"jsonrpc": "2.0", "id": id, "method": method, "params": p}
        t = time.time()
        r = self.send("POST", self.url, body, h)
        return r, time.time() - t


def show(tag, r, dt=None, limit=1500):
    keep = {k: v for k, v in r.headers.items() if k.lower().startswith(("mcp-", "x-amzn", "content-type"))}
    txt = r.text
    print(f"--- {tag}: HTTP {r.status_code} {len(r.content)}B {'%.1fs' % dt if dt else ''} {keep}")
    print(txt[:limit] + (" ...[cut]" if len(txt) > limit else ""))


def body_json(r):
    t = r.text
    if t.startswith("event:") or "\ndata:" in t or t.startswith("data:"):
        for ln in t.splitlines():
            if ln.startswith("data:"):
                return json.loads(ln[5:])
    try: return r.json()
    except Exception: return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url"); ap.add_argument("what"); ap.add_argument("--region")
    ap.add_argument("--ping-url")
    a = ap.parse_args()
    p = P(a.url, a.region)
    w = a.what
    if w in ("check1", "all"):
        for m, pr in [("server/discover", {}), ("tools/list", {}), ("skills/list", {})]:
            r, dt = p.rpc(m, pr); show("new " + m, r, dt, 2500)
        sk = body_json(r)
        try:
            uri = sk["result"]["skills"][0]["uri"]
            r, dt = p.rpc("skills/get", {"uri": uri}); show("new skills/get", r, dt, 1500)
            r, dt = p.rpc("resources/read", {"uri": uri}); show("new resources/read SKILL.md", r, dt, 600)
            r, dt = p.rpc("resources/read", {"uri": "skill://nope/SKILL.md"}); show("new resources/read unknown", r, dt, 600)
            r, dt = p.rpc("skills/get", {"uri": "skill://nope/SKILL.md"}); show("new skills/get unknown", r, dt, 600)
        except Exception as e:
            print("skills/get chain failed:", repr(e))
        r, dt = p.rpc("tools/call", {"name": "echo_headers", "arguments": {}}, session="sess-new-" + uuid.uuid4().hex[:6]); show("new tools/call echo_headers (+mcp-session-id)", r, dt)
        r, dt = p.rpc("tools/call", {"name": "echo_headers", "arguments": {}},
                      extra={"x-amzn-bedrock-agentcore-runtime-session-id": "rt-sess-" + "x" * 30}); show("new tools/call echo_headers (+runtime sid)", r, dt)
    if w in ("check2", "all"):
        sid = "smoke-old-" + uuid.uuid4().hex[:8]
        init = {"protocolVersion": OLD, "capabilities": {}, "clientInfo": {"name": "ssmon-probe", "version": "0"}}
        r, dt = p.rpc("initialize", init, version=None, session=sid); show("old initialize", r, dt)
        r, dt = p.rpc("tools/list", {}, version=OLD, session=sid, id=2); show("old tools/list", r, dt, 800)
        r, dt = p.rpc("tools/call", {"name": "echo_headers", "arguments": {}}, version=OLD, session=sid, id=3); show("old tools/call", r, dt)
        for m, pr in [("skills/list", {}), ("skills/get", {"uri": "skill://aws-service-screener/SKILL.md"})]:
            r, dt = p.rpc(m, pr, version=OLD, session=sid, id=4); show("old " + m, r, dt, 600)
        r, dt = p.rpc("resources/read", {"uri": "skill://aws-service-screener/SKILL.md"}, version=OLD, session=sid, id=5); show("old resources/read skill://", r, dt, 300)
        r, dt = p.rpc("tools/list", {}, version="1999-01-01", session=sid, id=6); show("bad version header", r, dt, 600)
    if w in ("check4", "all"):
        base = a.ping_url or a.url
        t = time.time(); r = p.send("GET", base); show("GET /ping", r, time.time() - t)
    if w in ("check8", "all"):
        for kb in (1024, 3072, 6144, 10240):
            r, dt = p.rpc("tools/call", {"name": "big", "arguments": {"size_kb": kb}})
            j = body_json(r)
            ln = None
            try: ln = len(j["result"]["content"][0]["text"])
            except Exception: pass
            print(f"--- check8 tool big {kb}KiB: HTTP {r.status_code} wire={len(r.content)}B text_len={ln} {dt:.1f}s", (r.text[:300] if ln is None else ""))
        for kb in (3072, 6144):
            r, dt = p.rpc("resources/read", {"uri": f"smoke://blob/{kb}"})
            j = body_json(r)
            ln = None
            try: ln = len(j["result"]["contents"][0]["text"])
            except Exception: pass
            print(f"--- check8 resources/read {kb}KiB: HTTP {r.status_code} wire={len(r.content)}B text_len={ln} {dt:.1f}s", (r.text[:300] if ln is None else ""))

main()
