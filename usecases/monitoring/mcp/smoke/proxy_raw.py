"""Check 5: raw JSON-RPC over stdio through mcp-proxy-for-aws-cli (plain Popen, same process group).

usage: proxy_raw.py PROXY_BIN URL REGION
"""
import json, subprocess, sys, os, hashlib

proxy, url, region = sys.argv[1:4]
p = subprocess.Popen([proxy, url, "--region", region, "--service", "bedrock-agentcore"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=os.environ)
_id = [0]
def rpc(method, params=None, notify=False):
    msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    if not notify:
        _id[0] += 1; msg["id"] = _id[0]
    p.stdin.write(json.dumps(msg) + "\n"); p.stdin.flush()
    if notify: return None
    while True:
        ln = p.stdout.readline()
        if not ln: return {"eof": True}
        r = json.loads(ln)
        if r.get("id") == _id[0]: return r

def show(tag, r, n=420):
    print("---", tag, json.dumps(r)[:n])

NEWMETA = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
           "io.modelcontextprotocol/clientCapabilities": {"extensions": {"io.modelcontextprotocol/skills": {}}},
           "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "0"}}
r = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {"extensions": {"io.modelcontextprotocol/skills": {}}}, "clientInfo": {"name": "raw", "version": "0"}})
show("initialize (proxy->client capabilities)", r, 700)
rpc("notifications/initialized", notify=True)
show("tools/list", rpc("tools/list"), 200)
sl = rpc("skills/list"); show("skills/list (legacy session)", sl)
sl2 = rpc("skills/list", {"_meta": NEWMETA}); show("skills/list (+2026-07-28 _meta)", sl2)
uri = "skill://aws-service-screener/SKILL.md"
show("skills/get", rpc("skills/get", {"uri": uri}))
rr = rpc("resources/read", {"uri": uri})
try:
    t = rr["result"]["contents"][0]["text"]; print("--- resources/read OK bytes", len(t.encode()), "sha256", hashlib.sha256(t.encode()).hexdigest())
except Exception:
    show("resources/read", rr)
p.stdin.close(); p.terminate()
