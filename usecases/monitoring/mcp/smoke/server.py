"""Phase 2 smoke-gate server: one read-only tool, the real skill, /ping, request logging."""
import json
import os
import sys
import time
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.skills import Skill
from fastmcp.skills.provider import SkillCatalogProvider
from starlette.requests import Request
from starlette.responses import JSONResponse

HERE = Path(__file__).resolve().parent
SKILL_DIR = HERE / "skills" / "aws-service-screener"

mcp = FastMCP("ssmon-smoke")
if SKILL_DIR.is_dir():
    mcp.add_provider(SkillCatalogProvider([Skill.from_directory(SKILL_DIR)]))


@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False,
                       "idempotentHint": True, "openWorldHint": False})
def echo_headers() -> dict:
    """Return the request headers the server saw (session ids, protocol version)."""
    from fastmcp.server.dependencies import get_http_headers
    h = get_http_headers(include_all=True)
    keep = ("mcp-session-id", "x-amzn-bedrock-agentcore-runtime-session-id",
            "mcp-protocol-version", "x-amzn-requestid", "user-agent")
    return {k: h.get(k) for k in keep}


@mcp.tool(annotations={"readOnlyHint": True})
def big(size_kb: int = 1024) -> str:
    """Return a text result of about size_kb KiB (response-size probe)."""
    n = max(1, min(size_kb, 20480)) * 1024
    line = "0123456789abcdef" * 4 + "\n"
    return (line * (n // len(line) + 1))[:n]


@mcp.resource("smoke://blob/{kb}", mime_type="text/plain")
def blob(kb: int) -> str:
    """A text resource of kb KiB (resources/read size probe)."""
    return big(int(kb))


@mcp.custom_route("/ping", methods=["GET"])
async def ping(request: Request) -> JSONResponse:
    return JSONResponse({"status": "Healthy", "time_of_last_update": int(time.time())})


class AccessLog:
    """ASGI middleware: one JSON line per request with both session id headers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        h = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        status = {}

        async def _send(msg):
            if msg["type"] == "http.response.start":
                status["s"] = msg["status"]
            await send(msg)
        await self.app(scope, receive, _send)
        print(json.dumps({
            "ev": "req", "method": scope["method"], "path": scope["path"], "status": status.get("s"),
            "mcp_session_id": h.get("mcp-session-id"),
            "runtime_session_id": h.get("x-amzn-bedrock-agentcore-runtime-session-id"),
            "protocol_version": h.get("mcp-protocol-version"),
            "mcp_method": h.get("mcp-method"),
        }), flush=True)


if __name__ == "__main__":
    from starlette.middleware import Middleware
    mcp.run(transport="http", host="0.0.0.0", port=int(os.environ.get("PORT", "8000")),
            path="/mcp", stateless_http=True, show_banner=False,
            middleware=[Middleware(AccessLog)])
