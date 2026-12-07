"""Tool modules: each registers its read-only tools on the FastMCP instance (design 4.3)."""

from tools import accounts, checks, exceptions, findings, posture, reports, runs

MODULES = (accounts, posture, findings, runs, reports, checks, exceptions)


def register_all(mcp, deps):
    for module in MODULES:
        module.register(mcp, deps)
