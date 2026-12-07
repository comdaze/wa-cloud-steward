# Title

fix(proxy): forward Skills discovery (`skills/list`, `skills/get`) to the backend

# Body

## Summary

### Changes
Pass `skills=True` when `run_proxy` builds `FastMCPProxy`. FastMCP's proxy does not forward the Skills extension (`io.modelcontextprotocol/skills`) unless asked; its `skills` option defaults to `False`.

Add a regression assertion in `test_setup_mcp_mode`, and a test that drives a real `FastMCPProxy` and `Client` against a backend serving one skill, with `skills` on and off.

### Why
`InitializeMiddleware` replaces the proxy's capabilities with the backend's on `server/discover`, so a backend that serves skills makes the proxy advertise the Skills extension. With #481 on `main`, a 2026-07-28 client now sees that declaration. The proxy then answers `skills/list` and `skills/get` with `Method not found`: it promises the extension and does not implement it.

Reading a skill's files still works today, because those go through `resources/read`. What is missing is discovery: the client cannot list the backend's skills or get a skill entry with its file manifest and digests.

### User experience
Before: an MCP client that supports Skills, connected through the proxy to an AgentCore Runtime MCP server that serves skills, sees the extension but gets `Method not found` from `skills/list`.

After: the client lists the backend's skills and reads them through the proxy, the same as when it connects to the backend directly. Backends that serve no skills are unaffected. Legacy (2025-11-25) clients are unaffected: the Skills extension needs a 2026-07-28 connection either way.

## Testing
- New and existing unit tests pass: `uv run pytest -q tests/unit packages/proxy/tests` (397 passed).
- `ruff check`, `ruff format --check` and `pyright` pass on the changed files.
- Manual check over stdio, against a local FastMCP 4.2.7 server serving one 17-file skill (no SigV4 validation on the local backend):

  | Proxy build | `skills/list` | `read_skill` (size and digest verified) |
  |---|---|---|
  | released 2.0.0 | fails: the extension is not advertised | ok |
  | `main` (with #481) | `Method not found` | ok |
  | `main` + this change | ok, 1 skill | ok |

- Against Bedrock AgentCore Runtime in cn-north-1 (2.0.0, before this change): tools and `resources/read` work through the proxy; `skills/list` and `skills/get` return `-32601`. A FastMCP client connecting directly with SigV4 lists and reads the same skill.

## Related
- #481 (backend negotiates 2026-07-28; this change is what makes the advertised Skills extension usable)
- #451 (forwarding client extension capabilities to the backend)

## Checklist
- [x] Reviewed the contributing guidelines and the diff
- [x] Tested the change
- [x] Not a breaking change

By submitting this pull request, I confirm that you can use, modify, copy, and redistribute this contribution, under the terms of your choice.
