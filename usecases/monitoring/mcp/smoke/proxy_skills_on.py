"""mcp-proxy-for-aws with FastMCPProxy(skills=True): the one-line change under evaluation."""
import functools

import fastmcp.server.providers.proxy as proxy_module

_original = proxy_module.FastMCPProxy.__init__


@functools.wraps(_original)
def _init(self, *args, **kwargs):
    kwargs.setdefault('skills', True)
    _original(self, *args, **kwargs)


proxy_module.FastMCPProxy.__init__ = _init

import mcp_proxy_for_aws.server as server  # noqa: E402

server.FastMCPProxy = proxy_module.FastMCPProxy
server.main()
