"""FastMCP server middleware.

Filters ``tools/list`` and runs every ``tools/call`` through the gates::

    from fastmcp import FastMCP
    from tooljigi import Jigi
    from tooljigi.adapters.fastmcp import JigiMiddleware

    # By default the principal resolver receives the request's AccessToken (or None).
    jigi = Jigi.from_file(
        "tooljigi.toml",
        gates=[...],
        principal=lambda token: {"id": token.client_id, "roles": token.claims.get("roles", [])} if token else None,
    )
    mcp = FastMCP("my-server")
    mcp.add_middleware(JigiMiddleware(jigi))

A ``modify`` verdict rewrites the call's arguments; ``ask`` goes to the Jigi's
approver. The tool body runs inside ``jigi.acontext(...)``, so functions
decorated with ``@jigi.protect`` inside it see the same caller.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Callable, Mapping, Sequence
from typing import Any, NoReturn

try:
    from fastmcp.exceptions import ToolError
    from fastmcp.server.dependencies import get_access_token
    from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
except ImportError as exc:  # pragma: no cover - exercised only without fastmcp
    raise ImportError("tooljigi.adapters.fastmcp requires FastMCP: pip install 'tooljigi[fastmcp]'") from exc

from tooljigi.jigi import Jigi
from tooljigi.model import Decision

__all__ = ["JigiMiddleware"]

logger = logging.getLogger("tooljigi")

LOOKUP_FAILED = ""
"""Tool name used when the server could not say which tool a request means: never a valid name, so denied."""


def _access_token(_: MiddlewareContext[Any]) -> Any:
    return get_access_token()


class JigiMiddleware(Middleware):
    """FastMCP middleware enforcing a :class:`~tooljigi.Jigi`.

    Args:
        jigi: The gates to enforce.
        context_from: Builds the caller passed to the Jigi's principal resolver
            from the middleware context. Defaults to the access token. May be async.
    """

    def __init__(self, jigi: Jigi, *, context_from: Callable[[MiddlewareContext[Any]], Any] | None = None) -> None:
        if not isinstance(jigi, Jigi):
            raise TypeError("jigi must be a tooljigi.Jigi")
        self._jigi = jigi
        self._context_from = context_from if context_from is not None else _access_token

    async def _caller(self, context: MiddlewareContext[Any]) -> Any:
        value = self._context_from(context)
        if inspect.isawaitable(value):
            value = await value
        return value

    async def on_list_tools(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Sequence[Any]]
    ) -> Sequence[Any]:
        tools = await call_next(context)
        async with self._jigi.acontext(await self._caller(context)):
            return self._jigi.filter(tools)

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]) -> Any:
        name = await _canonical_name(context)
        args: dict[str, Any] = dict(context.message.arguments or {})

        async def run(final: Mapping[str, Any]) -> Any:
            if dict(final) == args:
                return await call_next(context)
            message = context.message.model_copy(update={"arguments": dict(final)})
            return await call_next(context.copy(message=message))

        def refuse(_: Decision) -> NoReturn:
            raise ToolError(self._jigi.deny_message)

        async with self._jigi.acontext(await self._caller(context)):
            return await self._jigi.aexecute(name, args, run, meta={"framework": "fastmcp"}, denied=refuse)


async def _canonical_name(context: MiddlewareContext[Any]) -> str:
    """The registered tool's name, so an alternative address cannot dodge a rule.

    If the lookup itself fails, the call is denied rather than judged by the
    requested name: that name may be exactly the alias the lookup exists to resolve.
    """
    requested: str = context.message.name
    fastmcp_context = context.fastmcp_context
    if fastmcp_context is None:
        return requested
    server = fastmcp_context.fastmcp
    tool: Any = None
    try:
        tool = await server.get_tool(requested)
        if tool is None:
            from fastmcp.server.providers.addressing import parse_hashed_backend_name

            hashed = parse_hashed_backend_name(requested)
            if hashed is not None:
                tool = await server.get_tool_by_hash(*hashed)
    except Exception:
        logger.error("tooljigi: could not resolve tool %r on the server; denying", requested, exc_info=True)
        return LOOKUP_FAILED
    name = getattr(tool, "name", None)
    return name if isinstance(name, str) else requested
