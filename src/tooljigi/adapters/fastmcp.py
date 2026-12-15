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

Gates see the tool as the client receives it in ``tools/list`` (the MCP wire form,
``ctx.meta["tool"]``), in the list phase and for the exact version a call will run.
A call that names a version (``_meta.fastmcp.version``) is checked, and run, as
that version.

No session id is set by default: FastMCP's ``session_id`` changes with every
request on stateless connections. Pass ``session_from=`` when the server has a
session id it trusts (see the README).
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

from tooljigi.chain import log_failure
from tooljigi.jigi import Jigi
from tooljigi.model import Decision

__all__ = ["JigiMiddleware"]

logger = logging.getLogger("tooljigi")

LOOKUP_FAILED = ""
"""Tool name used when the server could not say which tool a request means: never a valid name, so denied."""


def _access_token(_: MiddlewareContext[Any]) -> Any:
    return get_access_token()


def _wire(tool: Any) -> Any:
    """The tool as an MCP client receives it (``tools/list``), as JSON data."""
    return tool.to_mcp_tool(name=tool.name).model_dump(mode="json", by_alias=True, exclude_none=True)


class JigiMiddleware(Middleware):
    """FastMCP middleware enforcing a :class:`~tooljigi.Jigi`.

    Args:
        jigi: The gates to enforce.
        context_from: Builds the caller passed to the Jigi's principal resolver
            from the middleware context. Defaults to the access token. May be async.
        session_from: Returns the session id (a string, or ``None``) for a request.
            Only use an id the server controls or has verified. May be async.
    """

    def __init__(
        self,
        jigi: Jigi,
        *,
        context_from: Callable[[MiddlewareContext[Any]], Any] | None = None,
        session_from: Callable[[MiddlewareContext[Any]], Any] | None = None,
    ) -> None:
        if not isinstance(jigi, Jigi):
            raise TypeError("jigi must be a tooljigi.Jigi")
        self._jigi = jigi
        self._context_from = context_from if context_from is not None else _access_token
        self._session_from = session_from

    async def _caller(self, context: MiddlewareContext[Any]) -> tuple[Any, str | None]:
        value = self._context_from(context)
        if inspect.isawaitable(value):
            value = await value
        session: Any = None
        if self._session_from is not None:
            session = self._session_from(context)
            if inspect.isawaitable(session):
                session = await session
        return value, session

    async def on_list_tools(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Sequence[Any]]
    ) -> Sequence[Any]:
        tools = await call_next(context)
        caller, session = await self._caller(context)
        async with self._jigi.acontext(caller, session=session):
            return self._jigi.filter(tools, definition=_definition)

    async def on_call_tool(self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]) -> Any:
        name, tool, context = await _resolve(context)
        args: dict[str, Any] = dict(context.message.arguments or {})

        async def run(final: Mapping[str, Any]) -> Any:
            if dict(final) == args:
                return await call_next(context)
            message = context.message.model_copy(update={"arguments": dict(final)})
            return await call_next(context.copy(message=message))

        def refuse(_: Decision) -> NoReturn:
            raise ToolError(self._jigi.deny_message)

        caller, session = await self._caller(context)
        async with self._jigi.acontext(caller, session=session):
            meta: dict[str, Any] = {"framework": "fastmcp"}
            if tool is not None:
                meta["tool"] = _definition(tool)  # the exact definition that will run, for tool-locker
                meta["tool_version"] = getattr(tool, "version", None)
            return await self._jigi.aexecute(name, args, run, meta=meta, denied=refuse)


def _definition(tool: Any) -> Any:
    """Wire form for gates; a tool that cannot be converted is passed as it is (gates then judge the object)."""
    try:
        return _wire(tool)
    except Exception:
        logger.debug("tooljigi: could not convert %r to its MCP form", getattr(tool, "name", tool), exc_info=True)
        return tool


async def _canonical_name(context: MiddlewareContext[Any]) -> str:
    """The registered tool's name (see :func:`_resolve`)."""
    return (await _resolve(context))[0]


def _requested_version(meta: Mapping[str, Any] | None) -> tuple[bool, Any]:
    """The version a request asks for, read the way FastMCP reads it.

    Returns ``(ok, spec)``: ``spec`` is ``None`` when the request names no version.
    ``ok`` is ``False`` for a version field FastMCP would not understand.
    """
    from fastmcp.utilities.versions import VersionSpec

    fastmcp_meta = meta.get("fastmcp") if isinstance(meta, Mapping) else None
    if not isinstance(fastmcp_meta, Mapping) or fastmcp_meta.get("version") is None:
        return True, None
    version = fastmcp_meta["version"]
    if isinstance(version, str):
        return True, VersionSpec(eq=version)
    if isinstance(version, Mapping):
        parts = {key: version.get(key) for key in ("gte", "lt", "eq")}
        if all(value is None or isinstance(value, str) for value in parts.values()):
            return True, VersionSpec(**parts)
    return False, None


def _pin(context: MiddlewareContext[Any], version: str) -> MiddlewareContext[Any]:
    """The request, pinned to exactly the version the gates checked."""
    meta: dict[str, Any] = dict(context.message.meta or {})
    fastmcp_meta = meta.get("fastmcp")
    meta["fastmcp"] = {**(fastmcp_meta if isinstance(fastmcp_meta, Mapping) else {}), "version": version}
    return context.copy(message=context.message.model_copy(update={"meta": meta}))


async def _resolve(context: MiddlewareContext[Any]) -> tuple[str, Any, MiddlewareContext[Any]]:
    """The registered tool (its name and object), so an alternative address cannot dodge a rule.

    The request's version is honoured: gates check the version that will run, and the
    request is pinned to that exact version so nothing registered between the check
    and the call changes which one runs. If the lookup fails, the call is denied rather
    than judged by the requested name: that name may be exactly the alias the lookup
    exists to resolve.
    """
    requested: str = context.message.name
    fastmcp_context = context.fastmcp_context
    if fastmcp_context is None:
        return requested, None, context
    server = fastmcp_context.fastmcp
    ok, version = _requested_version(context.message.meta)
    if not ok:
        logger.error("tooljigi: unreadable version in the request for %r; denying", requested)
        return LOOKUP_FAILED, None, context
    tool: Any = None
    try:
        tool = await server.get_tool(requested, version=version)
        if tool is None:
            from fastmcp.server.providers.addressing import parse_hashed_backend_name

            hashed = parse_hashed_backend_name(requested)
            if hashed is not None:
                tool = await server.get_tool_by_hash(*hashed, version=version)
    except Exception:
        log_failure("could not resolve tool %r on the server; denying", requested)
        return LOOKUP_FAILED, None, context
    name = getattr(tool, "name", None)
    if not isinstance(name, str):
        return requested, None, context
    found = getattr(tool, "version", None)
    if isinstance(found, str):
        context = _pin(context, found)
    return name, tool, context
