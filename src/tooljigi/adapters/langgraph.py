"""LangGraph ``ToolNode`` interceptors.

Every tool call runs through the gates. A refused call becomes an error
``ToolMessage`` the model can read; the tool body never runs::

    from langgraph.prebuilt import ToolNode
    from tooljigi.adapters.langgraph import tool_node_kwargs

    node = ToolNode(tools, **tool_node_kwargs(jigi))

    with jigi.context(current_user):
        model = llm.bind_tools(jigi.filter(tools))
        graph.invoke(...)

Or resolve the caller per call from LangGraph's runtime context::

    ToolNode(tools, **tool_node_kwargs(jigi, context_from=lambda runtime: runtime.context))
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import Any

try:
    from langchain_core.messages import ToolMessage
    from langgraph.prebuilt.tool_node import ToolCallRequest
except ImportError as exc:  # pragma: no cover - exercised only without langgraph
    raise ImportError("tooljigi.adapters.langgraph requires LangGraph: pip install 'tooljigi[langgraph]'") from exc

from tooljigi.jigi import Jigi

__all__ = ["awrap_tool_call", "tool_node_kwargs", "wrap_tool_call"]

ContextFrom = Callable[[Any], Any]
META = {"framework": "langgraph"}


def _denied(jigi: Jigi, request: ToolCallRequest) -> ToolMessage:
    call = request.tool_call
    return ToolMessage(
        content=jigi.deny_message, tool_call_id=call.get("id") or "", name=call.get("name"), status="error"
    )


def _parts(request: ToolCallRequest) -> tuple[str, Any]:
    """Name and arguments exactly as the model sent them: arguments that are not a mapping are
    passed on as they are, so tooljigi denies them (``invalid_args``) instead of checking ``{}``."""
    call = request.tool_call
    args = call.get("args")
    return call.get("name"), dict(args) if isinstance(args, Mapping) else args


def _with_args(request: ToolCallRequest, args: Any, final: Mapping[str, Any]) -> ToolCallRequest:
    if dict(final) == args:
        return request
    return request.override(tool_call={**request.tool_call, "args": dict(final)})


def wrap_tool_call(
    jigi: Jigi, *, context_from: ContextFrom | None = None
) -> Callable[[ToolCallRequest, Callable[[ToolCallRequest], Any]], Any]:
    """Sync ``wrap_tool_call`` interceptor for ``ToolNode``.

    Args:
        jigi: The gates to enforce.
        context_from: Called with the request's ``runtime`` to get the caller.
            If omitted, the active ``jigi.context(...)`` is used.
    """

    def interceptor(request: ToolCallRequest, execute: Callable[[ToolCallRequest], Any]) -> Any:
        name, args = _parts(request)

        def run() -> Any:
            return jigi.execute(
                name,
                args,
                lambda final: execute(_with_args(request, args, final)),
                meta=META,
                denied=lambda _: _denied(jigi, request),
            )

        if context_from is None:
            return run()
        with jigi.context(context_from(request.runtime)):
            return run()

    return interceptor


def awrap_tool_call(
    jigi: Jigi, *, context_from: ContextFrom | None = None
) -> Callable[[ToolCallRequest, Callable[[ToolCallRequest], Awaitable[Any]]], Awaitable[Any]]:
    """Async version of :func:`wrap_tool_call`; supports async resolvers and approvers."""

    async def interceptor(request: ToolCallRequest, execute: Callable[[ToolCallRequest], Awaitable[Any]]) -> Any:
        name, args = _parts(request)

        async def run() -> Any:
            return await jigi.aexecute(
                name,
                args,
                lambda final: execute(_with_args(request, args, final)),
                meta=META,
                denied=lambda _: _denied(jigi, request),
            )

        if context_from is None:
            return await run()
        async with jigi.acontext(context_from(request.runtime)):
            return await run()

    return interceptor


def tool_node_kwargs(jigi: Jigi, *, context_from: ContextFrom | None = None) -> dict[str, Any]:
    """``wrap_tool_call`` and ``awrap_tool_call`` together, for ``ToolNode(**...)``."""
    return {
        "wrap_tool_call": wrap_tool_call(jigi, context_from=context_from),
        "awrap_tool_call": awrap_tool_call(jigi, context_from=context_from),
    }
