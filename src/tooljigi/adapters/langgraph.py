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

Only use ``runtime.context`` for the caller if your application (not the API
client) fills it: on LangGraph Server it is whatever the request sent, so take
the caller from your authentication instead.

The session id (for tool-budget's session limits and repeat detection) is the
graph's ``thread_id`` unless the active ``jigi.context(..., session=...)`` sets
one; pass ``session_from=`` to choose another.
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

__all__ = ["awrap_tool_call", "thread_id", "tool_node_kwargs", "wrap_tool_call"]

ContextFrom = Callable[[Any], Any]
SessionFrom = Callable[[Any], "str | None"]
META = {"framework": "langgraph"}


def thread_id(runtime: Any) -> str | None:
    """The LangGraph ``thread_id`` of the run (``config["configurable"]["thread_id"]``), or ``None``."""
    config = getattr(runtime, "config", None)
    configurable = config.get("configurable") if isinstance(config, Mapping) else None
    value = configurable.get("thread_id") if isinstance(configurable, Mapping) else None
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    return value if isinstance(value, str) and value else None


class _Session:
    """Which session id a call gets: ``session_from``'s answer, else the thread id if no context set one."""

    def __init__(self, jigi: Jigi, session_from: SessionFrom | None) -> None:
        self._jigi = jigi
        self._explicit = session_from is not None
        self._from: SessionFrom = session_from if session_from is not None else thread_id

    def __call__(self, runtime: Any, *, fresh: bool) -> tuple[bool, str | None]:
        """``(set, value)``: whether to set the session, and to what."""
        if not self._explicit and not fresh and self._jigi.current_session() is not None:
            return False, None
        value = self._from(runtime)
        if value is not None and not isinstance(value, str):
            raise TypeError(f"session_from must return a string or None, got {type(value).__name__}")
        return True, value


def _meta(request: ToolCallRequest) -> dict[str, Any]:
    """Adapter facts for gates; ``tool`` is the tool object that will run (for tool-locker)."""
    tool = getattr(request, "tool", None)
    return {**META, "tool": tool} if tool is not None else dict(META)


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
    jigi: Jigi, *, context_from: ContextFrom | None = None, session_from: SessionFrom | None = None
) -> Callable[[ToolCallRequest, Callable[[ToolCallRequest], Any]], Any]:
    """Sync ``wrap_tool_call`` interceptor for ``ToolNode``.

    Args:
        jigi: The gates to enforce.
        context_from: Called with the request's ``runtime`` to get the caller.
            If omitted, the active ``jigi.context(...)`` is used.
        session_from: Called with the request's ``runtime`` to get the session id.
            Defaults to the thread id (unless the active context set a session).
    """
    sessions = _Session(jigi, session_from)

    def interceptor(request: ToolCallRequest, execute: Callable[[ToolCallRequest], Any]) -> Any:
        name, args = _parts(request)

        def run() -> Any:
            return jigi.execute(
                name,
                args,
                lambda final: execute(_with_args(request, args, final)),
                meta=_meta(request),
                denied=lambda _: _denied(jigi, request),
            )

        if context_from is None:
            change, session = sessions(request.runtime, fresh=False)
            if not change:
                return run()
            with jigi.session(session):
                return run()
        _, session = sessions(request.runtime, fresh=True)
        with jigi.context(context_from(request.runtime), session=session):
            return run()

    return interceptor


def awrap_tool_call(
    jigi: Jigi, *, context_from: ContextFrom | None = None, session_from: SessionFrom | None = None
) -> Callable[[ToolCallRequest, Callable[[ToolCallRequest], Awaitable[Any]]], Awaitable[Any]]:
    """Async version of :func:`wrap_tool_call`; supports async resolvers and approvers."""
    sessions = _Session(jigi, session_from)

    async def interceptor(request: ToolCallRequest, execute: Callable[[ToolCallRequest], Awaitable[Any]]) -> Any:
        name, args = _parts(request)

        async def run() -> Any:
            return await jigi.aexecute(
                name,
                args,
                lambda final: execute(_with_args(request, args, final)),
                meta=_meta(request),
                denied=lambda _: _denied(jigi, request),
            )

        if context_from is None:
            change, session = sessions(request.runtime, fresh=False)
            if not change:
                return await run()
            with jigi.session(session):
                return await run()
        _, session = sessions(request.runtime, fresh=True)
        async with jigi.acontext(context_from(request.runtime), session=session):
            return await run()

    return interceptor


def tool_node_kwargs(
    jigi: Jigi, *, context_from: ContextFrom | None = None, session_from: SessionFrom | None = None
) -> dict[str, Any]:
    """``wrap_tool_call`` and ``awrap_tool_call`` together, for ``ToolNode(**...)``."""
    return {
        "wrap_tool_call": wrap_tool_call(jigi, context_from=context_from, session_from=session_from),
        "awrap_tool_call": awrap_tool_call(jigi, context_from=context_from, session_from=session_from),
    }
