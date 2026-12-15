"""LangChain agent middleware (``langchain.agents.create_agent``).

One middleware filters the tools in every model request and runs every tool
call through the gates::

    from langchain.agents import create_agent
    from tooljigi.adapters.langchain import JigiMiddleware

    agent = create_agent(
        model,
        tools=tools,
        middleware=checked_middleware([..., JigiMiddleware(jigi, context_from=lambda runtime: runtime.context)]),
    )
    agent.invoke({"messages": [...]}, context=current_user)

``JigiMiddleware`` must be the **last** middleware that wraps tool calls (the one
closest to the tool). A middleware after it (``ToolRetryMiddleware``, one that
rewrites arguments, ...) would run the tool again, or with other arguments,
without the gates. :func:`checked_middleware` raises if the order is wrong.

Without ``context_from`` the active ``jigi.context(...)`` is used. Only use
``runtime.context`` if your application (not the API client) fills it. The
session id is the run's ``thread_id`` unless the active context sets one, or
``session_from=`` chooses it. Provider tools passed as dicts are kept only if
their ``name`` (or ``function.name``) is allowed.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from typing import Any

try:
    from langchain.agents.middleware import AgentMiddleware, ModelRequest
    from langchain_core.messages import ToolMessage
    from langgraph.prebuilt.tool_node import ToolCallRequest
except ImportError as exc:  # pragma: no cover - exercised only without langchain
    raise ImportError("tooljigi.adapters.langchain requires LangChain 1.x: pip install 'tooljigi[langchain]'") from exc

from tooljigi.adapters.langgraph import SessionFrom, awrap_tool_call, wrap_tool_call
from tooljigi.errors import ConfigError
from tooljigi.jigi import Jigi

__all__ = ["JigiMiddleware", "checked_middleware", "tool_name"]

ContextFrom = Callable[[Any], Any]


def _wraps_tool_calls(middleware: object) -> bool:
    kind = type(middleware)
    return any(
        getattr(kind, hook, None) is not getattr(AgentMiddleware, hook, None)
        for hook in ("wrap_tool_call", "awrap_tool_call")
    )


def checked_middleware(middleware: Iterable[Any]) -> list[Any]:
    """Return *middleware* as a list after checking that a :class:`JigiMiddleware` is in it and
    that no middleware after it wraps tool calls.

    ``create_agent`` runs the first middleware outermost. A middleware listed after
    ``JigiMiddleware`` that wraps tool calls sits between the gates and the tool: a retry
    would run the tool again unchecked, a rewrite would run arguments no gate saw.
    """
    items = list(middleware)
    positions = [i for i, item in enumerate(items) if isinstance(item, JigiMiddleware)]
    if not positions:
        raise ConfigError("no JigiMiddleware in the middleware list")
    after = [type(item).__name__ for item in items[positions[-1] + 1 :] if _wraps_tool_calls(item)]
    if after:
        raise ConfigError(
            f"{', '.join(after)} wrap(s) tool calls after JigiMiddleware and would bypass the gates "
            "(a retry runs the tool again unchecked); put JigiMiddleware last"
        )
    return items


def tool_name(tool: object) -> object:
    """Name of a LangChain tool: a ``BaseTool`` or a provider tool dict."""
    if isinstance(tool, dict):
        name = tool.get("name")
        if name is None and isinstance(tool.get("function"), dict):
            name = tool["function"].get("name")
        return name
    return getattr(tool, "name", None)


class JigiMiddleware(AgentMiddleware):
    """LangChain v1 agent middleware enforcing a :class:`~tooljigi.Jigi`.

    Put it last in ``create_agent(middleware=[...])`` (see :func:`checked_middleware`).
    """

    def __init__(
        self, jigi: Jigi, *, context_from: ContextFrom | None = None, session_from: SessionFrom | None = None
    ) -> None:
        super().__init__()
        if not isinstance(jigi, Jigi):
            raise TypeError("jigi must be a tooljigi.Jigi")
        self._jigi = jigi
        self._context_from = context_from
        self._wrap = wrap_tool_call(jigi, context_from=context_from, session_from=session_from)
        self._awrap = awrap_tool_call(jigi, context_from=context_from, session_from=session_from)

    @property
    def name(self) -> str:
        return "JigiMiddleware"

    def _filtered(self, request: ModelRequest) -> ModelRequest:
        return request.override(tools=self._jigi.filter(request.tools, name=tool_name))

    def wrap_model_call(self, request: ModelRequest, handler: Callable[[ModelRequest], Any]) -> Any:
        if self._context_from is None:
            return handler(self._filtered(request))
        with self._jigi.context(self._context_from(request.runtime)):
            filtered = self._filtered(request)
        return handler(filtered)

    async def awrap_model_call(self, request: ModelRequest, handler: Callable[[ModelRequest], Awaitable[Any]]) -> Any:
        if self._context_from is None:
            return await handler(self._filtered(request))
        async with self._jigi.acontext(self._context_from(request.runtime)):
            filtered = self._filtered(request)
        return await handler(filtered)

    def wrap_tool_call(
        self, request: ToolCallRequest, handler: Callable[[ToolCallRequest], ToolMessage | Any]
    ) -> ToolMessage | Any:
        return self._wrap(request, handler)

    async def awrap_tool_call(
        self, request: ToolCallRequest, handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Any]]
    ) -> ToolMessage | Any:
        return await self._awrap(request, handler)
