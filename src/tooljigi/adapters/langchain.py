"""LangChain agent middleware (``langchain.agents.create_agent``).

One middleware filters the tools in every model request and runs every tool
call through the gates::

    from langchain.agents import create_agent
    from tooljigi.adapters.langchain import JigiMiddleware

    agent = create_agent(
        model,
        tools=tools,
        middleware=[JigiMiddleware(jigi, context_from=lambda runtime: runtime.context)],
    )
    agent.invoke({"messages": [...]}, context=current_user)

Without ``context_from`` the active ``jigi.context(...)`` is used. Provider
tools passed as dicts are kept only if their ``name`` (or ``function.name``)
is allowed.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

try:
    from langchain.agents.middleware import AgentMiddleware, ModelRequest
    from langchain_core.messages import ToolMessage
    from langgraph.prebuilt.tool_node import ToolCallRequest
except ImportError as exc:  # pragma: no cover - exercised only without langchain
    raise ImportError("tooljigi.adapters.langchain requires LangChain 1.x: pip install 'tooljigi[langchain]'") from exc

from tooljigi.adapters.langgraph import awrap_tool_call, wrap_tool_call
from tooljigi.jigi import Jigi

__all__ = ["JigiMiddleware", "tool_name"]

ContextFrom = Callable[[Any], Any]


def tool_name(tool: object) -> object:
    """Name of a LangChain tool: a ``BaseTool`` or a provider tool dict."""
    if isinstance(tool, dict):
        name = tool.get("name")
        if name is None and isinstance(tool.get("function"), dict):
            name = tool["function"].get("name")
        return name
    return getattr(tool, "name", None)


class JigiMiddleware(AgentMiddleware):
    """LangChain v1 agent middleware enforcing a :class:`~tooljigi.Jigi`."""

    def __init__(self, jigi: Jigi, *, context_from: ContextFrom | None = None) -> None:
        super().__init__()
        if not isinstance(jigi, Jigi):
            raise TypeError("jigi must be a tooljigi.Jigi")
        self._jigi = jigi
        self._context_from = context_from
        self._wrap = wrap_tool_call(jigi, context_from=context_from)
        self._awrap = awrap_tool_call(jigi, context_from=context_from)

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
