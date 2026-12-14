"""Jigi: runs the registered gates at the three enforcement points."""

from __future__ import annotations

import functools
import inspect
import logging
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any, Literal, TypeAlias, TypeVar, cast, overload

from tooljigi.builtins import AllowList, KillSwitch
from tooljigi.chain import SELF, GateRef, combine, gate_ref
from tooljigi.config import Config, load_config, parse_config
from tooljigi.errors import ConfigError, ToolDenied
from tooljigi.model import CallContext, Decision, Event, Outcome, Phase, Principal, Verdict
from tooljigi.names import is_valid_tool_name

__all__ = ["DEFAULT_DENY_MESSAGE", "Jigi", "OnDeny"]

logger = logging.getLogger("tooljigi")

OnDeny: TypeAlias = Literal["raise", "message"]
Approver: TypeAlias = Callable[[CallContext, Decision], "bool | Awaitable[bool]"]

DEFAULT_DENY_MESSAGE = "Permission denied: you are not allowed to use this tool."
"""Returned to the model when a call is refused. Reveals nothing about the rules."""

T = TypeVar("T")
F = TypeVar("F", bound=Callable[..., Any])

_UNSET: Any = object()


@dataclass(frozen=True, slots=True)
class _Scope:
    principal: Principal | None
    session: str | None = None
    failed: bool = False


def _is_async_callable(func: object) -> bool:
    return inspect.iscoroutinefunction(func) or inspect.iscoroutinefunction(getattr(func, "__call__", None))  # noqa: B004


def _tool_name(tool: object) -> object:
    if isinstance(tool, str):
        return tool
    if isinstance(tool, Mapping):  # MCP / OpenAI-style dicts
        function = tool.get("function")
        return function.get("name") if isinstance(function, Mapping) else tool.get("name")
    for attr in ("__tooljigi_name__", "__tool_rbac_name__", "name", "__name__"):
        value = getattr(tool, attr, None)
        if isinstance(value, str):
            return value
    return None


def _instantiate(obj: object, config: Config, claimed: set[str]) -> object:
    """Classes are built from their config section (``config_section`` + ``from_config``) or with no args."""
    section = getattr(obj, "config_section", None)
    if isinstance(section, str):
        claimed.add(section)
    if isinstance(obj, type):
        factory = getattr(obj, "from_config", None)
        if isinstance(section, str) and callable(factory):
            return factory(config.section(section))
        return obj()
    return obj


def _sink_callable(obj: object) -> Callable[[Event], object]:
    emit = getattr(obj, "emit", None)
    if callable(emit):
        return cast(Callable[[Event], object], emit)
    if callable(obj):
        return cast(Callable[[Event], object], obj)
    raise TypeError(f"{type(obj).__name__} is not a sink: it needs an emit(event) method or must be callable")


def _approver_from_gates(refs: Iterable[GateRef]) -> Approver | None:
    """A gate with an ``approve(ctx, decision)`` method answers ``ask`` when no approver was given."""
    found = [(ref.name, approve) for ref in refs if callable(approve := getattr(ref.obj, "approve", None))]
    if len(found) > 1:
        names = ", ".join(name for name, _ in found)
        raise ConfigError(f"more than one gate can approve ({names}): pass approver= to choose one")
    return cast(Approver, found[0][1]) if found else None


def _check_on_deny(value: object) -> None:
    if value not in ("raise", "message"):
        raise ValueError(f"on_deny must be 'raise' or 'message', got {value!r}")


class Jigi:
    """Combines gates (tool-rbac, tool-budget, ...) and enforces them.

    Three enforcement points:

    1. :meth:`filter` - what the model may see (gates run with ``phase="list"``),
    2. :meth:`check` / :meth:`execute` / :meth:`protect` - right before a tool
       runs; the security boundary,
    3. after the call - gates' ``record(ctx, outcome)`` and sinks get the result.

    Verdicts combine as deny > ask > modify > allow. No allow at all means deny.
    """

    __slots__ = (
        "_approver",
        "_deny_message",
        "_gates",
        "_on_deny",
        "_resolver",
        "_resolver_is_async",
        "_scope",
        "_sinks",
    )

    def __init__(
        self,
        gates: Iterable[object] = (),
        *,
        sinks: Iterable[object] = (),
        principal: Callable[[Any], object] | None = None,
        config: Config | Mapping[str, Any] | None = None,
        approver: Approver | None = None,
        on_deny: OnDeny = "raise",
        deny_message: str = DEFAULT_DENY_MESSAGE,
    ) -> None:
        if config is None:
            cfg = Config()
        elif isinstance(config, Config):
            cfg = config
        else:
            cfg = parse_config(config)
        if principal is not None and not callable(principal):
            raise TypeError("principal must be callable")
        if approver is not None and not callable(approver):
            raise TypeError("approver must be callable")
        _check_on_deny(on_deny)

        claimed: set[str] = set()
        refs: list[GateRef] = []
        if cfg.kill_switch_file or cfg.kill_switch_env:
            refs.append(gate_ref(KillSwitch(file=cfg.kill_switch_file, env=cfg.kill_switch_env)))
        refs.extend(gate_ref(_instantiate(gate, cfg, claimed)) for gate in gates)
        if cfg.allow or cfg.deny:
            refs.append(gate_ref(AllowList([p.raw for p in cfg.allow], [p.raw for p in cfg.deny])))
        sink_fns = [_sink_callable(_instantiate(sink, cfg, claimed)) for sink in sinks]

        unclaimed = sorted(set(cfg.sections) - claimed)
        if unclaimed:
            raise ConfigError(
                f"no registered gate or sink reads the section(s) {unclaimed} (typo, or a gate not registered?)"
            )
        if not refs:
            logger.warning("tooljigi: no gates registered; every tool call will be denied")
        if approver is None:
            approver = _approver_from_gates(refs)

        self._gates = tuple(refs)
        self._sinks = tuple(sink_fns)
        self._resolver = principal if principal is not None else Principal.of
        self._resolver_is_async = _is_async_callable(principal)
        self._approver = approver
        self._on_deny: OnDeny = on_deny
        self._deny_message = deny_message
        self._scope: ContextVar[_Scope | None] = ContextVar(f"tooljigi_scope_{id(self):x}", default=None)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str], gates: Iterable[object] = (), **kwargs: Any) -> Jigi:
        """Load ``tooljigi.toml``; each registered gate class gets its own section."""
        return cls(gates, config=load_config(path), **kwargs)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], gates: Iterable[object] = (), **kwargs: Any) -> Jigi:
        """Like :meth:`from_file`, from an already-parsed mapping."""
        return cls(gates, config=parse_config(data), **kwargs)

    @property
    def gates(self) -> tuple[str, ...]:
        """Names of the active gates, in the order they run."""
        return tuple(g.name for g in self._gates)

    @property
    def deny_message(self) -> str:
        return self._deny_message

    # ------------------------------------------------------------------ context

    @contextmanager
    def context(self, caller: Any, *, session: str | None = None) -> Iterator[None]:
        """Set the caller for the enclosed block (thread- and asyncio-safe).

        The principal resolver runs once, on entry. If it fails, every call
        in the block is denied (``principal_error``).
        """
        if self._resolver_is_async:
            raise TypeError("the principal resolver is async: use 'async with jigi.acontext(caller)'")
        token = self._scope.set(self._resolve_sync(caller, session))
        try:
            yield
        finally:
            self._scope.reset(token)

    @asynccontextmanager
    async def acontext(self, caller: Any, *, session: str | None = None) -> AsyncIterator[None]:
        """Async :meth:`context`; supports async principal resolvers."""
        token = self._scope.set(await self._resolve_async(caller, session))
        try:
            yield
        finally:
            self._scope.reset(token)

    def current_principal(self) -> Principal | None:
        """The active caller, or ``None`` outside a context (or if resolving failed)."""
        scope = self._scope.get()
        return None if scope is None or scope.failed else scope.principal

    def _resolve_sync(self, caller: Any, session: str | None) -> _Scope:
        try:
            value = self._resolver(caller)
            if inspect.isawaitable(value):
                if inspect.iscoroutine(value):
                    value.close()
                raise TypeError("the principal resolver returned an awaitable: use acontext")
            return _Scope(Principal.of(value), session)
        except Exception:
            logger.error("tooljigi: principal resolver failed; denying every call in this context", exc_info=True)
            return _Scope(None, session, failed=True)

    async def _resolve_async(self, caller: Any, session: str | None) -> _Scope:
        try:
            value = self._resolver(caller)
            if inspect.isawaitable(value):
                value = await value
            return _Scope(Principal.of(value), session)
        except Exception:
            logger.error("tooljigi: principal resolver failed; denying every call in this context", exc_info=True)
            return _Scope(None, session, failed=True)

    # -------------------------------------------------------------------- check

    def _decide(
        self,
        tool: object,
        args: object,
        phase: Phase,
        principal: Any,
        meta: Mapping[str, Any] | None,
    ) -> tuple[CallContext, Decision]:
        name = tool if isinstance(tool, str) and len(tool) <= 64 and tool.isprintable() else "<invalid>"
        if principal is not _UNSET:
            scope: _Scope | None = _Scope(Principal.of(principal))
        else:
            scope = self._scope.get()
        ctx = CallContext(
            tool=name,
            args=None,
            principal=scope.principal if scope else None,
            phase=phase,
            session=scope.session if scope else None,
            meta=dict(meta) if meta else {},
        )
        if not is_valid_tool_name(tool):
            return ctx, Decision(Verdict.DENY, name, "invalid_tool", SELF)
        if args is not None:
            if not isinstance(args, Mapping):
                return ctx, Decision(Verdict.DENY, name, "invalid_args", SELF)
            ctx = ctx.with_args(args)
        elif phase == "call":
            ctx = ctx.with_args({})
        if scope is not None and scope.failed:
            return ctx, Decision(Verdict.DENY, name, "principal_error", SELF)
        return ctx, combine(self._gates, ctx)

    def check(
        self,
        tool: object,
        args: Mapping[str, Any] | None = None,
        *,
        principal: Any = _UNSET,
        phase: Phase = "call",
        meta: Mapping[str, Any] | None = None,
    ) -> Decision:
        """Decide one call and report it to the sinks. Does not ask for approval.

        Uses the active :meth:`context` unless ``principal=`` is given (any value
        :meth:`Principal.of` accepts).
        """
        ctx, decision = self._decide(tool, args, phase, principal, meta)
        self._emit(Event("decision", ctx, decision))
        return decision

    def is_allowed(self, tool: object, args: Mapping[str, Any] | None = None, **kwargs: Any) -> bool:
        """``check(...).allowed``."""
        return self.check(tool, args, **kwargs).allowed

    def filter(
        self, tools: Iterable[T], *, name: Callable[[T], object] | None = None, principal: Any = _UNSET
    ) -> list[T]:
        """Keep the tools the caller may see: everything not denied in the list phase.

        A tool that needs approval (``ask``) stays visible. Gates find the tool
        object itself (its description, schema, ...) in ``ctx.meta["tool"]``.
        """
        get_name = name if name is not None else _tool_name
        kept = []
        for tool in tools:
            decision = self.check(get_name(tool), principal=principal, phase="list", meta={"tool": tool})
            if decision.verdict is not Verdict.DENY:
                kept.append(tool)
        return kept

    # ---------------------------------------------------------------- approval

    def _approval_result(self, ctx: CallContext, asked: Decision, answer: object) -> Decision:
        if answer is True:
            verdict = Verdict.MODIFY if asked.args is not None else Verdict.ALLOW
            return replace(asked, verdict=verdict, reason=f"approved: {asked.reason}")
        return Decision(Verdict.DENY, asked.tool, "approval_denied", asked.gate)

    def _approve_sync(self, ctx: CallContext, decision: Decision) -> Decision:
        if decision.verdict is not Verdict.ASK:
            return decision
        if self._approver is None:
            result = Decision(Verdict.DENY, decision.tool, "approval_unavailable", SELF)
        else:
            try:
                answer = self._approver(ctx, decision)
                if inspect.isawaitable(answer):
                    if inspect.iscoroutine(answer):
                        answer.close()
                    raise TypeError("the approver is async: use aexecute or an async tool")
                result = self._approval_result(ctx, decision, answer)
            except Exception:
                logger.error("tooljigi: approver failed; denying %r", decision.tool, exc_info=True)
                result = Decision(Verdict.DENY, decision.tool, "approval_error", SELF)
        self._emit(Event("decision", ctx, result))
        return result

    async def _approve_async(self, ctx: CallContext, decision: Decision) -> Decision:
        if decision.verdict is not Verdict.ASK:
            return decision
        if self._approver is None:
            result = Decision(Verdict.DENY, decision.tool, "approval_unavailable", SELF)
        else:
            try:
                answer = self._approver(ctx, decision)
                if inspect.isawaitable(answer):
                    answer = await answer
                result = self._approval_result(ctx, decision, answer)
            except Exception:
                logger.error("tooljigi: approver failed; denying %r", decision.tool, exc_info=True)
                result = Decision(Verdict.DENY, decision.tool, "approval_error", SELF)
        self._emit(Event("decision", ctx, result))
        return result

    # --------------------------------------------------------------- execution

    def _finish(self, ctx: CallContext, decision: Decision, outcome: Outcome) -> None:
        for gate in self._gates:
            if gate.record is not None:
                try:
                    gate.record(ctx, outcome)
                except Exception:
                    logger.exception("tooljigi: gate %r failed to record a result", gate.name)
        self._emit(Event("result", ctx, decision, outcome))

    def execute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], T],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> T:
        """Check, ask if needed, run ``call(final_args)``, then record. Raises :class:`ToolDenied`."""
        ctx, decision = self._decide(tool, args, "call", _UNSET, meta)
        self._emit(Event("decision", ctx, decision))
        decision = self._approve_sync(ctx, decision)
        if not decision.allowed:
            raise ToolDenied(decision)
        final = decision.args if decision.args is not None else (ctx.args or {})
        run_ctx = ctx.with_args(final)
        start = time.perf_counter()
        try:
            result = call(final)
        except Exception as exc:
            self._finish(run_ctx, decision, Outcome(False, _ms(start), type(exc).__name__))
            raise
        self._finish(run_ctx, decision, Outcome(True, _ms(start), None, result))
        return result

    async def aexecute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], Awaitable[T]],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> T:
        """Async :meth:`execute`; supports async approvers."""
        ctx, decision = self._decide(tool, args, "call", _UNSET, meta)
        self._emit(Event("decision", ctx, decision))
        decision = await self._approve_async(ctx, decision)
        if not decision.allowed:
            raise ToolDenied(decision)
        final = decision.args if decision.args is not None else (ctx.args or {})
        run_ctx = ctx.with_args(final)
        start = time.perf_counter()
        try:
            result = await call(final)
        except Exception as exc:
            self._finish(run_ctx, decision, Outcome(False, _ms(start), type(exc).__name__))
            raise
        self._finish(run_ctx, decision, Outcome(True, _ms(start), None, result))
        return result

    # ----------------------------------------------------------------- protect

    @overload
    def protect(self, name: F, /) -> F: ...

    @overload
    def protect(self, name: str | None = None, /, *, on_deny: OnDeny | None = None) -> Callable[[F], F]: ...

    def protect(self, name: str | F | None = None, /, *, on_deny: OnDeny | None = None) -> F | Callable[[F], F]:
        """Decorator: run every gate right before the function body (sync or async).

        Arguments are passed to gates by parameter name; a ``modify`` verdict
        changes them before the body runs. On denial: raise :class:`ToolDenied`
        (``on_deny="raise"``) or return the deny message (``"message"``).
        """
        if callable(name):
            return self._protect(name, None, on_deny)
        return lambda func: self._protect(func, name, on_deny)

    def _protect(self, func: F, name: str | None, on_deny: OnDeny | None) -> F:
        tool_name = name if name is not None else getattr(func, "__name__", None)
        if not is_valid_tool_name(tool_name):
            raise ValueError(f"invalid tool name for protect(): {tool_name!r}")
        assert isinstance(tool_name, str)
        mode: OnDeny = on_deny if on_deny is not None else self._on_deny
        _check_on_deny(mode)
        signature = inspect.signature(func)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                try:
                    return await self.aexecute(tool_name, _arguments(bound), lambda final: _call(func, bound, final))
                except ToolDenied:
                    if mode == "raise":
                        raise
                    return self._deny_message

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                try:
                    return self.execute(tool_name, _arguments(bound), lambda final: _call(func, bound, final))
                except ToolDenied:
                    if mode == "raise":
                        raise
                    return self._deny_message

            wrapper = sync_wrapper

        wrapper.__tooljigi_name__ = tool_name  # type: ignore[attr-defined]
        return cast(F, wrapper)

    # -------------------------------------------------------------------- sinks

    def _emit(self, event: Event) -> None:
        if event.kind == "decision" and not event.decision.allowed:
            logger.debug(
                "tooljigi: %s %r (%s by %s)",
                event.decision.verdict.value,
                event.decision.tool,
                event.decision.reason,
                event.decision.gate,
            )
        for sink in self._sinks:
            try:
                sink(event)
            except Exception:
                logger.exception("tooljigi: a sink raised; the decision is unchanged")

    def __repr__(self) -> str:
        return f"Jigi(gates={list(self.gates)!r}, on_deny={self._on_deny!r})"


def _ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000


_SKIP_FIRST = ("self", "cls")


def _arguments(bound: inspect.BoundArguments) -> dict[str, Any]:
    """Call arguments by name, as gates see them (``self``/``cls`` left out, ``**kwargs`` flattened)."""
    params = list(bound.signature.parameters.values())
    out: dict[str, Any] = {}
    for index, (key, value) in enumerate(bound.arguments.items()):
        param = bound.signature.parameters[key]
        if index == 0 and params and params[0].name == key and key in _SKIP_FIRST:
            continue
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            out.update(value)
        else:
            out[key] = value
    return out


def _call(func: Callable[..., Any], bound: inspect.BoundArguments, final: Mapping[str, Any]) -> Any:
    rebound = _rebind(bound, final)
    return func(*rebound.args, **rebound.kwargs)


def _rebind(bound: inspect.BoundArguments, final: Mapping[str, Any]) -> inspect.BoundArguments:
    """Apply modified arguments back onto the bound call (unknown names are ignored)."""
    params = bound.signature.parameters
    var_kw = next((p.name for p in params.values() if p.kind is inspect.Parameter.VAR_KEYWORD), None)
    for key, value in final.items():
        param = params.get(key)
        if param is not None and param.kind not in (
            inspect.Parameter.VAR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        ):
            bound.arguments[key] = value
        elif var_kw is not None and key not in _SKIP_FIRST:
            bound.arguments.setdefault(var_kw, {})[key] = value
    return bound
