"""Jigi: runs the registered gates at the three enforcement points."""

from __future__ import annotations

import functools
import inspect
import itertools
import logging
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Literal, TypeAlias, TypeVar, cast, overload

from tooljigi._family import check_family
from tooljigi.builtins import AllowList, KillSwitch
from tooljigi.chain import SELF, GateRef, InvalidDecision, combine, gate_ref, to_decision
from tooljigi.chain import log_failure as _log_failure
from tooljigi.config import Config, load_config, parse_config
from tooljigi.errors import ConfigError, ToolDenied
from tooljigi.model import CallContext, Decision, Event, Outcome, Phase, Principal, TrailEntry, Verdict, _freeze, thaw
from tooljigi.names import is_valid_tool_name

__all__ = ["DEFAULT_DENY_MESSAGE", "Jigi", "ListEvents", "OnDeny"]

logger = logging.getLogger("tooljigi")

OnDeny: TypeAlias = Literal["raise", "message"]
ListEvents: TypeAlias = Literal["denied", "all", "none"]
Approver: TypeAlias = Callable[[CallContext, Decision], "bool | Awaitable[bool]"]

DEFAULT_DENY_MESSAGE = "Permission denied: you are not allowed to use this tool."
"""Returned to the model when a call is refused. Reveals nothing about the rules."""

T = TypeVar("T")
D = TypeVar("D")
F = TypeVar("F", bound=Callable[..., Any])

_UNSET: Any = object()


@dataclass(frozen=True, slots=True)
class _Scope:
    principal: Principal | None
    session: str | None = None
    failed: bool = False
    known: bool = True
    """``False`` for a :meth:`Jigi.session` block with no caller context around it."""


# One module-level ContextVar for every Jigi (the Python docs advise against creating
# them per instance: a context keeps each one alive). Each Jigi owns one key in it.
_SCOPES: ContextVar[Mapping[int, _Scope]] = ContextVar("tooljigi_scopes", default=MappingProxyType({}))
_KEYS = itertools.count()


def _get_scope(key: int) -> _Scope | None:
    return _SCOPES.get().get(key)


def _set_scope(key: int, scope: _Scope) -> Token[Mapping[int, _Scope]]:
    return _SCOPES.set(MappingProxyType({**_SCOPES.get(), key: scope}))


def _invalid_name(tool: object) -> str:
    """How an invalid tool name appears in decisions and logs (never shown to gates)."""
    if isinstance(tool, str) and 0 < len(tool) <= 64 and tool.isprintable():
        return tool
    return "<invalid>"


@dataclass(frozen=True, slots=True)
class _Sink:
    emit: Callable[[Event], object]
    receives_results: bool


def _is_async_callable(func: object) -> bool:
    return inspect.iscoroutinefunction(func) or inspect.iscoroutinefunction(getattr(func, "__call__", None))  # noqa: B004


def _same(value: object) -> object:
    return value


def _principal(value: object) -> Principal | None:
    """``None`` stays "no caller" (gates deny or abstain); anything else goes through :meth:`Principal.of`."""
    return Principal.of(value)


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


def _sink(obj: object) -> _Sink:
    """A sink gets tool results only if it says so (``receives_results = True``): results may hold secrets."""
    receives = getattr(obj, "receives_results", False) is True
    emit = getattr(obj, "emit", None)
    if callable(emit):
        return _Sink(cast(Callable[[Event], object], emit), receives)
    if callable(obj):
        return _Sink(cast(Callable[[Event], object], obj), receives)
    raise TypeError(f"{type(obj).__name__} is not a sink: it needs an emit(event) method or must be callable")


def _approver_from_gates(refs: Iterable[GateRef]) -> Approver | None:
    """A gate with an ``approve(ctx, decision)`` method answers ``ask`` when no approver was given."""
    found = [(ref.name, approve) for ref in refs if callable(approve := getattr(ref.obj, "approve", None))]
    if len(found) > 1:
        names = ", ".join(name for name, _ in found)
        raise ConfigError(f"more than one gate can approve ({names}): pass approver= to choose one")
    return cast(Approver, found[0][1]) if found else None


def _check_session(session: object) -> None:
    if session is not None and not isinstance(session, str):
        raise TypeError(f"session must be a string or None, got {type(session).__name__}")


def _check_on_deny(value: object) -> None:
    if value not in ("raise", "message"):
        raise ValueError(f"on_deny must be 'raise' or 'message', got {value!r}")


class _AsyncApprover(Exception):
    """The approver returned an awaitable where the call is synchronous."""


class Jigi:
    """Combines gates (tool-rbac, tool-budget, ...) and enforces them.

    Three enforcement points:

    1. :meth:`filter` - what the model may see (gates run with ``phase="list"``),
    2. :meth:`execute` / :meth:`aexecute` / :meth:`protect` (and the adapters) -
       right before a tool runs; the security boundary. :meth:`check` only
       decides (no approval, ``admit`` or ``record``): use it to plan or show,
    3. after the call - gates' ``record(ctx, outcome)`` and sinks get the result.

    Verdicts combine as deny > ask > modify > allow. A call needs at least one
    allow (or modify); ``ask`` alone is denied.

    Args:
        list_events: Which list-phase decisions :meth:`filter` reports to the
            sinks: ``"denied"`` (default: the tools that were hidden), ``"all"``
            or ``"none"``.
        allow_anonymous: By default a call with no known caller is denied before
            any gate runs: outside :meth:`context` (``no_context``), or when the
            principal resolver returned ``None`` (``no_principal``). Set ``True``
            for an application without users: gates then decide with
            ``ctx.principal = None``.
        allow_old_gates: Gates and sinks from tooljigi family releases with known
            bypasses (tool-rbac before 1.1.2, the others before 1.0) are refused
            with :class:`ConfigError`. ``True`` runs them anyway.
    """

    __slots__ = (
        "_allow_anonymous",
        "_approver",
        "_deny_message",
        "_gates",
        "_key",
        "_list_events",
        "_on_deny",
        "_resolver",
        "_resolver_is_async",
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
        list_events: ListEvents = "denied",
        allow_anonymous: bool = False,
        allow_old_gates: bool = False,
    ) -> None:
        if list_events not in ("denied", "all", "none"):
            raise ValueError(f"list_events must be 'denied', 'all' or 'none', got {list_events!r}")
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
        sink_objs = [_instantiate(sink, cfg, claimed) for sink in sinks]
        if not allow_old_gates:
            check_family([*(ref.obj for ref in refs), *sink_objs])
        sink_fns = [_sink(obj) for obj in sink_objs]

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
        self._resolver = principal if principal is not None else _same
        self._resolver_is_async = _is_async_callable(principal)
        self._approver = approver
        self._on_deny: OnDeny = on_deny
        self._deny_message = deny_message
        self._list_events: ListEvents = list_events
        self._allow_anonymous = allow_anonymous is True
        self._key = next(_KEYS)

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
        _check_session(session)
        token = _set_scope(self._key, self._resolve_sync(caller, session))
        try:
            yield
        finally:
            _SCOPES.reset(token)

    @asynccontextmanager
    async def acontext(self, caller: Any, *, session: str | None = None) -> AsyncIterator[None]:
        """Async :meth:`context`; supports async principal resolvers."""
        _check_session(session)
        token = _set_scope(self._key, await self._resolve_async(caller, session))
        try:
            yield
        finally:
            _SCOPES.reset(token)

    @contextmanager
    def session(self, session: str | None) -> Iterator[None]:
        """Set the session id for the enclosed block, keeping the active caller.

        Adapters use this to add the framework's session (a LangGraph thread id, ...).
        Outside :meth:`context` the block still has no known caller.
        """
        _check_session(session)
        current = _get_scope(self._key)
        scope = replace(current, session=session) if current is not None else _Scope(None, session, known=False)
        token = _set_scope(self._key, scope)
        try:
            yield
        finally:
            _SCOPES.reset(token)

    def current_session(self) -> str | None:
        """The active session id, or ``None``."""
        scope = _get_scope(self._key)
        return None if scope is None else scope.session

    def current_principal(self) -> Principal | None:
        """The active caller, or ``None`` outside a context (or if resolving failed)."""
        scope = _get_scope(self._key)
        return None if scope is None or scope.failed else scope.principal

    def _resolve_sync(self, caller: Any, session: str | None) -> _Scope:
        try:
            value = self._resolver(caller)
            if inspect.isawaitable(value):
                if inspect.iscoroutine(value):
                    value.close()
                raise TypeError("the principal resolver returned an awaitable: use acontext")
            return _Scope(_principal(value), session)
        except Exception:
            _log_failure("the principal resolver failed; denying every call in this context")
            return _Scope(None, session, failed=True)

    async def _resolve_async(self, caller: Any, session: str | None) -> _Scope:
        try:
            value = self._resolver(caller)
            if inspect.isawaitable(value):
                value = await value
            return _Scope(_principal(value), session)
        except Exception:
            _log_failure("the principal resolver failed; denying every call in this context")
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
        valid = is_valid_tool_name(tool)
        name: str = cast(str, tool) if valid else _invalid_name(tool)
        scope: _Scope | None
        if principal is _UNSET:
            scope = _get_scope(self._key)
        else:
            try:
                scope = _Scope(_principal(principal))
            except Exception:
                _log_failure("cannot use the principal passed to check(); denying")
                scope = _Scope(None, failed=True)
        problem: str | None = None
        if not valid:
            problem = "invalid_tool"
        elif args is not None and not isinstance(args, Mapping):
            problem = "invalid_args"
        elif scope is not None and scope.failed:
            problem = "principal_error"
        elif not self._allow_anonymous:
            if scope is None or not scope.known:
                problem = "no_context"
            elif scope.principal is None:
                problem = "no_principal"
        frozen = None
        if problem != "invalid_args" and valid:
            frozen = _freeze(args) if isinstance(args, Mapping) else (_freeze({}) if phase == "call" else None)
        ctx = CallContext(
            tool=name,
            args=frozen,
            principal=scope.principal if scope else None,
            phase=phase,
            session=scope.session if scope else None,
            meta=_freeze(meta),
        )
        if problem is not None:
            return ctx, Decision(Verdict.DENY, name, problem, SELF)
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
        self,
        tools: Iterable[T],
        *,
        name: Callable[[T], object] | None = None,
        definition: Callable[[T], object] | None = None,
        principal: Any = _UNSET,
    ) -> list[T]:
        """Keep the tools the caller may see: everything not denied in the list phase.

        A tool that needs approval (``ask``) stays visible. Gates find the tool's
        definition (its description, schema, ...) in ``ctx.meta["tool"]``: the tool
        itself, or ``definition(tool)`` (adapters pass the form the client receives).
        """
        get_name = name if name is not None else _tool_name
        kept = []
        for tool in tools:
            meta = {"tool": definition(tool) if definition is not None else tool}
            ctx, decision = self._decide(get_name(tool), None, "list", principal, meta)
            hidden = decision.verdict is Verdict.DENY
            if self._list_events == "all" or (self._list_events == "denied" and hidden):
                self._emit(Event("decision", ctx, decision))
            if not hidden:
                kept.append(tool)
        return kept

    # ---------------------------------------------------------------- approval

    def _approval_result(self, asked: Decision, answer: object) -> Decision:
        if answer is True:
            verdict = Verdict.MODIFY if asked.args is not None else Verdict.ALLOW
            return replace(asked, verdict=verdict, reason=f"approved: {asked.reason}")
        return Decision(Verdict.DENY, asked.tool, "approval_denied", asked.gate, trail=asked.trail)

    def _approval_error(self, decision: Decision, exc: BaseException) -> Decision:
        if isinstance(exc, _AsyncApprover):
            logger.error(
                "tooljigi: %r needs approval, but the approver is async and this call is synchronous; "
                "make the tool async (or call aexecute) so tooljigi can await the approver",
                decision.tool,
            )
            return Decision(Verdict.DENY, decision.tool, "approval_needs_async", SELF, trail=decision.trail)
        _log_failure("the approver failed; denying %r", decision.tool)
        return Decision(Verdict.DENY, decision.tool, "approval_error", SELF, trail=decision.trail)

    def _reconfirm(self, base: CallContext, asked: Decision, approved: Decision) -> Decision:
        """Decide again after a human approved: what changed while they decided counts.

        A kill switch turned on, a revoked role or a changed lockfile denies the call. The
        approval covers the gates that asked and the arguments shown to the approver: if
        the arguments would now differ, or a gate that did not ask before asks now, the call
        is denied (``changed_during_approval``).
        """
        again = combine(self._gates, base)
        trail = (*approved.trail, *again.trail)
        if again.verdict is Verdict.DENY:
            return replace(again, trail=trail)
        before = {entry.gate for entry in asked.trail if entry.verdict == Verdict.ASK.value}
        now = {entry.gate for entry in again.trail if entry.verdict == Verdict.ASK.value}
        same_args = (dict(again.args) if again.args is not None else None) == (
            dict(asked.args) if asked.args is not None else None
        )
        if not same_args or not now <= before:
            return Decision(Verdict.DENY, asked.tool, "changed_during_approval", SELF, trail=trail)
        return replace(approved, trail=trail)

    def _approve_sync(self, ctx: CallContext, decision: Decision) -> Decision:
        """Ask the approver. It sees the arguments the call will actually run with."""
        if decision.verdict is not Verdict.ASK:
            return decision
        base = ctx
        if decision.args is not None:
            ctx = ctx.with_args(decision.args)
        if self._approver is None:
            result = Decision(Verdict.DENY, decision.tool, "approval_unavailable", SELF, trail=decision.trail)
        else:
            try:
                answer = self._approver(ctx, decision)
                if inspect.isawaitable(answer):
                    if inspect.iscoroutine(answer):
                        answer.close()
                    raise _AsyncApprover
                result = self._approval_result(decision, answer)
            except Exception as exc:
                result = self._approval_error(decision, exc)
        self._emit(Event("decision", ctx, result))
        return self._after_approval(base, ctx, decision, result)

    def _after_approval(self, base: CallContext, ctx: CallContext, asked: Decision, result: Decision) -> Decision:
        if not result.allowed:
            return result
        final = self._reconfirm(base, asked, result)
        if not final.allowed:
            self._emit(Event("decision", ctx, final))
        return final

    async def _approve_async(self, ctx: CallContext, decision: Decision) -> Decision:
        if decision.verdict is not Verdict.ASK:
            return decision
        base = ctx
        if decision.args is not None:
            ctx = ctx.with_args(decision.args)
        if self._approver is None:
            result = Decision(Verdict.DENY, decision.tool, "approval_unavailable", SELF, trail=decision.trail)
        else:
            try:
                answer = self._approver(ctx, decision)
                if inspect.isawaitable(answer):
                    answer = await answer
                result = self._approval_result(decision, answer)
            except Exception as exc:
                result = self._approval_error(decision, exc)
        self._emit(Event("decision", ctx, result))
        return self._after_approval(base, ctx, decision, result)

    # --------------------------------------------------------------- execution

    def _record(self, gates: Iterable[GateRef], ctx: CallContext, outcome: Outcome) -> None:
        for gate in gates:
            if gate.record is not None:
                try:
                    gate.record(ctx, outcome)
                except Exception:
                    _log_failure("gate %r failed to record a result", gate.name)

    def _finish(self, ctx: CallContext, decision: Decision, outcome: Outcome) -> None:
        self._record(self._gates, ctx, outcome)
        self._emit(Event("result", ctx, decision, outcome))

    def _admit(self, ctx: CallContext, decision: Decision) -> tuple[CallContext, Decision]:
        """Final step before the call runs: the context it runs with, and gates' ``admit`` (reservations).

        A gate's ``admit(ctx)`` may still deny (for example: the budget was used up by
        calls running at the same time). Gates that already admitted are then told the
        call did not run (``record`` with ``ran=False``), so they can release what they held.
        """
        run_ctx = ctx.with_args(decision.args) if decision.args is not None else ctx
        admitted: list[GateRef] = []
        for gate in self._gates:
            if gate.admit is None:
                continue
            try:
                found = to_decision(gate.admit(run_ctx), gate=gate.name, tool=run_ctx.tool)
            except InvalidDecision:
                logger.error("tooljigi: gate %r returned an invalid admit result; denying", gate.name)
                found = Decision(Verdict.DENY, run_ctx.tool, "invalid_decision", gate.name)
            except Exception:
                _log_failure("gate %r failed to admit %r; denying", gate.name, run_ctx.tool)
                found = Decision(Verdict.DENY, run_ctx.tool, "gate_error", gate.name)
            if found is not None and found.verdict is Verdict.DENY:
                self._record(admitted, run_ctx, Outcome(False, 0.0, "not_run", ran=False))
                entry = TrailEntry(gate.name, "deny", found.reason)
                denied = replace(found, args=None, trail=(*decision.trail, entry))
                self._emit(Event("decision", run_ctx, denied))
                return run_ctx, denied
            admitted.append(gate)
        return run_ctx, decision

    def _prepare_sync(self, tool: object, args: object, meta: Mapping[str, Any] | None) -> tuple[CallContext, Decision]:
        ctx, decision = self._decide(tool, args, "call", _UNSET, meta)
        self._emit(Event("decision", ctx, decision))
        decision = self._approve_sync(ctx, decision)
        if not decision.allowed:
            return ctx, decision
        return self._admit(ctx, decision)

    async def _prepare_async(
        self, tool: object, args: object, meta: Mapping[str, Any] | None
    ) -> tuple[CallContext, Decision]:
        ctx, decision = self._decide(tool, args, "call", _UNSET, meta)
        self._emit(Event("decision", ctx, decision))
        decision = await self._approve_async(ctx, decision)
        if not decision.allowed:
            return ctx, decision
        return self._admit(ctx, decision)

    def _run_sync(self, run_ctx: CallContext, decision: Decision, call: Callable[[Mapping[str, Any]], T]) -> T:
        start = time.perf_counter()
        try:
            result = call(thaw(run_ctx.args or {}))
        except BaseException as exc:
            self._finish(run_ctx, decision, Outcome(False, _ms(start), type(exc).__name__))
            raise
        self._finish(run_ctx, decision, Outcome(True, _ms(start), None, result))
        return result

    async def _run_async(
        self, run_ctx: CallContext, decision: Decision, call: Callable[[Mapping[str, Any]], Awaitable[T]]
    ) -> T:
        start = time.perf_counter()
        try:
            result = await call(thaw(run_ctx.args or {}))
        except BaseException as exc:
            self._finish(run_ctx, decision, Outcome(False, _ms(start), type(exc).__name__))
            raise
        self._finish(run_ctx, decision, Outcome(True, _ms(start), None, result))
        return result

    @overload
    def execute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], T],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> T: ...

    @overload
    def execute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], T],
        *,
        meta: Mapping[str, Any] | None = None,
        denied: Callable[[Decision], D],
    ) -> T | D: ...

    def execute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], T],
        *,
        meta: Mapping[str, Any] | None = None,
        denied: Callable[[Decision], D] | None = None,
    ) -> T | D:
        """Check, ask if needed, run ``call(final_args)``, then record.

        ``call`` gets a fresh, writable copy of the final arguments. If the call is
        refused this raises :class:`ToolDenied`, or returns ``denied(decision)`` when
        ``denied`` is given. Exceptions from ``call`` itself (including a
        ``ToolDenied`` from a nested protected call) always propagate unchanged.
        """
        run_ctx, decision = self._prepare_sync(tool, args, meta)
        if not decision.allowed:
            if denied is not None:
                return denied(decision)
            raise ToolDenied(decision)
        return self._run_sync(run_ctx, decision, call)

    @overload
    async def aexecute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], Awaitable[T]],
        *,
        meta: Mapping[str, Any] | None = None,
    ) -> T: ...

    @overload
    async def aexecute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], Awaitable[T]],
        *,
        meta: Mapping[str, Any] | None = None,
        denied: Callable[[Decision], D],
    ) -> T | D: ...

    async def aexecute(
        self,
        tool: str,
        args: Mapping[str, Any] | None,
        call: Callable[[Mapping[str, Any]], Awaitable[T]],
        *,
        meta: Mapping[str, Any] | None = None,
        denied: Callable[[Decision], D] | None = None,
    ) -> T | D:
        """Async :meth:`execute`; supports async approvers."""
        run_ctx, decision = await self._prepare_async(tool, args, meta)
        if not decision.allowed:
            if denied is not None:
                return denied(decision)
            raise ToolDenied(decision)
        return await self._run_async(run_ctx, decision, call)

    # ----------------------------------------------------------------- protect

    @overload
    def protect(self, name: F, /) -> F: ...

    @overload
    def protect(self, name: str | None = None, /, *, on_deny: OnDeny | None = None) -> Callable[[F], F]: ...

    def protect(self, name: str | F | None = None, /, *, on_deny: OnDeny | None = None) -> F | Callable[[F], F]:
        """Decorator: run every gate right before the function body (sync or async).

        Arguments are passed to gates by parameter name. The body runs with a
        fresh copy of exactly what the gates checked (containers - dict, list,
        set, tuple - are copied, so a change another thread makes to the caller's
        objects after the check cannot reach the body). If a gate changed the
        arguments (``modify``), a value the gate removed is gone (the parameter
        falls back to its default). On denial:
        raise :class:`ToolDenied` (``on_deny="raise"``) or return the deny message
        (``"message"``). Only *this* call's refusal is turned into the message; a
        ``ToolDenied`` raised inside the body propagates, because the body ran.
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
        if inspect.isgeneratorfunction(func) or inspect.isasyncgenfunction(func):
            raise TypeError(
                f"protect() cannot guard the generator function {tool_name!r}: its body runs later, while it is "
                "iterated, after the check. Return a list (or protect a function that does the work) instead"
            )
        signature = inspect.signature(func)

        def refused(decision: Decision) -> Any:
            if mode == "raise":
                raise ToolDenied(decision)
            return self._deny_message

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                run_ctx, decision = await self._prepare_async(tool_name, _arguments(func, bound), None)
                if not decision.allowed:
                    return refused(decision)
                return await self._run_async(run_ctx, decision, lambda final: _call(func, bound, final))

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                run_ctx, decision = self._prepare_sync(tool_name, _arguments(func, bound), None)
                if not decision.allowed:
                    return refused(decision)
                return self._run_sync(run_ctx, decision, lambda final: _call(func, bound, final))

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
        private = event
        if event.outcome is not None and event.outcome.result is not None:
            private = replace(event, outcome=replace(event.outcome, result=None))
        for sink in self._sinks:
            try:
                sink.emit(event if sink.receives_results else private)
            except Exception:
                _log_failure("a sink raised; the decision is unchanged")

    def __repr__(self) -> str:
        return f"Jigi(gates={list(self.gates)!r}, on_deny={self._on_deny!r})"


def _ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000


_RECEIVERS = ("self", "cls")


def _receiver(func: Callable[..., Any], bound: inspect.BoundArguments) -> str | None:
    """The name of the first parameter if this call is a method call (``self`` / ``cls``), else ``None``.

    Only a real receiver is left out of the arguments gates see: the function must be
    defined in a class, and the first value must be an instance (or subclass) of that
    class with the function stored on it. A plain function whose first parameter is
    merely *called* ``self`` or ``cls`` keeps it, so gates check it like any argument.
    """
    first = next(iter(bound.signature.parameters.values()), None)
    if first is None or first.name not in _RECEIVERS or first.name not in bound.arguments:
        return None
    if first.kind not in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
        return None
    owner, _, attr = (getattr(func, "__qualname__", "") or "").rpartition(".")
    if not owner or owner.endswith("<locals>"):
        return None
    value = bound.arguments[first.name]
    klass = value if isinstance(value, type) else type(value)
    for base in getattr(klass, "__mro__", ()):
        if getattr(base, "__qualname__", None) == owner and attr in vars(base):
            return first.name
    return None


def _arguments(func: Callable[..., Any], bound: inspect.BoundArguments) -> dict[str, Any]:
    """Call arguments by name, as gates see them (a method's receiver left out, ``**kwargs`` flattened)."""
    skip = _receiver(func, bound)
    out: dict[str, Any] = {}
    for key, value in bound.arguments.items():
        param = bound.signature.parameters[key]
        if key == skip:
            continue
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            out.update(value)
        else:
            out[key] = value
    return out


def _call(func: Callable[..., Any], bound: inspect.BoundArguments, final: Mapping[str, Any]) -> Any:
    # Always the checked copy, never the caller's own containers: another thread holding the
    # same dict or list could change it between the check and the call.
    rebound = _rebind(bound, final, _receiver(func, bound))
    return func(*rebound.args, **rebound.kwargs)


def _rebind(bound: inspect.BoundArguments, final: Mapping[str, Any], receiver: str | None) -> inspect.BoundArguments:
    """The call exactly as the gates left it.

    A parameter missing from *final* falls back to its default (a required one is
    an error: the body does not run); ``**kwargs`` holds exactly the extra names
    in *final*; names the function cannot take are ignored.
    """
    params = list(bound.signature.parameters.values())
    arguments: dict[str, Any] = {}
    for param in params:
        key = param.name
        if key == receiver:
            arguments[key] = bound.arguments[key]
        elif param.kind is inspect.Parameter.VAR_KEYWORD:
            known = {p.name for p in params}
            arguments[key] = {k: v for k, v in final.items() if k not in known}
        elif param.kind is inspect.Parameter.VAR_POSITIONAL:
            arguments[key] = tuple(final.get(key, ()))
        elif key in final:
            arguments[key] = final[key]
        elif param.default is not inspect.Parameter.empty:
            arguments[key] = param.default
        else:
            raise TypeError(f"a gate removed the required argument {key!r}; the call cannot run")
    return inspect.BoundArguments(bound.signature, arguments)
