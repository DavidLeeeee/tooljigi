"""Gates that ship with tooljigi: a kill switch and a simple allow list."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable

from tooljigi.model import CallContext, Decision, Outcome, Verdict
from tooljigi.names import Pattern

__all__ = ["AllowList", "FunctionGate", "KillSwitch"]

_ON = frozenset({"1", "true", "yes", "on", "*"})
_MAX_SWITCH_BYTES = 65_536


def _patterns(items: Iterable[str]) -> tuple[Pattern, ...] | None:
    """Compile patterns; ``None`` if any is invalid (the caller then stops everything)."""
    try:
        return tuple(Pattern.compile(item) for item in items)
    except ValueError:
        return None


class KillSwitch:
    """Stop tools immediately, without a restart.

    Active while the file exists or the environment variable is set (both are
    checked every time; a tool stopped by either one is stopped):

    * file: empty means *every* tool; otherwise one tool name or pattern per
      line (``#`` starts a comment).
    * environment variable: ``1``/``true``/``yes``/``on``/``*`` means every
      tool; otherwise a comma-separated list of names or patterns.

    Anything unreadable or unparsable stops every tool.
    """

    name = "kill_switch"

    def __init__(self, *, file: str | os.PathLike[str] | None = None, env: str | None = None) -> None:
        if file is None and env is None:
            raise ValueError("KillSwitch needs file= or env=")
        self._file = os.fspath(file) if file is not None else None
        self._env = env

    def _from_env(self) -> tuple[Pattern, ...] | None:
        if not self._env:
            return None
        value = os.environ.get(self._env, "").strip()
        if not value:
            return None
        if value.lower() in _ON:
            return ()
        return _patterns(part.strip() for part in value.split(",") if part.strip()) or ()

    def _from_file(self) -> tuple[Pattern, ...] | None:
        if not self._file:
            return None
        try:
            with open(self._file, "rb") as handle:
                raw = handle.read(_MAX_SWITCH_BYTES)
        except FileNotFoundError:
            return None
        except OSError:
            return ()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return ()
        lines = [line.split("#", 1)[0].strip() for line in text.splitlines()]
        return _patterns(line for line in lines if line) or ()

    def _stopped(self) -> tuple[Pattern, ...] | None:
        """``None``: switch off. ``()``: every tool. Otherwise: the stopped patterns.

        The variable and the file are both read and their stops are added
        together, so setting one never hides the other.
        """
        signals = [found for found in (self._from_env(), self._from_file()) if found is not None]
        if not signals:
            return None
        if any(not found for found in signals):
            return ()
        return tuple(pattern for found in signals for pattern in found)

    def check(self, ctx: CallContext) -> Decision | None:
        stopped = self._stopped()
        if stopped is None:
            return None
        if not stopped or any(p.matches(ctx.tool) for p in stopped):
            return Decision(Verdict.DENY, ctx.tool, "kill_switch", self.name)
        return None

    def admit(self, ctx: CallContext) -> Decision | None:
        """Read the switch once more right before the call runs (after any approval wait)."""
        return self.check(ctx)


class AllowList:
    """Allow tools by name for everyone; optionally deny some.

    Useful without RBAC. Tools matching no pattern get no opinion from this
    gate, so another gate may still allow them.
    """

    name = "allowlist"

    def __init__(self, allow: Iterable[str] = (), deny: Iterable[str] = ()) -> None:
        self._allow = tuple(Pattern.compile(p) for p in allow)
        self._deny = tuple(Pattern.compile(p) for p in deny)

    def check(self, ctx: CallContext) -> Decision | None:
        for pattern in self._deny:
            if pattern.matches(ctx.tool):
                return Decision(Verdict.DENY, ctx.tool, f"deny: {pattern.raw}", self.name)
        for pattern in self._allow:
            if pattern.matches(ctx.tool):
                return Decision(Verdict.ALLOW, ctx.tool, f"allow: {pattern.raw}", self.name)
        return None


class FunctionGate:
    """Turn a plain function into a gate: ``FunctionGate("rbac", lambda ctx: ...)``.

    The function receives the :class:`CallContext` and returns anything the
    connection contract accepts (``None``, a Decision, a mapping, an object
    with ``verdict`` or ``allowed``).
    """

    def __init__(
        self,
        name: str,
        check: Callable[[CallContext], object],
        *,
        record: Callable[[CallContext, Outcome], object] | None = None,
    ) -> None:
        if not isinstance(name, str) or not name:
            raise ValueError("a gate needs a non-empty name")
        if not callable(check):
            raise TypeError("check must be callable")
        self.name = name
        self._check = check
        self._record = record

    def check(self, ctx: CallContext) -> object:
        return self._check(ctx)

    def record(self, ctx: CallContext, outcome: Outcome) -> None:
        if self._record is not None:
            self._record(ctx, outcome)
