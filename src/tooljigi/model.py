"""The connection contract: the shapes gates and sinks exchange with tooljigi.

A gate package never has to import tooljigi. Its ``check(ctx)`` may return:

* ``None`` - no opinion (abstain),
* a :class:`Decision`,
* a mapping ``{"verdict": "allow" | "deny" | "ask" | "modify", "reason": str, "args": {...}}``,
* any object with a ``verdict`` attribute (a string or an enum whose value is one),
  plus optional ``reason`` and ``args``.

An object with only a boolean ``allowed`` (tooljigi 0.x accepted it) is refused
since 1.0: an attribute that happens to be called ``allowed`` must not open a
security boundary. tool-rbac users register ``RBACGate``.

Anything else is treated as a deny, because a gate that cannot be understood
must not let a call through. See ``spec/decision-spec.md``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any, Literal, cast, overload

__all__ = ["CallContext", "Decision", "Event", "Outcome", "Phase", "Principal", "TrailEntry", "Verdict", "thaw"]

Phase = Literal["list", "call"]


class Verdict(StrEnum):
    """What a gate wants to happen. Combined as deny > ask > modify > allow."""

    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"
    MODIFY = "modify"


PRECEDENCE = {Verdict.DENY: 3, Verdict.ASK: 2, Verdict.MODIFY: 1, Verdict.ALLOW: 0}


def _read_only(self: object, *args: object, **kwargs: object) -> Any:
    raise TypeError(f"{type(self).__name__} is read-only: gates may look at call data, not change it")


class FrozenDict(dict[Any, Any]):
    """A ``dict`` inside the call context. Reads like a dict (and JSON-encodes as one); writes fail."""

    __slots__ = ()
    __setitem__ = __delitem__ = __ior__ = _read_only
    clear = pop = popitem = setdefault = update = _read_only

    def __reduce__(self) -> Any:
        return (dict, (dict(self),))


class FrozenList(list[Any]):
    """A ``list`` inside the call context. Reads like a list; writes fail."""

    __slots__ = ()
    __setitem__ = __delitem__ = __iadd__ = __imul__ = _read_only
    append = clear = extend = insert = pop = remove = reverse = sort = _read_only

    def __reduce__(self) -> Any:
        return (list, (list(self),))


class FrozenSet(set[Any]):
    """A ``set`` inside the call context. Reads like a set; writes fail."""

    __slots__ = ()
    __iand__ = __ior__ = __isub__ = __ixor__ = _read_only
    add = clear = difference_update = discard = intersection_update = pop = remove = _read_only
    symmetric_difference_update = update = _read_only

    def __reduce__(self) -> Any:
        return (set, (set(self),))


_EMPTY: Mapping[str, Any] = FrozenDict()


def _deep(value: Any) -> Any:
    """Read-only copy of containers, all the way down.

    Every mapping (``dict``, ``OrderedDict``, ``defaultdict``, ``MappingProxyType``, ...)
    becomes a :class:`FrozenDict`, every ``list`` (or subclass) a :class:`FrozenList`, every
    ``set`` (or subclass) a :class:`FrozenSet`; tuples are rebuilt with frozen items (a
    named tuple keeps its type). Other values are passed as they are.
    """
    if isinstance(value, Mapping):
        frozen = FrozenDict()
        for key, item in value.items():
            dict.__setitem__(frozen, key, _deep(item))
        return frozen
    if isinstance(value, list):
        items = FrozenList()
        list.extend(items, (_deep(item) for item in value))
        return items
    if isinstance(value, set):
        members = FrozenSet()
        set.update(members, (_deep(item) for item in value))
        return members
    if isinstance(value, tuple):
        return _tuple(value, _deep)
    return value


def _tuple(value: tuple[Any, ...], each: Any) -> tuple[Any, ...]:
    items = [each(item) for item in value]
    make = getattr(type(value), "_make", None)
    if type(value) is not tuple and callable(make):  # a named tuple keeps its fields
        return cast(tuple[Any, ...], make(items))
    return tuple(items)


def thaw(value: Any) -> Any:
    """A writable copy of call data: the reverse of the read-only view gates get.

    Mappings come back as ``dict``, lists as ``list``, sets as ``set`` (subclass types such
    as ``OrderedDict`` are not kept); tuples as tuples (named tuples keep their type).
    Every other value is passed through unchanged.
    """
    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, list):
        return [thaw(item) for item in value]
    if isinstance(value, set):
        return {thaw(item) for item in value}
    if isinstance(value, tuple):
        return _tuple(value, thaw)
    return value


def _freeze(mapping: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """Read-only all the way down, so one gate cannot change what the next gate (or the tool) sees.

    The result is a :class:`FrozenDict`: ``isinstance(args, dict)`` holds and ``json.dumps(args)``
    works whenever the values are JSON values.
    """
    if mapping is None:
        return _EMPTY
    frozen = FrozenDict()
    for key, value in mapping.items():
        dict.__setitem__(frozen, key, _deep(value))
    return frozen


@dataclass(frozen=True, slots=True)
class Principal:
    """Who is calling: a user, their roles, and the agents acting for them."""

    id: str | None = None
    roles: tuple[str, ...] = ()
    via: tuple[str, ...] = ()
    """Delegation chain, outermost first: ``("assistant", "sub-agent")``."""
    attrs: Mapping[str, Any] = field(default_factory=lambda: _EMPTY)

    @overload
    @classmethod
    def of(cls, value: None) -> None: ...

    @overload
    @classmethod
    def of(cls, value: object) -> Principal: ...

    @classmethod
    def of(cls, value: object) -> Principal | None:
        """Build a Principal from what an app's resolver returned.

        Accepts a Principal, a role string, a list/tuple/set of role strings, a
        mapping with ``id`` / ``roles`` / ``via`` / ``attrs`` keys, or an object with
        ``roles`` (and optionally ``id``) attributes. ``None`` stays ``None``: it
        means "no caller is known", which gates deny or abstain on - never an
        anonymous principal with no roles.
        """
        if isinstance(value, Principal):
            return value
        if value is None:
            return None
        if isinstance(value, str):
            return cls(roles=(value,))
        if isinstance(value, (list, tuple, set, frozenset)):
            return cls(roles=_roles(value))
        if isinstance(value, Mapping):
            unknown = set(value) - {"id", "roles", "via", "attrs"}
            if unknown:
                raise TypeError(f"unknown principal keys: {sorted(map(str, unknown))}")
            return cls(
                id=_optional_str(value.get("id"), "id"),
                roles=_roles(value.get("roles", ())),
                via=_roles(value.get("via", ()), what="via"),
                attrs=_freeze(value.get("attrs")),
            )
        if hasattr(value, "roles"):
            return cls(id=_optional_str(getattr(value, "id", None), "id"), roles=_roles(value.roles))
        raise TypeError(
            "the principal resolver must return a Principal, None, a role string, a list of roles, "
            f"a mapping or an object with a 'roles' attribute; got {type(value).__name__}"
        )


def _optional_str(value: object, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"principal {what} must be a string, got {type(value).__name__}")
    return value


MAX_ROLES = 256


def _roles(value: object, *, what: str = "roles") -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, (list, tuple, set, frozenset)):
        raise TypeError(f"principal {what} must be a string or a list of strings, got {type(value).__name__}")
    if len(value) > MAX_ROLES:
        raise ValueError(f"principal {what} may hold at most {MAX_ROLES} entries")
    items = sorted(value) if isinstance(value, (set, frozenset)) else list(value)
    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"principal {what} must contain strings, got {type(item).__name__}")
    return tuple(items)


@dataclass(frozen=True, slots=True)
class CallContext:
    """Everything a gate may look at for one tool call (or one tool-list entry)."""

    tool: str
    args: Mapping[str, Any] | None
    """Call arguments; ``None`` while filtering the tool list (``phase == "list"``)."""
    principal: Principal | None
    """``None`` when no caller is known: gates should deny or abstain."""
    phase: Phase = "call"
    session: str | None = None
    meta: Mapping[str, Any] = field(default_factory=lambda: _EMPTY)
    """Framework details (``meta["tool"]`` is the tool definition). Read-only like ``args``;
    objects that are not plain containers (a framework's tool object) are the originals and
    must not be changed."""

    def with_args(self, args: Mapping[str, Any]) -> CallContext:
        return replace(self, args=_freeze(args))


@dataclass(frozen=True, slots=True)
class TrailEntry:
    """What one gate answered while a call was decided."""

    gate: str
    verdict: str
    """``allow``, ``deny``, ``ask``, ``modify``, ``abstain`` or ``error``."""
    reason: str = ""


@dataclass(frozen=True, slots=True)
class Decision:
    """The combined (or a single gate's) verdict for one call."""

    verdict: Verdict
    tool: str
    reason: str
    gate: str
    """Which gate decided; ``"tooljigi"`` for decisions made by tooljigi itself."""
    args: Mapping[str, Any] | None = None
    """The arguments the call will run with (set for ``modify``, and for ``ask`` after a modify)."""
    trail: tuple[TrailEntry, ...] = field(default=(), compare=False)
    """Every gate's answer, in the order the gates ran, for audit logs."""

    def __post_init__(self) -> None:
        if not isinstance(self.verdict, Verdict):
            object.__setattr__(self, "verdict", Verdict(self.verdict))  # "deny" -> Verdict.DENY; junk raises

    @property
    def allowed(self) -> bool:
        """``True`` if the call may run without asking anyone."""
        return self.verdict in (Verdict.ALLOW, Verdict.MODIFY)


@dataclass(frozen=True, slots=True)
class Outcome:
    """What happened when an allowed call ran."""

    ok: bool
    duration_ms: float
    error: str | None = None
    """Exception type name if the tool raised; ``"not_run"`` if it never ran."""
    result: Any = None
    """What the tool returned. Sinks get it only if they set ``receives_results = True``."""
    ran: bool = True
    """``False`` when a gate admitted the call but it was stopped before running (see ``admit``)."""


@dataclass(frozen=True, slots=True)
class Event:
    """What sinks receive: one per decision, and one per finished call."""

    kind: Literal["decision", "result"]
    ctx: CallContext
    decision: Decision
    outcome: Outcome | None = None
