from __future__ import annotations

from dataclasses import dataclass

import pytest

from tooljigi import CallContext, Decision, Principal, Verdict
from tooljigi.model import MAX_ROLES


@dataclass
class User:
    id: str
    roles: list[str]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("admin", Principal(roles=("admin",))),
        (["a", "b"], Principal(roles=("a", "b"))),
        (("a",), Principal(roles=("a",))),
        ({"b", "a"}, Principal(roles=("a", "b"))),
        (frozenset({"x"}), Principal(roles=("x",))),
        ({"id": "u1", "roles": "admin", "via": ["bot"]}, Principal(id="u1", roles=("admin",), via=("bot",))),
        (User("u2", ["viewer"]), Principal(id="u2", roles=("viewer",))),
    ],
)
def test_principal_of(value: object, expected: Principal) -> None:
    assert Principal.of(value) == expected


def test_principal_of_none_is_no_caller() -> None:
    """N5 (re-review): None never becomes an anonymous principal with no roles."""
    assert Principal.of(None) is None


def test_principal_of_keeps_principal_and_attrs() -> None:
    p = Principal(id="x")
    assert Principal.of(p) is p
    q = Principal.of({"attrs": {"team": "data"}})
    assert q.attrs["team"] == "data"
    with pytest.raises(TypeError):
        q.attrs["team"] = "x"  # type: ignore[index]


@pytest.mark.parametrize(
    "value",
    [
        42,
        {"role": "admin"},
        {"id": 1},
        [1],
        {"roles": 5},
        {"via": [None]},
        [f"r{i}" for i in range(MAX_ROLES + 1)],
    ],
)
def test_principal_of_rejects(value: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        Principal.of(value)


def test_call_context_with_args_is_a_frozen_copy() -> None:
    ctx = CallContext(tool="t", args=None, principal=None)
    new = ctx.with_args({"a": 1})
    assert ctx.args is None and new.args == {"a": 1}
    with pytest.raises(TypeError):
        new.args["a"] = 2  # type: ignore[index]
    assert ctx.phase == "call" and ctx.meta == {}


@pytest.mark.parametrize(
    ("verdict", "allowed"),
    [(Verdict.ALLOW, True), (Verdict.MODIFY, True), (Verdict.ASK, False), (Verdict.DENY, False)],
)
def test_decision_allowed(verdict: Verdict, allowed: bool) -> None:
    assert Decision(verdict, "t", "r", "g").allowed is allowed
