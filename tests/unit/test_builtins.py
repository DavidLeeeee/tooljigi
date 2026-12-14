from __future__ import annotations

from pathlib import Path

import pytest

from tooljigi import AllowList, CallContext, FunctionGate, KillSwitch, Outcome, Verdict
from tooljigi.errors import ConfigError
from tooljigi.names import Pattern, compile_patterns


def ctx(tool: str = "get_user") -> CallContext:
    return CallContext(tool=tool, args={}, principal=None)


def test_kill_switch_needs_a_source() -> None:
    with pytest.raises(ValueError):
        KillSwitch()


@pytest.mark.parametrize("value", ["1", "true", "YES", "on", "*"])
def test_kill_switch_env_all(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("STOP", value)
    d = KillSwitch(env="STOP").check(ctx())
    assert d is not None and d.verdict is Verdict.DENY and d.reason == "kill_switch"


def test_kill_switch_env_patterns(monkeypatch: pytest.MonkeyPatch) -> None:
    switch = KillSwitch(env="STOP")
    assert switch.check(ctx()) is None
    monkeypatch.setenv("STOP", "   ")
    assert switch.check(ctx()) is None
    monkeypatch.setenv("STOP", "delete_*, drop_db")
    assert switch.check(ctx("get_user")) is None
    assert switch.check(ctx("delete_user")) is not None
    assert switch.check(ctx("drop_db")) is not None
    monkeypatch.setenv("STOP", "bad name")  # unparsable -> stop everything
    assert switch.check(ctx("get_user")) is not None
    monkeypatch.setenv("STOP", ",")  # no patterns -> everything
    assert switch.check(ctx("get_user")) is not None


def test_kill_switch_file(tmp_path: Path) -> None:
    flag = tmp_path / "STOP"
    switch = KillSwitch(file=flag)
    assert switch.check(ctx()) is None
    flag.write_text("")
    assert switch.check(ctx()) is not None
    flag.write_text("# only delete tools\ndelete_*  # comment\n\n")
    assert switch.check(ctx("get_user")) is None
    assert switch.check(ctx("delete_user")) is not None
    flag.write_bytes(b"\xff\xfe")
    assert switch.check(ctx("get_user")) is not None
    flag.write_text("not a pattern!")
    assert switch.check(ctx("get_user")) is not None


def test_kill_switch_unreadable_file_stops_everything(tmp_path: Path) -> None:
    folder = tmp_path / "STOP"
    folder.mkdir()  # exists but cannot be read as a file
    assert KillSwitch(file=folder).check(ctx()) is not None


def test_kill_switch_env_wins_over_missing_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    switch = KillSwitch(file=tmp_path / "nope", env="STOP")
    assert switch.check(ctx()) is None
    monkeypatch.setenv("STOP", "1")
    assert switch.check(ctx()) is not None


def test_allow_list() -> None:
    gate = AllowList(["get_*", "search"], ["get_secret"])
    assert gate.check(ctx("get_user")).verdict is Verdict.ALLOW  # type: ignore[union-attr]
    assert gate.check(ctx("get_secret")).verdict is Verdict.DENY  # type: ignore[union-attr]
    assert gate.check(ctx("delete")) is None
    with pytest.raises(ValueError):
        AllowList(["bad name"])


def test_function_gate() -> None:
    recorded: list[Outcome] = []
    g = FunctionGate("f", lambda c: {"verdict": "allow"}, record=lambda c, o: recorded.append(o))
    assert g.name == "f" and g.check(ctx()) == {"verdict": "allow"}
    g.record(ctx(), Outcome(True, 1.0))
    FunctionGate("plain", lambda c: None).record(ctx(), Outcome(True, 1.0))
    assert len(recorded) == 1
    with pytest.raises(ValueError):
        FunctionGate("", lambda c: None)
    with pytest.raises(TypeError):
        FunctionGate("x", "nope")  # type: ignore[arg-type]


def test_patterns() -> None:
    p = Pattern.compile("a.b?*")
    assert p.matches("a.bcde") and not p.matches("axbc") and not p.matches("a.b")
    assert Pattern.compile("x").matches("x") and not Pattern.compile("x").matches("X")
    for bad in [1, "", "a b", "[ab]", "x" * 300]:
        with pytest.raises(ValueError):
            Pattern.compile(bad)
    with pytest.raises(ConfigError, match="list of strings"):
        compile_patterns("x", where="w")
    with pytest.raises(ConfigError, match=r"w\[1\]"):
        compile_patterns(["ok", "no way"], where="w")
