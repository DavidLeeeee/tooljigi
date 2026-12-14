from __future__ import annotations

from pathlib import Path

import pytest

from tooljigi import ConfigError, load_config, parse_config
from tooljigi.config import MAX_FILE_BYTES


def write(tmp_path: Path, text: str, name: str = "tooljigi.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_load_full(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        'version = 1\n[jigi]\nallow = ["get_*"]\ndeny = ["get_secret"]\nkill_switch_file = "STOP"\n'
        'kill_switch_env = "JIGI_STOP"\n[rbac]\nfile = "tool-rbac.toml"\n',
    )
    cfg = load_config(path)
    assert [p.raw for p in cfg.allow] == ["get_*"] and [p.raw for p in cfg.deny] == ["get_secret"]
    assert cfg.kill_switch_file == str(tmp_path / "STOP")
    assert cfg.kill_switch_env == "JIGI_STOP"
    assert cfg.section("rbac") == {"file": "tool-rbac.toml"}
    assert cfg.section("missing") == {}


def test_absolute_kill_switch_path_kept(tmp_path: Path) -> None:
    target = str(tmp_path / "abs")
    cfg = parse_config({"version": 1, "jigi": {"kill_switch_file": target}}, base_dir="/elsewhere")
    assert cfg.kill_switch_file == target
    assert parse_config({"version": 1, "jigi": {"kill_switch_file": "rel"}}).kill_switch_file == "rel"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "must be a table"),
        ({}, "missing required key 'version'"),
        ({"version": 2}, "unsupported version"),
        ({"version": True}, "unsupported version"),
        ({"version": 1, "tools": ["a"]}, "must be a \\[table\\]"),
        ({"version": 1, "jigi": {"alow": []}}, "unknown key"),
        ({"version": 1, "jigi": {"allow": "x"}}, "list of strings"),
        ({"version": 1, "jigi": {"deny": ["no way"]}}, "may only contain"),
        ({"version": 1, "jigi": {"kill_switch_env": ""}}, "non-empty string"),
        ({"version": 1, "jigi": {"kill_switch_file": 3}}, "non-empty string"),
    ],
)
def test_invalid(data: object, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_file_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"\.toml"):
        load_config(tmp_path / "x.json")
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.toml")
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * (MAX_FILE_BYTES + 1))
    with pytest.raises(ConfigError, match="larger than"):
        load_config(big)
    bad = tmp_path / "bad.toml"
    bad.write_bytes(b"version = 1\n# \xff")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(bad)
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(write(tmp_path, "version = "))
    with pytest.raises(ConfigError, match="nested too deeply"):
        load_config(write(tmp_path, "x = " + "[" * 100_000))
    with pytest.raises(ConfigError, match=r"tooljigi\.toml: unsupported version"):
        load_config(write(tmp_path, "version = 9\n"))
