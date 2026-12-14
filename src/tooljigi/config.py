"""``tooljigi.toml``: one file, one section per gate.

Only ``version`` and the ``[jigi]`` section belong to tooljigi. Every other
top-level table is handed, untouched, to the gate that asks for it.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from tooljigi.errors import ConfigError
from tooljigi.names import Pattern, compile_patterns

__all__ = ["MAX_FILE_BYTES", "Config", "load_config", "parse_config"]

MAX_FILE_BYTES = 1_048_576
SUPPORTED_VERSIONS = (1,)
_JIGI_KEYS = frozenset({"allow", "deny", "kill_switch_file", "kill_switch_env"})


@dataclass(frozen=True, slots=True)
class Config:
    """A validated ``tooljigi.toml``."""

    allow: tuple[Pattern, ...] = ()
    deny: tuple[Pattern, ...] = ()
    kill_switch_file: str | None = None
    kill_switch_env: str | None = None
    sections: Mapping[str, Mapping[str, Any]] = field(default_factory=lambda: MappingProxyType({}))

    def section(self, name: str) -> Mapping[str, Any]:
        """A gate's own section, or an empty mapping."""
        return self.sections.get(name, MappingProxyType({}))


def load_config(path: str | os.PathLike[str]) -> Config:
    """Read and validate a ``.toml`` file. Relative paths inside it resolve next to the file."""
    fspath = os.fspath(path)
    if not fspath.lower().endswith(".toml"):
        raise ConfigError("tooljigi configuration must be a .toml file", where=fspath)
    try:
        with open(fspath, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read file: {exc.strerror or exc}", where=fspath) from None
    if len(raw) > MAX_FILE_BYTES:
        raise ConfigError(f"file is larger than {MAX_FILE_BYTES} bytes", where=fspath)
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise ConfigError("file is not valid UTF-8", where=fspath) from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}", where=fspath) from None
    except RecursionError:
        raise ConfigError("invalid TOML: nested too deeply", where=fspath) from None
    try:
        return parse_config(data, base_dir=os.path.dirname(os.path.abspath(fspath)))
    except ConfigError as exc:
        raise ConfigError(str(exc), where=fspath) from None


def parse_config(data: object, *, base_dir: str | None = None) -> Config:
    """Validate an already-parsed configuration mapping."""
    if not isinstance(data, Mapping):
        raise ConfigError(f"configuration must be a table, got {type(data).__name__}")
    if "version" not in data:
        raise ConfigError("missing required key 'version'")
    version = data["version"]
    if type(version) is not int or version not in SUPPORTED_VERSIONS:
        raise ConfigError(f"unsupported version {version!r}; supported: {list(SUPPORTED_VERSIONS)}")

    sections: dict[str, Mapping[str, Any]] = {}
    for key, value in data.items():
        if key == "version":
            continue
        if not isinstance(value, Mapping):
            raise ConfigError(
                f"top-level key {key!r} must be a [table]; keys after a [table] header belong to that table"
            )
        sections[key] = MappingProxyType(dict(value))

    jigi = sections.pop("jigi", MappingProxyType({}))
    unknown = sorted(str(k) for k in jigi if k not in _JIGI_KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s) {unknown}; allowed: {sorted(_JIGI_KEYS)}", where="jigi")
    switch_file = _optional_str(jigi.get("kill_switch_file"), "jigi.kill_switch_file")
    if switch_file is not None and base_dir is not None and not os.path.isabs(switch_file):
        switch_file = os.path.join(base_dir, switch_file)
    return Config(
        allow=compile_patterns(jigi.get("allow", []), where="jigi.allow"),
        deny=compile_patterns(jigi.get("deny", []), where="jigi.deny"),
        kill_switch_file=switch_file,
        kill_switch_env=_optional_str(jigi.get("kill_switch_env"), "jigi.kill_switch_env"),
        sections=MappingProxyType(sections),
    )


def _optional_str(value: object, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ConfigError("must be a non-empty string", where=where)
    return value
