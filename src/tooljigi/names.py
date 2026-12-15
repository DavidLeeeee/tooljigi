"""Tool names and name patterns, shared by every built-in gate.

Matching is exact and case-sensitive on every OS (``fnmatch`` is not used: it
ignores case on Windows). The only wildcards are ``*`` and ``?``. Tool names
may contain ``A-Z a-z 0-9 _ . : / -``; any other name is never valid, so a
look-alike name cannot slip past a rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TypeGuard

__all__ = ["MAX_NAME_LENGTH", "Pattern", "is_valid_tool_name"]

MAX_NAME_LENGTH = 256

_CHARS = r"A-Za-z0-9_.:/\-"
_TOOL = re.compile(rf"[{_CHARS}]+")
_PATTERN = re.compile(rf"[{_CHARS}*?]+")


def is_valid_tool_name(name: object) -> TypeGuard[str]:
    """Return ``True`` if *name* is a tool name tooljigi can match safely."""
    return isinstance(name, str) and 0 < len(name) <= MAX_NAME_LENGTH and _TOOL.fullmatch(name) is not None


@dataclass(frozen=True, slots=True)
class Pattern:
    """A compiled tool-name pattern such as ``query_db``, ``get_*`` or ``*``."""

    raw: str
    _regex: re.Pattern[str] | None

    @classmethod
    def compile(cls, raw: object) -> Pattern:
        """Compile *raw*; raises :class:`ValueError` if it is not a valid pattern."""
        if not isinstance(raw, str):
            raise ValueError(f"pattern must be a string, got {type(raw).__name__}")
        if not 0 < len(raw) <= MAX_NAME_LENGTH or _PATTERN.fullmatch(raw) is None:
            raise ValueError(
                f"pattern {raw!r} may only contain letters, digits, '_', '.', ':', '/', '-' "
                "and the wildcards '*' and '?' (1-256 characters)"
            )
        if "*" not in raw and "?" not in raw:
            return cls(raw, None)
        parts = []
        for char in raw:
            if char == "*":
                parts.append(f"[{_CHARS}]*")
            elif char == "?":
                parts.append(f"[{_CHARS}]")
            else:
                parts.append(re.escape(char))
        return cls(raw, re.compile("".join(parts)))

    def matches(self, name: str) -> bool:
        """``True`` if *name* (already a valid tool name) matches."""
        if self._regex is None:
            return name == self.raw
        return self._regex.fullmatch(name) is not None


def compile_patterns(values: object, *, where: str) -> tuple[Pattern, ...]:
    """Compile a list of pattern strings, reporting the first bad one."""
    from tooljigi.errors import ConfigError

    if not isinstance(values, list):
        raise ConfigError(f"must be a list of strings, got {type(values).__name__}", where=where)
    compiled = []
    for index, raw in enumerate(values):
        try:
            compiled.append(Pattern.compile(raw))
        except ValueError as exc:
            raise ConfigError(str(exc), where=f"{where}[{index}]") from None
    return tuple(compiled)
