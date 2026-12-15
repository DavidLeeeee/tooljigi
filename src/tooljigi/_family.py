"""Refuse gates from tooljigi family releases with known bypasses (the 0.x line)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from importlib import metadata

from tooljigi.errors import ConfigError

__all__ = ["MINIMUM", "check_family"]

MINIMUM: dict[str, tuple[str, tuple[int, ...]]] = {
    "tool_rbac": ("tool-rbac", (1, 1, 2)),
    "tool_logger": ("tool-logger", (1, 0, 0)),
    "tool_budget": ("tool-budget", (1, 0, 0)),
    "tool_approve": ("tool-approve", (1, 0, 0)),
    "tool_locker": ("tool-locker", (1, 0, 0)),
    "tool_args": ("tool-args", (1, 0, 0)),
    "tool_delegate": ("tool-delegate", (1, 0, 0)),
    "agent_card_verify": ("agent-card-verify", (1, 0, 0)),
}
"""Top-level module -> (distribution, first release that works safely with tooljigi 1.0)."""

_RELEASE = re.compile(r"^(\d+(?:\.\d+)*)(.*)$")


def _too_old(version: str, minimum: tuple[int, ...]) -> bool:
    """``True`` if *version* is before *minimum*. A pre-release of the minimum counts as before it."""
    found = _RELEASE.match(version.strip())
    if found is None:
        return True
    release = tuple(int(part) for part in found.group(1).split("."))
    width = max(len(release), len(minimum))
    padded = release + (0,) * (width - len(release))
    wanted = minimum + (0,) * (width - len(minimum))
    if padded != wanted:
        return padded < wanted
    rest = found.group(2).lstrip(".-_+").lower()
    return rest.startswith(("a", "b", "c", "rc", "pre", "preview", "dev"))


def _installed(distribution: str) -> str | None:
    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return None


def check_family(objects: Iterable[object]) -> None:
    """Raise :class:`ConfigError` if a gate or sink comes from a family release older than :data:`MINIMUM`."""
    problems: list[str] = []
    for obj in objects:
        module = (getattr(type(obj), "__module__", "") or "").split(".", 1)[0]
        entry = MINIMUM.get(module)
        if entry is None:
            continue
        distribution, minimum = entry
        version = _installed(distribution)
        if version is not None and _too_old(version, minimum):
            wanted = ".".join(map(str, minimum))
            problems.append(f"{distribution} {version} (needs >={wanted})")
    if problems:
        found = ", ".join(sorted(set(problems)))
        raise ConfigError(
            f"gates or sinks from releases with known bypasses: {found}. Upgrade them "
            "(pip install -U 'tooljigi[all]'), or pass allow_old_gates=True to run them anyway"
        )
