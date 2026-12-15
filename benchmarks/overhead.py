"""Overhead of tooljigi per tool call: ``uv run python benchmarks/overhead.py``.

Measures ``check`` and ``execute`` (with a tool that does nothing) for growing gate chains,
and the family's gates together, so the numbers show what tooljigi itself costs.
"""

from __future__ import annotations

import platform
import sys
import timeit
from collections.abc import Callable
from typing import Any

from tooljigi import FunctionGate, Jigi

ARGS = {"query": "quarterly report", "limit": 10, "filters": {"team": ["sales", "ops"]}}


def per_call(fn: Callable[[], Any], number: int = 20_000) -> float:
    """Microseconds per call (best of 5 runs)."""
    return min(timeit.repeat(fn, number=number, repeat=5)) / number * 1e6


def chain(n: int) -> Jigi:
    allow = FunctionGate("allow", lambda c: {"verdict": "allow"})
    rest = [FunctionGate(f"g{i}", lambda c: None) for i in range(n - 1)]
    return Jigi([allow, *rest])


def family() -> Jigi | None:
    try:
        from tool_args import ArgsGuard
        from tool_budget import BudgetGate
        from tool_rbac import RBACGate
    except ImportError:
        return None
    rbac = RBACGate.from_config({"roles": {"viewer": {"allow": ["search_*"]}}})
    return Jigi([rbac, ArgsGuard(), BudgetGate(session_max_calls=10**9, ask_at=None)])


def main() -> None:
    print(f"Python {sys.version.split()[0]} on {platform.machine()} ({platform.system()})")
    print(f"{'setup':<40} {'check':>10} {'execute':>10}")
    rows: list[tuple[str, Jigi]] = [(f"{n} gate(s)", chain(n)) for n in (1, 4, 8)]
    jigi = family()
    if jigi is not None:
        rows.append(("RBACGate + ArgsGuard + BudgetGate", jigi))
    for label, j in rows:
        with j.context({"id": "u", "roles": ["viewer"]}, session="s"):
            check = per_call(lambda j=j: j.check("search_docs", ARGS))
            run = per_call(lambda j=j: j.execute("search_docs", ARGS, lambda a: None))
        print(f"{label:<40} {check:>8.1f}us {run:>8.1f}us")


if __name__ == "__main__":
    main()
