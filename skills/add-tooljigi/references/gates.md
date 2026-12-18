# More gates

Each gate is its own package and reads its own section of `tooljigi.toml`. Register the class in
`jigi_setup.py`; add its section; nothing else changes. Only add what the user asked for.
A complete, tested file with every gate: [tooljigi.full.toml](https://github.com/DavidLeeeee/tooljigi/blob/main/examples/tooljigi.full.toml).

```bash
pip install "tooljigi[secure]"     # rbac + logger + locker + args
pip install "tooljigi[all]"        # every gate
```

| Need | Package | Register | Section |
| --- | --- | --- | --- |
| Tamper-evident audit log of every call | tool-logger | `sinks=[LoggerSink]` | `[logger]` |
| Call/cost limits, loop (repeat) detection | tool-budget | `gates=[BudgetGate]` | `[budget]` |
| Human approval for risky tools | tool-approve | `gates=[ApprovalGate]` | `[approve]` |
| Argument rules: paths, URLs (SSRF), numbers, strings | tool-args | `gates=[ArgsGuard]` | `[args]` |
| Refuse tools whose definition changed (rug pull) | tool-locker | `gates=[ToolLocker]` | `[locker]` |

```python
from tool_approve import ApprovalGate
from tool_args import ArgsGuard
from tool_budget import BudgetGate
from tool_logger import LoggerSink
from tool_rbac import RBACGate
from tooljigi import Jigi

jigi = Jigi.from_file(
    "tooljigi.toml",
    gates=[RBACGate, ArgsGuard, BudgetGate, ApprovalGate],
    sinks=[LoggerSink],
    principal=to_principal,
)
```

## Audit log (tool-logger)

```toml
[logger]
path = "logs/tool-calls.jsonl"       # relative to the working directory
hmac_key_env = "TOOL_LOGGER_KEY"     # 16+ bytes; without it the log is chained but unsigned
```

Verify later: `tool-logger verify logs/tool-calls.jsonl --key-env TOOL_LOGGER_KEY`. Secret-looking keys are redacted.

## Budget and loops (tool-budget)

```toml
[budget]
session_max_calls = 50
repeat_limit = 3                     # the 4th identical call in a session is denied

[budget.tools.fetch_url]
cost = 0.01
```

Session limits count per session: give `jigi.context(user, session=conversation_id)` or let LangGraph/LangChain use
the `thread_id`. A call without a session is denied (`budget_no_session`). If clients can start new sessions at
will, also set `user_max_calls`.

## Approval (tool-approve)

```toml
[approve]
require = ["delete_*", "refund_*"]
channel = "cli"                      # or "webhook" + webhook_url + webhook_secret_env
token_key_env = "TOOL_APPROVE_KEY"
timeout = 300
approver_roles = ["admin"]
```

`ask` never grants access alone: RBAC must still allow the tool. The approver sees the final arguments, and every
gate checks the call once more after approval. The requester cannot approve their own call.

## Arguments (tool-args)

```toml
[args.tools.read_file.args.path]
type = "path"
globs = ["docs/**"]

[args.tools.fetch_url.args.url]
type = "url"
domains = ["*.example.com"]

[args.tools.refund_order.args.amount]
type = "number"
min = 0
max = 100000
```

SSRF (private and metadata addresses) and `../` are blocked for every tool even with no rules. Types: `path`
(`globs`, `deny_globs`), `url` (`schemes`, `domains`, `deny_domains`), `number` (`min`, `max`, `integer`),
`string` (`max_length`, `pattern`, `choices`).

## Tool definitions (tool-locker)

```toml
[locker]
lockfile = "tools.lock"
```

Create the lock first from the tool list (`tool-locker lock tools.json`, where `tools.json` is the MCP
`tools/list` result), and commit it. A tool whose name, description or schema changes is denied until the lock is
reviewed and updated.

## A rule of your own (FunctionGate)

```python
from tooljigi import FunctionGate

def business_hours(ctx):
    if ctx.tool.startswith("refund_") and not is_business_hours():
        return {"verdict": "deny", "reason": "outside business hours"}
    return None                                  # no opinion

jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate, FunctionGate("hours", business_hours)], principal=to_principal)
```

A gate must not change anything (it can run more than once per call) and must keep argument values out of its
reason.
