# Moving from 0.x to 1.0

tooljigi 1.0 and the 1.0 releases of its gate packages close security gaps found in two reviews. Most
changes only deny more, but a few change what your code sees or must do. This page lists them per
package; each CHANGELOG has the details.

Install: `pip install "tooljigi[all]>=1.0"` (or only the extras you use). tool-rbac stays on 1.x
(1.1.2 or later).

## tooljigi

- **A call with no known caller is denied.** Outside `jigi.context(...)` (or in a thread the context
  did not reach) the call is denied with `no_context`; a resolver returning `None` (FastMCP without a
  token, ...) gives `no_principal`. 0.x let gates decide with `principal=None`, so `[jigi] allow` or
  your own allow-gate let such calls run. An app without users passes `Jigi(..., allow_anonymous=True)`.
- **Gates decide again after an approval.** When a human approves an `ask`, every gate's `check` runs
  once more before the call: a kill switch, a revoked role or a changed lockfile now stops it. If the
  arguments would differ or a new gate asks, the call is denied (`changed_during_approval`). Gates'
  `check` must stay free of side effects (as the spec always required).
- **`@protect` checks a first parameter called `self` or `cls` in a plain function.** 0.x left any
  first parameter with those names out of the arguments; now only the receiver of a real method is
  left out. Gates may see a new `self`/`cls` key for plain functions.
- **`@protect` refuses generator functions** (`TypeError`): their body ran after the check, while being
  iterated. Return a list, or protect the function that does the work.
- **Every mapping, list and set is frozen and copied**, not only plain `dict`/`list`/`set`: an
  `OrderedDict` or `defaultdict` argument reaches gates read-only and the tool as a plain `dict`.
- **Old gate packages are refused.** Registering a gate or sink from tool-rbac before 1.1.2 or another
  family package before 1.0 raises `ConfigError`; upgrade, or pass `allow_old_gates=True`.
- **Gate failures are logged without their text** at ERROR (the type only); the text and traceback
  are at DEBUG.
- **`Decision("deny", ...)`** with a string verdict works (it raised `AttributeError` inside the
  combiner); an unknown verdict raises `ValueError`.
- **A bare `allowed` is refused.** A gate must return a `verdict` (`{"verdict": "allow"}`, a
  `Decision`, or an object with a `verdict` attribute). For tool-rbac register `RBACGate`, not
  `ToolGuard`. (Deprecated since 0.3.)
- **`ask` alone is denied** (since 0.3): a call needs some gate that allows it. Put an allowing gate
  (`RBACGate`, `AllowList`) in front of approval and budget gates.
- **Gates see the call read-only.** `ctx.args` is a read-only `dict` (JSON-encodable), nested lists,
  dicts and sets too; `ctx.meta` as well. A gate that changed them must return `modify` with new
  arguments instead; `tooljigi.model.thaw(ctx.args)` gives a writable copy.
- **`@protect` bodies get copies.** The body runs with a copy of the containers the gates checked, so
  a change another thread makes after the check cannot reach it. A function that filled a list or dict
  passed in by the caller must return its result instead.
- **`Principal.of(None)` returns `None`** (no caller), not an anonymous principal.
- **Adapters pass the tool in the call phase** (`meta["tool"]`), which tool-locker 1.0 needs. The
  FastMCP adapter passes the MCP wire form (a read-only dict, what `tools/list` sends) instead of the
  server's `Tool` object, in both phases; a gate that read attributes of the object reads keys now.
- **FastMCP versions:** a call that names a version is checked as that version and pinned to it. A
  request whose version FastMCP could not read is denied.
- **Sessions:** the LangGraph and LangChain adapters set `ctx.session` to the run's `thread_id` (unless
  the active context set one; `session_from=` overrides). FastMCP sets none unless you pass
  `session_from=`.
- **LangChain:** put `JigiMiddleware` last; `checked_middleware([...])` checks it.
- **Spec:** the Tool Call Decision Spec is now "1.0"; `conformance.json` has `"version": "1.0"` and
  no `revision`.

## tool-locker

- A call whose tool was never verified in the process (no listing, no tool object) is denied
  (`tool_definition_unverified`); `on_unverified = "allow"` restores the old behaviour.
- A change, once seen, stays blocked until `tool-locker update` and `ToolLocker.reload()`.
- `tools.lock` format 2 also hashes `icons`, `_meta` (without FastMCP's `_meta.fastmcp.versions`),
  `strict` and a second input schema. A 0.x lockfile keeps working in its old form; run
  `tool-locker update` (after review) to move it.
- With FastMCP, lock the client's `tools/list` result (`tool-locker lock tools.json`). Another version
  of a locked tool is denied (`tool_version_not_locked`) without blocking the locked version.

## tool-logger

- New record format (`"v": 2`): every record carries a log id, each file starts with `log.start`
  and a rotated file ends with `log.end`. 0.x files still verify; writing to one continues it.
- An empty file no longer verifies. `tool-logger head` prints a third field (the log id).
- `log.start` and `log.end` are reserved event names.
- Values are scanned for secrets (`Bearer …`, `password=…`, …); `scan_values=False` turns it off.
  More key names are redacted (`pwd`, `x-api-key`, `sessionid`, …).
- The `redact` hook gets a copy of the data.
- Signed records carry a key id (`kid`); to verify across a key change pass several keys.

## tool-approve

- Argument digests keep types apart; tokens carry `"v": 2`. **Tokens issued by 0.x do not verify**
  against 1.0 digests (they are short-lived; re-approve).
- The terminal channel's approver is `console:<os user>`.
- The webhook no longer follows redirects and retries only connection failures, 429 and 5xx.

## tool-budget

- `repeat_limit = 0` is refused (it denied every call); leave it out for no limit.
- **Missing ids no longer share a bucket.** A call without a session is denied (`budget_no_session`)
  when a session limit or `repeat_limit` applies; a caller without an id is denied (`budget_no_user`)
  when a user limit applies. Give the adapters a session (`session_from=`), or set
  `missing_ids = "shared"` for the old shared bucket.
- New: `user_window`, `RedisStore`.

## tool-delegate

- The gate now reads `principal.via`: every agent there must be known and within its ceiling, even
  without a chain. A chain whose agents differ from `via` is denied (`delegation_mismatch`), and an
  empty `delegation` list is denied (`delegation_invalid`).

## tool-args

- More internal-URL spellings and Windows path spellings are refused: calls that passed before may
  now be denied. Check your logs after upgrading.
- Dotted rules (`opts.url`) also check every item when the value is a list.
- `min` / `max` must be finite numbers.
- `find_urls` returns each URL as scheme and authority (without the path).
- Reasons no longer quote the value (`path denied`, not `path '/etc/x' denied`): they reach logs and
  sinks. Match reason codes, not the text.

## tool-policy-test

- A case naming a role or tool the policy does not know fails (`strict_names = false` to allow).
- `diff` also checks pairs of roles, and `--tool` no longer makes a diff of wildcard policies
  "complete".

## agent-card-verify

- Agent Card redirects are refused: pin the final URL as `card_url`.
- `timeout` limits the whole exchange.

## tool-rbac 1.1.2

- `RBACGate` denies (`invalid_roles`) when the caller's roles are not a string or a list of
  strings. With tooljigi the roles are always a tuple of strings, so nothing changes.
