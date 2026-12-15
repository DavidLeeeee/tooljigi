# Tool Call Decision Spec, version 1 (revision 2)

This spec defines how a **gate** (a small library that judges tool calls, such as tool-rbac or
tool-budget) and a **combiner** (such as tooljigi) talk to each other. A gate that follows it works
with tooljigi without importing tooljigi, and another combiner (in any language) can reuse every gate.

The machine-readable test cases in [`conformance.json`](conformance.json) are part of this spec.

## 1. Call context

A combiner gives each gate one call context. It is read-only all the way down: nested mappings, lists
and sets in `args`, `principal.attrs` and `meta` cannot be changed either, so one gate cannot alter what
the next gate (or the tool) sees. A gate that needs a writable copy makes its own.

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | Tool name. Only `A-Z a-z 0-9 _ . : / -`, 1-256 characters. Matching is exact and case-sensitive. |
| `args` | mapping or null | Call arguments. `null` while filtering the tool list. |
| `principal` | object or null | The caller: `id` (string or null), `roles` (list of strings), `via` (delegation chain of agent ids, outermost first), `attrs` (mapping). `null` when no caller is known. |
| `phase` | `"list"` or `"call"` | `list`: deciding whether the model may *see* the tool. `call`: deciding whether it may *run*. |
| `session` | string or null | Session id, if the application provides one. |
| `meta` | mapping | Free-form data from the adapter, e.g. `{"framework": "fastmcp"}`. In the `list` phase, `meta["tool"]` is the tool object as the framework gave it (name, description, schema), for gates that judge a tool by its definition. |

## 2. Gate

A gate has:

- `name` (string, optional): shown in decisions and logs.
- `check(ctx)` (required): returns a decision, or *nothing* to abstain.
- `record(ctx, outcome)` (optional): called after an allowed call ran. `outcome` has `ok` (bool),
  `duration_ms`, `error` (exception type name or null), `result` and `ran` (bool, see `admit`).
- `admit(ctx)` (optional): called once, right before an allowed (and, if needed, approved) call runs,
  with the context of the final arguments. It returns nothing to let the call run, or `deny` to stop
  it. This is the place to *reserve* something (for example, count a call against a limit atomically,
  so calls running at the same time cannot all pass a check that only read the counter). A gate whose
  `admit` let the call through always gets `record` afterwards with the very same `ctx` object; if a
  later gate's `admit` stopped the call, that `record` has `ran = false` and `error = "not_run"`, so the
  gate can release what it reserved.
- `approve(ctx, decision)` (optional): answers an `ask` verdict with exactly `true` to approve. A
  combiner uses it when the application gave no approver of its own; two such gates are an error.

A gate must be fast and side-effect free in `check`: a combiner may call it for a dry check, while
filtering the tool list, and twice for one call (see 4). Anything that costs or counts (reserving,
counting usage, writing logs, calling hooks) belongs in `admit` or `record`.

## 3. Decision

A gate's decision has a `verdict`, an optional `reason` (short, stable string) and, for `modify`,
`args`:

| Verdict | Meaning |
| --- | --- |
| `allow` | The call may run, as far as this gate is concerned. |
| `deny` | The call must not run. |
| `ask` | A human (or other approver) must approve before the call runs. |
| `modify` | The call may run with the arguments in `args` instead. |

A combiner accepts these forms: a native decision object; a mapping with a `verdict` key; an object
with a `verdict` attribute (a string or an enum whose value is one); or an object with a boolean
`allowed` attribute (`true` = allow, `false` = deny). The `allowed` form is **deprecated**: a combiner
should warn, and the next major version drops it (an object can carry an `allowed` attribute by
accident, and a security boundary should not guess). Any other value, an unknown verdict, or
`modify` without a mapping `args`, is an **invalid decision**.

## 4. Combining

Gates run in registration order. For each gate:

1. If `check` raises: the result is `deny`, reason `gate_error`. Stop.
2. If the decision is invalid: `deny`, reason `invalid_decision`. Stop.
3. If it abstains: continue.
4. If it is `deny`: that decision is the result. Stop.
5. If it is `modify` and `phase` is `call`: later gates see the new `args`.
   In the `list` phase, `modify` counts as `allow`.

**Re-check after a modify.** If any gate modified the arguments, every gate runs once more, in order, on
the final arguments, and the second pass decides (its rules are steps 1-4). Gates that ran *before* the
modify have then judged the arguments that will really run. In the second pass a gate may return
`modify` only with exactly the arguments it already sees; returning other arguments is `deny`, reason
`modify_unstable`.

After all gates: if no gate returned `allow` or `modify`, the result is `deny`, reason
`no_gate_allowed`. **`ask` alone is not permission**: it adds a condition (a human must approve) to a
call some gate allowed; a constraint gate (budget, approval) asking is never enough on its own.
Otherwise the result is the decision with the highest precedence, the first one on a tie:

**deny > ask > modify > allow**

If any gate modified the arguments, the result carries the final arguments; it is `modify` (or `ask`,
if a gate asks), attributed to the last gate that modified (or the asking gate).

A combiner should keep a **trail** of every gate answer (gate name, verdict or `abstain` / `error`,
reason) in order, across both passes, and give it to sinks, so an audit log shows why a call ran.

Before running gates, a combiner denies on its own: an invalid tool name (`invalid_tool`),
non-mapping arguments (`invalid_args`), or a caller that could not be resolved (`principal_error`).

## 5. Enforcement

- **List:** a tool is visible unless the combined result in the `list` phase is `deny`.
- **Call:** a tool runs only if the result is `allow` or `modify`. `ask` runs only after an approver
  answers exactly `true`; with no approver, or any other answer, the call is denied
  (`approval_unavailable`, `approval_denied`, `approval_error`). The approver sees the context of the
  **final** arguments: what a human approves is exactly what runs.
- **Admit:** after approval, each gate's `admit` runs (see 2). A `deny`, an error or an invalid result
  stops the call.
- **Run:** the tool gets exactly the final arguments. An argument a gate removed is gone.
- **After:** every gate's `record` is called, then sinks receive the result. A failing `record` or
  sink never changes a decision. A tool's return value may hold secrets: a combiner passes it to a
  sink only if the sink asks for it.
- **Errors inside the tool** are the tool's errors. A refusal raised *inside* the tool body (for
  example by a nested protected call) must not be reported as "this call was denied": the body ran.

## 6. Versioning

This is version 1. Adding optional context fields or decision keys is not a breaking change; gates
must ignore fields they do not know. Changing a verdict, the precedence or a default is a new major
version.

**Revision 2** (tooljigi 0.3) closes holes found in review without changing what a gate returns or
receives: `ask` alone is denied, every gate re-checks modified arguments, the approver sees the final
arguments, the context is read-only all the way down, and the optional `admit` hook and `outcome.ran`
were added. A combiner following revision 1 can deny less than revision 2 requires; gates need no change.
