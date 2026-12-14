# Tool Call Decision Spec, version 1

This spec defines how a **gate** (a small library that judges tool calls, such as tool-rbac or
tool-budget) and a **combiner** (such as tooljigi) talk to each other. A gate that follows it works
with tooljigi without importing tooljigi, and another combiner (in any language) can reuse every gate.

The machine-readable test cases in [`conformance.json`](conformance.json) are part of this spec.

## 1. Call context

A combiner gives each gate one read-only call context:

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
  `duration_ms`, `error` (exception type name or null) and `result`.
- `approve(ctx, decision)` (optional): answers an `ask` verdict with exactly `true` to approve. A
  combiner uses it when the application gave no approver of its own; two such gates are an error.

A gate must be fast and side-effect free in `check`. Anything that costs (counting usage, writing
logs) belongs in `record`.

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
`allowed` attribute (`true` = allow, `false` = deny). Any other value, an unknown verdict, or
`modify` without a mapping `args`, is an **invalid decision**.

## 4. Combining

Gates run in registration order. For each gate:

1. If `check` raises: the result is `deny`, reason `gate_error`. Stop.
2. If the decision is invalid: `deny`, reason `invalid_decision`. Stop.
3. If it abstains: continue.
4. If it is `deny`: that decision is the result. Stop.
5. If it is `modify` and `phase` is `call`: later gates see the new `args`.
   In the `list` phase, `modify` counts as `allow`.

After all gates: if no gate returned a verdict, the result is `deny`, reason `no_gate_allowed`.
Otherwise the result is the decision with the highest precedence, the first one on a tie:

**deny > ask > modify > allow**

If any gate modified the arguments, the result carries the final arguments.

Before running gates, a combiner denies on its own: an invalid tool name (`invalid_tool`),
non-mapping arguments (`invalid_args`), or a caller that could not be resolved (`principal_error`).

## 5. Enforcement

- **List:** a tool is visible unless the combined result in the `list` phase is `deny`.
- **Call:** a tool runs only if the result is `allow` or `modify`. `ask` runs only after an approver
  answers exactly `true`; with no approver, or any other answer, the call is denied
  (`approval_unavailable`, `approval_denied`, `approval_error`).
- **After:** every gate's `record` is called, then sinks receive the result. A failing `record` or
  sink never changes a decision.

## 6. Versioning

This is version 1. Adding optional context fields or decision keys is not a breaking change; gates
must ignore fields they do not know. Changing a verdict, the precedence or a default is a new major
version.
