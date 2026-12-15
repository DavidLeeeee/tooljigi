# Tool Call Decision Spec 1.0

This spec defines how a **gate** (a small library that judges tool calls, such as tool-rbac or
tool-budget) and a **combiner** (such as tooljigi) talk to each other. A gate that follows it works
with tooljigi without importing tooljigi, and another combiner (in any language) can reuse every gate.

The machine-readable test cases in [`conformance.json`](conformance.json) are part of this spec.

## 1. Call context

A combiner gives each gate one call context. Its plain data is read-only all the way down: `args`,
`principal.attrs` and `meta`, and every mapping, list and set inside them (of any concrete type, such as
an ordered or default dictionary), cannot be changed, so one gate cannot alter what the next gate (or
the tool) sees. `args` is a mapping that encodes as a JSON
object whenever its values are JSON values (in Python: a `dict` subclass), so a gate may hash or
serialize it directly. Values that are not plain containers - an application object passed as an
argument, a framework's tool object in `meta["tool"]` - are passed as they are: a combiner cannot
freeze them, and gates must not change them. A gate that needs a writable copy makes its own.

The tool runs with a copy of exactly the arguments the gates last saw, never with containers the
caller still holds (another thread could change those between the check and the call).

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | Tool name. Only `A-Z a-z 0-9 _ . : / -`, 1-256 characters. Matching is exact and case-sensitive. |
| `args` | mapping or null | Call arguments. `null` while filtering the tool list. |
| `principal` | object or null | The caller: `id` (string or null), `roles` (list of strings), `via` (delegation chain of agent ids, outermost first), `attrs` (mapping). `null` when no caller is known. |
| `phase` | `"list"` or `"call"` | `list`: deciding whether the model may *see* the tool. `call`: deciding whether it may *run*. |
| `session` | string or null | Session id, if the application provides one. |
| `meta` | mapping | Free-form data from the adapter, e.g. `{"framework": "fastmcp"}`. In the `list` phase, `meta["tool"]` is the tool's definition (name, description, schema), for gates that judge a tool by its definition; in the `call` phase it is the definition of exactly the tool (and version) about to run, when the adapter knows it. An adapter should give the definition in the form the client receives (for MCP: the `tools/list` entry). |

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

A combiner accepts these forms: a native decision object; a mapping with a `verdict` key; or an object
with a `verdict` attribute (a string or an enum whose value is one). Any other value, an unknown
verdict, or `modify` without a mapping `args`, is an **invalid decision**. An object with only a
boolean `allowed` is invalid too: an object can carry an `allowed` attribute by accident, and a
security boundary should not guess.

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
non-mapping arguments (`invalid_args`), a caller that could not be resolved (`principal_error`), and,
unless the application explicitly allows anonymous calls, a call with no caller context
(`no_context`) or with a `null` principal (`no_principal`). A missing caller is a mistake far more
often than a choice, and a gate that does not look at the caller would otherwise let it through.

## 5. Enforcement

- **List:** a tool is visible unless the combined result in the `list` phase is `deny`.
- **Call:** a tool runs only if the result is `allow` or `modify`. `ask` runs only after an approver
  answers exactly `true`; with no approver, or any other answer, the call is denied
  (`approval_unavailable`, `approval_denied`, `approval_error`). The approver sees the context of the
  **final** arguments: what a human approves is exactly what runs.
- **After approval:** a human may take minutes to answer, and the world can change meanwhile (a kill
  switch, a revoked role, a changed tool definition). So after an approver answers `true` the
  combiner runs every gate's `check` once more on the same call. The call is denied if the result is
  `deny`, if its final arguments differ from the ones the approver saw, or if a gate asks that did not
  ask before (`changed_during_approval`). An `ask` from a gate that asked before is covered by the
  approval.
- **Admit:** after approval, each gate's `admit` runs (see 2). A `deny`, an error or an invalid result
  stops the call.
- **Run:** the tool gets exactly the final arguments. An argument a gate removed is gone.
- **After:** every gate's `record` is called, then sinks receive the result. A failing `record` or
  sink never changes a decision. A tool's return value may hold secrets: a combiner passes it to a
  sink only if the sink asks for it.
- **Errors inside the tool** are the tool's errors. A refusal raised *inside* the tool body (for
  example by a nested protected call) must not be reported as "this call was denied": the body ran.

## 6. Versioning

This is version 1.0 of the spec, published with tooljigi 1.0. Adding optional context fields or
decision keys is a minor change (1.1, ...): gates must ignore fields they do not know. Changing a
verdict, the precedence, a default or what counts as a valid decision is a new major version (2.0).

Drafts before 1.0 (used by tooljigi 0.1-0.3) differed: they let `ask` alone run a call, did not
re-check modified arguments, showed the approver the arguments before a modify, froze only the top
level of the context, and accepted an object with only a boolean `allowed`. A gate written for a
draft needs no change, unless it returned a bare `allowed`.
