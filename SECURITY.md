# Security policy

tooljigi decides whether AI agent tool calls may run: a bug that lets a denied call run is a security vulnerability.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository.

Include, if you can: the tooljigi version and Python version, the gates and configuration involved, code
that reproduces the problem, and what you expected.

You will get a first answer within 7 days. Fixes are released as a patch version of the latest minor
release, with a GitHub Security Advisory (and a CVE when appropriate). Reporters are credited unless they
ask not to be.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest 1.x minor release | Yes |
| Previous 1.x minor release | Yes, for 6 months after the next minor release |
| Older releases (all 0.x: they have known bypasses, listed in the CHANGELOG) | No: upgrade |

- **Python:** every CPython version from 3.11 that has not reached its end of life. Support for a
  Python version ends with the first minor release after its end of life.
- **Deprecation:** before anything in the public API is removed, it raises `DeprecationWarning` for at
  least one minor release and at least three months; it is removed only in a new major version.

## Scope

In scope: anything that lets a call run when the combined decision is not `allow` or `modify` (or an
approved `ask`), that shows a denied tool in a filtered list, that leaks one caller's context into
another's, or that crashes or hangs on untrusted tool names or arguments.

Also in scope: a call that runs although the caller is unknown (no context, `None` caller) without
`allow_anonymous=True`; a call that runs after an approval although a gate would now deny it; a gate
judging a different tool definition, version or arguments than the ones that run; argument values
reaching logs through tooljigi itself.

Out of scope (documented limitations): authentication, argument validation inside tools, isolation from
malicious code running in the same process, calls that do not go through `@protect`, `execute` or an
adapter (`check()` only decides), middleware placed between the adapter and the tool, gates or approvers
that never return (tooljigi has no timeout), and session or caller ids an application takes from an
untrusted client.
