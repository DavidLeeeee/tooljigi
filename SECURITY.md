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

Only the latest minor release receives security fixes.

## Scope

In scope: anything that lets a call run when the combined decision is not `allow` or `modify` (or an
approved `ask`), that shows a denied tool in a filtered list, that leaks one caller's context into
another's, or that crashes or hangs on untrusted tool names or arguments.

Out of scope (documented limitations): authentication, argument validation inside tools, isolation from
malicious code running in the same process, and calls that do not go through `@protect`, `execute` or an
adapter.
