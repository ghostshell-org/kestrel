# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 17.x    | ✅ current release line |
| < 17    | ❌ |

## Reporting a vulnerability

**Please do not open public issues for security problems.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab → **Report a vulnerability**
   (`https://github.com/ghostshell-org/kestrel/security/advisories/new`).
2. Include:
   - affected component (agent / helper / Python bindings / tooling),
   - Kestrel version and Windows build,
   - reproduction steps or proof-of-concept,
   - impact assessment.

You can expect an initial acknowledgement within **3 business days** and a coordinated
disclosure timeline once the report is triaged.

## Scope

Kestrel is an instrumentation framework. Findings that are **in scope**:

- memory-safety bugs in the agent, helper, injector or IPC layers,
- injection / privilege-boundary issues (e.g. helper writing to unexpected locations),
- crashes reachable from a malicious script or crafted target,
- supply-chain issues in the build scripts or CI workflows.

The following are **expected by design** and not vulnerabilities:

- the ability to inject into and instrument processes (that is the product),
- loading unsigned code into a target process,
- anti-detection behaviour documented in [`docs/hardening.md`](docs/hardening.md).

## Safe harbour

Security research conducted in good faith against your own systems, with an agreed scope and
without harm to third parties, is welcome.
