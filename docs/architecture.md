# Architecture

```
 ┌──────────────────────────── host (Python / Node) ───────────────────────────┐
 │  import kestrel                                                             │
 │    kestrel-python  ──►  _kestrel.pyd  (kestrel-core, static)                │
 │       │  session / script / RPC over pipe or socket                         │
 │       ▼                                                                     │
 │    kestrel-helper.exe  ── injects ──►  kestrel-agent-x86_64.dll             │
 └─────────────────────────────────────────────────────────────────────────────┘
                                    │  in target process
                                    ▼
 ┌─────────────────────────── agent (in-process) ──────────────────────────────┐
 │  kestrel-core/lib/agent      session, script runtime, RPC dispatcher        │
 │  kestrel-resin               Process / Module / Memory / Interceptor /      │
 │    (Gum fork)                Stalker / Exceptor / Cloak                     │
 │    bindings/gumjs            JS API (QuickJS runtime)                       │
 │  kestrel-tools/stealth       silenthook.js (PtrHook)                         │
 └─────────────────────────────────────────────────────────────────────────────┘
```

## Components

| Component | Directory | Responsibility |
|---|---|---|
| **kestrel-resin** | `subprojects/kestrel-resin` | Instrumentation core (codesegments, stalker, interceptor, memory, JS bindings, QuickJS). Formerly `frida-gum`. |
| **kestrel-core** | `subprojects/kestrel-core` | Agent, helper, injectors, pipes, session layer, RPC, compiler backend (Go). |
| **kestrel-python** | `subprojects/kestrel-python` | CPython bindings → `kestrel` package. |
| **kestrel-tools** | `subprojects/kestrel-tools` | CLI tools, agents (TS), bridges, **stealth/silenthook.js**. |
| **kestrel-node / qml / swift / net / go** | `subprojects/*` | Other language bindings. |
| **releng** | `releng` | Toolchain/deps management, meson wrappers, versioning, binary metadata. |
| **efni, idun** | `subprojects/*` | Supporting libraries (socket/version utilities, device daemon). |

## Data flow (Windows, local attach)

1. `dev.attach(pid)` → `kestrel-core` opens the target, starts a **named pipe** transport
   (`\\.\pipe\<32 hex>`).
2. `kestrel-helper-x86_64.exe` is spawned; it loads `kestrel-agent-x86_64.dll` into the target
   (from `%TEMP%\<32 hex>\kestrel-agent.dll`) and calls `kestrel_agent_main`.
3. The agent unlinks its image from the PEB loader lists, connects back over the pipe and waits
   for script messages.
4. `session.create_script(...)` sends the JS source; `kestrel-resin`'s **resinjs** runtime
   (QuickJS) compiles it. JS threads are created **unnamed**.
5. `Interceptor` / `PtrHook` / `Stalker` etc. act on the target; RPC results flow back over the
   pipe.

## Rebrand mapping

| Original | Kestrel |
|---|---|
| `frida`, `Frida` | `kestrel`, `Kestrel` |
| `gum`, `Gum`, `GUM` | `resin`, `Resin`, `RESIN` |
| `re.frida.*` | `com.kestrel.*` |

This applies to identifiers, file and directory names, exported symbols (`kestrel_agent_main`),
protocol tags (`kestrel:rpc`), User-Agent, certificate O, D-Bus names, environment variables
(`KESTREL_*`) and filesystem paths.

## Key hardening points in code

| Concern | Location |
|---|---|
| Agent/gadget PEB unlink | `kestrel-core/lib/agent/agent-glue.c`, `kestrel-core/lib/gadget/gadget-glue.c` |
| Anonymous JS thread | `kestrel-resin/bindings/resinjs/resinscriptscheduler.c` |
| Anonymous exception thread | `kestrel-resin/resin/backend-posix/resinexceptor-posix.c` |
| GLib thread names (`gmain`/`gdbus`/`pool-%d`) | `releng/deps.py::_stealth_patch_glib` |
| Pipe name (32 hex, no prefix) | `kestrel-core/lib/pipe/pipe-windows.c` |
| Default ports (47471 / 47481) | `kestrel-core/lib/base/socket.vala` |
| Temp directory name (hex only) | `kestrel-core/src/system.vala` |
| Pointer hooks | `kestrel-tools/stealth/silenthook.js` |
