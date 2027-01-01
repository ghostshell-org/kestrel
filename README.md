# Kestrel

**Kestrel** is a dynamic instrumentation toolkit for Windows — a fully rebranded, rebuilt and
hardened fork of the Frida codebase. Every layer of the stack (`kestrel`, `resin`,
`com.kestrel`) has been renamed and reworked so that the runtime carries **no Frida-identifiable
names, symbols, strings, pipes, ports or thread names**, and its injection/hooking strategy
survives the common anti-instrumentation checks.

```
┌─────────────────────────────────────────────────────────────────────┐
│  kestrel (Python)  ──RPC──►  kestrel-agent-x86_64.dll               │
│  kestrel-core       ◄──►     resin (JS runtime + Interceptor)       │
│  kestrel-helper     injects  into the target process                │
└─────────────────────────────────────────────────────────────────────┘
```

<p align="center">
  <a href="../../actions/workflows/ci.yml"><img src="../../actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20x86-0078D6" alt="Platform">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB" alt="Python">
  <img src="https://img.shields.io/badge/script%20runtime-QuickJS-orange" alt="Runtime">
  <img src="https://img.shields.io/badge/license-wxWindows%203.1-lightgrey" alt="License">
</p>

---

## Table of contents

- [Features](#features)
- [Stealth & anti-detection hardening](#stealth--anti-detection-hardening)
- [Quick start](#quick-start)
- [Stealth hooks (prologue-free interposition)](#stealth-hooks-prologue-free-interposition)
- [Build from source](#build-from-source)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Testing](#testing)
- [Versioning & releases](#versioning--releases)
- [Contributing](#contributing)
- [Security](#security)
- [Credits & license](#credits--license)

---

## Features

- **Full source rebrand** — `frida → kestrel`, `gum → resin`, `re.frida.* → com.kestrel.*`
  across sources, file names, symbols, exports, messages, environment variables and paths.
- **In-process agent** — `kestrel-agent-x86_64.dll` (and x86 via the arch-support bundle) is
  injected by `kestrel-helper-x86_64.exe` and embeds the **Resin** instrumentation core and
  **QuickJS** script runtime.
- **Python client** — `import kestrel`: attach/spawn, script loading, RPC exports, messages,
  sessions — the familiar dynamic-instrumentation API.
- **JavaScript API** — `Process`, `Module`, `Memory`, `Interceptor`, `Stalker`, `NativeFunction`,
  `NativeCallback`, `CModule`, `Script`, RPC and more.
- **Prologue-free pointer hooks** — [`silenthook.js`](subprojects/kestrel-tools/stealth/silenthook.js)
  redirects IAT/EAT pointers instead of patching function bytes.
- **Loader cloaking** — the agent and gadget unlink themselves from the PEB loader lists.
- **Anonymous threads** — every thread Kestrel creates is unnamed; GLib worker thread names
  (`gmain`, `gdbus`, `pool-*`) are removed at dependency build time.
- **Neutral runtime identifiers** — named pipes are 32-hex with no prefix, default control port
  moved off `27042`, protocol tags are `kestrel:*`.
- **Windows-first** — MSVC / Build Tools via `releng`, reproducible dependency toolchain.

## Stealth & anti-detection hardening

| Detection vector | Kestrel behaviour |
|---|---|
| Process / DLL names (`frida-*`) | renamed to `kestrel-*` (agent, helper, inject, gadget, server) |
| Module enumeration (Toolhelp / PSAPI / PEB) | module linked into loader lists is **unlinked** (agent + gadget) |
| Thread names (`gum-js-loop`, `gmain`, `gdbus`, `pool-frida`) | all anonymous (`NULL` / `""`); GLib patched at build time |
| Strings in memory (`frida`, `gum`, agent blobs) | 0 identifiers left in source; rebuilt binaries |
| Named pipe `\\.\pipe\frida-*` | `\\.\pipe\<32 hex>` (no prefix) |
| Default port `27042` / `27052` | moved to `47471` / `47481` |
| Temp paths `%TEMP%\frida-*` | `%TEMP%\<32 hex>\…` |
| Hinted export prologue vs disk | **pointer hooks** — code bytes never written |
| Detour opcode scan (`E9`/`FF25`/`CC`) | none — no inline detours from `PtrHook` |
| `ntdll` syscall stubs, Debug registers | untouched |
| Anti-debug toolkit (PEB flags, `NtQueryInformationProcess`) | Kestrel is not a debugger |
| `InstrumentationCallback`, DbgUi, VEH | untouched |

See [`docs/hardening.md`](docs/hardening.md) for the full coverage map, and
[`docs/stealth-hooks.md`](docs/stealth-hooks.md) for the pointer-hook API.

## Quick start

Requirements: Windows 10/11 x64, Python 3.10+.

```python
import kestrel

dev = kestrel.get_local_device()
session = dev.attach(1234)                     # or dev.spawn(["target.exe"])

script = session.create_script("""
    rpc.exports = {
        arch() { return Process.arch; },
        modules() { return Process.enumerateModules().map(m => m.name); },
    };
    send({ hello: "kestrel" });
""")
script.on("message", lambda message, data: print(message))
script.load()

print(script.exports_sync.arch())              # 'x64'
session.detach()
```

Prebuilt binaries are attached to [Releases](../../releases) as
`kestrel-windows-x64.zip` (contents: `python/kestrel` package,
`bin/kestrel-agent-x86_64.dll`, `bin/kestrel-helper-x86_64.exe`, `stealth/silenthook.js`).

## Stealth hooks (prologue-free interposition)

`PtrHook` (shipped in [`subprojects/kestrel-tools/stealth/silenthook.js`](subprojects/kestrel-tools/stealth/silenthook.js))
resolves exports (following forwarders), walks every loaded module's import directory and redirects
matching IAT slots to a `NativeCallback` thunk — **no byte of the target function is changed**.

```js
PtrHook.attach('winhttp.dll', 'WinHttpOpen', {
  ret: 'pointer',
  args: ['pointer', 'uint32', 'pointer', 'pointer', 'uint32'],
  onEnter(args) { /* inspect / rewrite args, return array to replace */ },
  onLeave(retval) { return retval; }
});

PtrHook.rescan();   // call after loading additional modules / delay-loaded imports
```

Use it for every export that an integrity checker validates (`WinHttp*`, `BCrypt*`,
`VirtualProtect`, `RtlAddFunctionTable`, `ws2_32!connect/send`, `MessageBox*`, …) instead of
`Interceptor.attach`. See [`docs/stealth-hooks.md`](docs/stealth-hooks.md).

## Build from source

Windows x64 with Visual Studio 2022 Build Tools (C++ workload), Python 3.10+, Node.js ≥ 18.

```bat
:: configure (fetches the pinned toolchain + dependency bundle via releng)
python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_configure import main; main()" .

:: compile
python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_make import main; main()" . .\build
```

or simply run `make.bat`. Outputs land in `build/`:

- `build\subprojects\kestrel-core\lib\agent\kestrel-agent.dll`
- `build\subprojects\kestrel-core\src\kestrel-helper.exe`
- `build\subprojects\kestrel-python\kestrel\` (`import kestrel`)
- `build\subprojects\kestrel-tools\agents\*\*_agent.js`

More detail in [`docs/building.md`](docs/building.md).

## Repository layout

```
meson.build, meson.options   top-level build definition (Windows/monorepo)
releng/                      build infrastructure (toolchain, deps, versioning)
subprojects/
  kestrel-resin/             instrumentation core + QuickJS runtime (the "Resin" engine)
  kestrel-core/              agent, helper, injector, sessions, pipes, compiler backend
  kestrel-python/            Python bindings (`import kestrel`)
  kestrel-tools/             CLI tools + stealth/silenthook.js
  kestrel-node, -qml, -swift, -net, -go   other language bindings
  efni, idun                 supporting libraries
tools/ensure-submodules.py   helper to materialise optional subprojects
docs/                        hardening notes, build guide, stealth-hook docs
.github/                     CI, issue/PR templates, dependabot, CODEOWNERS
```

## Documentation

| Document | What it covers |
|---|---|
| [`docs/hardening.md`](docs/hardening.md) | every rename + hardening measure and the detection coverage map |
| [`docs/stealth-hooks.md`](docs/stealth-hooks.md) | `PtrHook` API, examples, migrating from `Interceptor.attach` |
| [`docs/building.md`](docs/building.md) | toolchain setup, configure/make, troubleshooting |
| [`docs/architecture.md`](docs/architecture.md) | component overview and data flow |

## Testing

```bat
python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_make import test; test()" .
```

CI runs a clean Windows x64 configure + build + smoke test on every push and pull request
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Versioning & releases

Kestrel tracks semantic versioning (`MAJOR.MINOR.PATCH`, currently **17.32.3**).
Releases are cut from `v*` tags; `.github/workflows/release.yml` builds the x64 Windows
artifacts and publishes them with the GitHub release. See [`CHANGELOG.md`](CHANGELOG.md).

## Contributing

Pull requests are welcome — read [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) first. Bug reports and feature ideas go through the
[issue templates](.github/ISSUE_TEMPLATE).

## Security

Please report vulnerabilities privately — see [`SECURITY.md`](SECURITY.md).

## Credits & license

Kestrel is a derivative work of the **Frida** dynamic instrumentation toolkit by Ole André Vadla
Ravnås and contributors, used under the **wxWindows Library Licence 3.1** (LGPL-2.1-or-later
terms). See [`COPYING`](COPYING). All original copyright notices are preserved.

Kestrel-specific hardening, rebranding and tooling: **GhostShell Org** contributors.
