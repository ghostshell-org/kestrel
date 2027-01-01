# Kestrel — rebranded & hardened Frida fork

Base: `frida/frida` @ `ee09527f38dffd8ebcd534fdda168135030f84f2` (2026-12-23, v17.32.3),
all submodules (`frida-gum`, `frida-core`, `frida-python`, `frida-node`,
`frida-tools`, `frida-qml`, `frida-swift`, `frida-net`, `frida-go`, `releng`,
`efni`, `idun`, nested `frida-bindgen` / `releng/meson` / `releng/tomlkit`).

## Naming

| old | new |
|-----|-----|
| `frida`, `Frida` | `kestrel`, `Kestrel` |
| `gum`, `Gum` | `resin`, `Resin` |
| `re.frida.*` | `com.kestrel.*` |

Everything — file names, directory names, identifiers, exported symbols,
version strings, protocol tags, env vars, paths, messages — went through this
mapping (2 438 text files / 146 534 substitutions, 880 paths renamed; plus
length-preserving scrubbing of 186 checked-in binary blobs for the old token).
`argument` is deliberately excluded from the `gum` rule.

Resulting artifacts: `kestrel-server`, `kestrel-inject`, `kestrel-portal`,
`kestrel-gadget`, `kestrel-helper-*`, `kestrel-agent-*`, `kestrel-agent.dll`,
`kestrel-agent-64.so`, `kestrel-python` (`import kestrel`), `kestrel-tools`
(`kestrel`, `kestrel-ps`, `kestrel-trace`, …), `kestrel-node`, `kestrel-qml`,
`kestrel-swift`, `kestrel-go`, `kestrel-net`. RPC tag `kestrel:rpc`, D-Bus
names `com.kestrel.*`, mDNS/abstract sockets `/kestrel-*`, temp files
`kestrel-*`.

## Hardening vs. the anti-Frida checklist

### 1. module / DLL names — renamed + hidden from enumeration

* everything renamed as above;
* **PEB loader-list unlink**: `kestrel_agent_hide_from_loader` in
  `kestrel-core/lib/agent/agent-glue.c` (called from `agent.vala` right after
  the agent detects its own range) and `kestrel_gadget_hide_from_loader` in
  `lib/gadget/gadget-glue.c` (right after `kestrel_gadget_load`).
  Both unlink the image from `InLoadOrder` / `InMemoryOrder` /
  `InInitializationOrder` lists, so Toolhelp / `EnumProcessModules` / PEB walks
  no longer list `kestrel-agent*.dll` / `kestrel-gadget*.dll` at all.

### 2. thread names — gone (anonymous)

* `resin-js-loop` -> `g_thread_new (NULL, …)` (`bindings/resinjs/resinscriptscheduler.c`)
* `resin-exception-server` -> `g_thread_new (NULL, …)` (`resin/backend-posix/resinexceptor-posix.c`)
* `kestrel-eternal-agent`, `kestrel-agent-emulated`, `kestrel-gadget`,
  `kestrel-gadget-tcp-*`, `kestrel-gadget-unix`, `kestrel-server-main-loop`,
  `kestrel-helper-main-loop`, `kestrel-helper-factory`, `kestrel-agent-container`,
  `kestrel-main-loop`, `kestrel-android-helper`, `kestrel-app-launch`,
  `kestrel-reclaim` -> `NULL` / `""`
* `g_set_prgname ("kestrel")` -> `g_set_prgname ("")`
* bundled GLib: `releng/deps.py::_stealth_patch_glib` rewrites, before glib
  is compiled, `gmain` -> NULL, `gdbus` -> NULL and thread-pool names
  `pool-%d` -> `worker-%d`.
  (Applies whenever releng builds the glib dependency from source.)

### 3. strings / signatures / named pipe

* no `frida` / `gum` identifier left in source; checked-in helper blobs
  (`helper.dex`, `zymbiote.elf`, `spawn-gater.elf`, `syscall-tracer.elf`,
  `activity-sampler.elf`, test labrats, `.pyc`) scrubbed in place
  (length-preserving `frida`->`resin`, `Frida`->`Resin`, `FRIDA`->`RESIN`);
* Windows pipe names: `\\.\pipe\kestrel-<32hex>` -> `\\.\pipe\<32hex>` (no
  product prefix left, `kestrel-core/lib/pipe/pipe-windows.c`);
* default control/cluster ports moved: `27042` -> `47471`, `27052` -> `47481`
  (`kestrel-core/lib/base/socket.vala`, examples and tests follow);
* protocol identifiers follow the rebrand (`kestrel:rpc`, `Kestrel/<ver>`
  User-Agent, cert O=Kestrel, `kestrel_agent_main`, `kestrel_*` error quarks).

### 4. hooked prologues — pointer hooks, zero code-byte writes

`subprojects/kestrel-tools/stealth/silenthook.js` — `PtrHook.attach()`:

* resolves the export (PE export directory + forwarder chasing, e.g.
  `kernel32!VirtualProtect` -> `kernelbase!VirtualProtect`);
* walks every loaded module's import directory and rewrites the IAT slots that
  point at the target to a `NativeCallback` thunk — the target function's
  prologue stays byte-identical to the on-disk image, so any
  compare-with-disk / hash check on `ntdll!NtProtectVirtualMemory`,
  `kernel32!VirtualProtect`, `WinHttp*`, `BCrypt*`, `ws2_32!connect/send`,
  `MessageBox*`, `RtlAddFunctionTable`, … passes;
* `onEnter(args)` / `onLeave(retval)` semantics like Interceptor listeners
  (args array may be replaced; return value may be replaced);
* `PtrHook.rescan()` after loading more modules (or delay-loaded imports);
* `eat: true` optionally also patches the export-address-table slot (makes
  `GetProcAddress` callers hit the thunk; off by default because an integrity
  check that *locates* the function through `GetProcAddress` would then hash
  the thunk instead of the image).

```js
const h = PtrHook.attach('winhttp.dll', 'WinHttpOpen', {
  ret: 'pointer',
  args: ['pointer', 'uint32', 'pointer', 'pointer', 'uint32'],
  onEnter(args) { /* inspect / rewrite args */ },
  onLeave(rv) { return rv; }
});
```

Migration: replace `Interceptor.attach(Module.getExportByName(mod, name), …)`
with `PtrHook.attach(mod, name, {ret, args, onEnter, onLeave})` for every export
the anti-crack validates. `Interceptor.attach` (inline) remains available for
functions that are not integrity-checked.

### 5. enumeration / timing / instrumentation callbacks

* module enumeration: PEB unlink (above) — agent/gadget invisible to
  Toolhelp/PSAPI/PEB walks;
* thread enumeration: all Kestrel-created threads are unnamed; thread *count*
  cloaking for `/proc`-based listings already existed (unchanged);
* timing: pointer hooks add only a native trampoline per call (no Stalker
  recompilation, no code page patching/ICache flushes in target modules);
* instrumentation-callback style checks (TEB/KPROCESS InstrumentationCallback,
  ETW TI, DbgUi…): Kestrel does not install any of these — nothing to see,
  unless the anti-crack itself inspects `ProcessInstrumentationCallback`, which
  would have to be handled per-target.

## Build notes

* the rebrand touched build-infra URLs too; they were restored to the real
  upstream endpoints so the dependency toolchain/bundles can be fetched:
  `github.com/frida-forks/*`, `github.com/frida/*`, `https://build.frida.re/deps/…`
  (`releng/deps.py::BUNDLE_URL`, `OWN_ORGANIZATIONS`, `deps.toml`, `*.wrap`,
  `.gitmodules`). These never end up in runtime binaries.
* configure: `python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_configure import main; main()" .`
  then `make.bat` / `meson compile -C build` — see [building.md](building.md).
* `releng/winenv.py`: `vswhere` gets `-products *` so VS Build Tools
  installations are found too (upstream only matched full VS editions).
* V8 is disabled (`v8=disabled` in the root `meson.build`); QuickJS is the
  script runtime.

## Windows detection-surface coverage map

| check | Kestrel status |
|---|---|
| process names (frida-server/helper/inject) | renamed kestrel-* |
| module enum (agent/gadget dll names) | renamed + PEB unlink (agent & gadget) |
| named pipe \pipe\frida-* | `\\.\pipe\<32hex>` (no prefix) |
| temp files (%TEMP%\frida-*) | %TEMP%\<32hex>\kestrel-agent.dll (temp dir now hex-only) |
| thread names (gum-js-loop, gmain, gdbus, pool-frida) | all anonymous; glib patch in releng deps build |
| strings in memory ("frida", "gum", ...) | token rebrand, 0 leftovers in text, blobs scrubbed |
| byte/YARA sigs of known frida binaries | rebuilt fork, new hashes |
| prologue compare of hooked exports | silenthook.js IAT pointer hooks (no code write) |
| detour opcode scan (E9/FF25/CC) | no code write |
| whole .text hash of ntdll/kernel32/winhttp | untouched |
| ntdll syscall stub checks | untouched |
| IAT integrity (pointer in module range) | residual (IAT entry points at thunk) |
| EAT / GetProcAddress checks | EAT patch off by default |
| Debug registers / hardware BPs | untouched |
| anti-debug toolkit (PEB flags, NtQueryInfoProcess) | unaffected |
| InstrumentationCallback / DbgUi / VEH tamper | untouched |
| ports 27042/27052 | moved to 47471/47481 |
| env FRIDA_* | renamed KESTREL_* |
| loader notifications / ETW image-load | residual (fires before unlink) |
| hidden-module VAD cross-check | residual |
| unbacked executable memory scans | residual (Frida code thunks) |
| thread start addr outside modules | residual |
| rdtsc/QPC timing around hooked calls | warm up hooks; JS callback cost |
| temp-dir scan during session | residual (file stays while loaded) |
