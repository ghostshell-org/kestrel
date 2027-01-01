# Stealth hooks — prologue-free interposition

`Interceptor.attach()` rewrites the first bytes of the target function (an inline detour).
Anti-tamper code that compares an export's prologue against the on-disk image detects that
immediately. **`PtrHook`** (shipped in `subprojects/kestrel-tools/stealth/silenthook.js`) never
touches code bytes: it redirects the *pointers* that lead to the function.

## How it works

1. Resolves the export through the PE export directory, chasing forwarders
   (e.g. `kernel32!VirtualProtect → kernelbase!VirtualProtect`).
2. Walks the import directory of **every loaded module** and rewrites the IAT slots whose current
   value equals the target export address to point at a `NativeCallback` thunk.
3. The target function's own code stays **byte-identical** to the on-disk image — prologue
   comparisons, detour-opcode scans and `.text` hashes pass.
4. Optionally (`eat: true`) also patches the module's export-address-table slot so
   `GetProcAddress()` callers land on the thunk as well.

## API

```js
PtrHook.attach(moduleName, exportName, options) → hook
```

`options`:

| field | type | description |
|---|---|---|
| `ret` | string | NativeFunction return type (`'void'`, `'int'`, `'pointer'`, …) |
| `args` | string[] | NativeFunction argument types |
| `abi` | string? | optional ABI (`'stdcall'` for x86) |
| `onEnter(args)` | function? | called before the original; `args` is an array of values; return an array to replace them; `this` is shared with `onLeave` |
| `onLeave(retval)` | function? | called after the original; return the (possibly modified) return value |
| `eat` | bool? | also patch the EAT slot (default `false` — see caveat) |

Returned hook object: `{ moduleName, exportName, address, thunk, slots, detach() }`.

`PtrHook.rescan()` re-scans all IATs — call it after loading additional modules or after
delay-loaded imports are resolved. `PtrHook.hooks` lists active hooks.

## Example

```js
// Assume silenthook.js is loaded before this script.
const hooks = [];

hooks.push(PtrHook.attach('winhttp.dll', 'WinHttpOpen', {
  ret: 'pointer',
  args: ['pointer', 'uint32', 'pointer', 'pointer', 'uint32'],
  onEnter(args) {
    // args[3] = pointer to WINHTTP_ACCESS_TYPE etc.
    this.startTime = Date.now();
  },
  onLeave(retval) {
    log(`WinHttpOpen → ${retval} (${Date.now() - this.startTime} ms)`);
    return retval;
  }
}));

hooks.push(PtrHook.attach('ws2_32.dll', 'connect', {
  ret: 'int',
  args: ['uint32', 'pointer', 'int'],
  onEnter(args) { /* inspect sockaddr */ }
}));

hooks.push(PtrHook.attach('bcrypt.dll', 'BCryptGenRandom', {
  ret: 'int',
  args: ['pointer', 'pointer', 'uint32', 'uint32'],
}));
```

## Migrating from `Interceptor.attach`

| Interceptor.attach | PtrHook.attach |
|---|---|
| `Interceptor.attach(Module.getExportByName('winhttp.dll', 'WinHttpOpen'), { onEnter(args){ args[1] = value; }, onLeave(rv){ ... } })` | `PtrHook.attach('winhttp.dll', 'WinHttpOpen', { ret, args, onEnter(args){ return [args[0], value, ...]; }, onLeave(rv){ ... } })` |

Key differences:

- You must give the real **signature** (`ret`, `args`) — `PtrHook` calls the original through a
  `NativeFunction`.
- `args` is a snapshot array; replacing values means **returning a new array** from `onEnter`.
- The hook only intercepts calls that go through an IAT slot (the normal case for imported
  exports) — or `GetProcAddress` too when `eat: true`.

## Caveat for `eat: true`

If an integrity checker *locates* the function via `GetProcAddress` and then hashes the bytes at
that address, an EAT patch makes it hash the thunk instead of the image and the mismatch is
detected. Keep `eat` off (default) unless you know the checker reads the bytes from the module's
base + export RVA.

## What `PtrHook` does **not** defeat

- An **IAT integrity check** that verifies every import pointer lies within the module that owns
  the export (the thunk is in agent memory, not the module). Workaround: combine with in-module
  staging or limit to checks that hash code bytes.
- Kernel/ETW image-load notifications that fire before the PEB unlink.
- Unbacked executable memory scans of the agent's thunks themselves.

See [hardening.md](hardening.md) for the complete coverage map.
