# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [17.32.3] — 2027-01-01

First public Kestrel release (fork of the Frida 17.32.3 codebase, fully rebranded and hardened
for Windows).

### Added

- Complete rebrand: `frida → kestrel`, `gum → resin`, `re.frida.* → com.kestrel.*` across
  sources, paths, symbols, exports, environment variables and messages.
- `PtrHook` — prologue-free IAT pointer hooks with optional EAT redirection
  (`subprojects/kestrel-tools/stealth/silenthook.js`).
- PEB loader-list unlink for the injected agent and gadget
  (`kestrel_agent_hide_from_loader`, `kestrel_gadget_hide_from_loader`).
- Build-time GLib patch removing `gmain` / `gdbus` / `pool-%d` thread names.
- Windows x64 build pipeline via `releng` (QuickJS runtime, V8 disabled).

### Changed

- All Kestrel-created threads are anonymous (`g_thread_new (NULL, …)` / `""`).
- Windows pipe names are 32 hex characters with no prefix.
- Default control/cluster ports moved from `27042` / `27052` to `47471` / `47481`.
- Temp directory/file names use hex-only names.
- `g_set_prgname` cleared so GLib thread-pool names carry no product tag.
- `vswhere` invocation in `releng` accepts Visual Studio Build Tools (`-products *`).

### Removed

- All `frida` / `gum` identifiers from runtime code and shipped binaries
  (prebuilt helper blobs scrubbed length-preservingly).

### Fixed

- Rebranded `releng` dependency tooling (upstream bundle URLs, npm/Go shim names,
  Vala compiler suffix check).
