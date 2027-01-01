# Contributing to Kestrel

Thanks for taking the time to contribute! :sparkles:

## Code of conduct

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## How can I contribute?

- **Reporting bugs** — open a [bug report](.github/ISSUE_TEMPLATE/bug_report.yml) with the
  template fully filled in (Windows version, Python version, exact repro, logs).
- **Proposing features** — open a [feature request](.github/ISSUE_TEMPLATE/feature_request.yml)
  describing the problem before the solution.
- **Sending pull requests** — small, focused, tested. Use the
  [PR template](.github/PULL_REQUEST_TEMPLATE.md).

## Development workflow

1. Fork / branch from `main`: `git checkout -b feat/short-description`.
2. Build locally (see [docs/building.md](docs/building.md)):

   ```bat
   make.bat
   ```

3. Run the test suite before pushing:

   ```bat
   python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_make import test; test()" .
   ```

4. Commit with a clear message:

   - `feat:` new capability
   - `fix:` bug fix
   - `docs:` documentation only
   - `refactor:` no behaviour change
   - `build:` build system / dependency changes
   - `test:` test coverage

5. Open the pull request against `main` and describe **what** and **why**.

## Code style

- **C** — follow the surrounding file style (GNU-style spacing in `kestrel-resin`, 2-space
  indentation in `kestrel-resin`, 4-space in `kestrel-core/compat`). No tabs/spaces mixing.
- **Vala** — tabs for indentation, `snake_case` functions, `CamelCase` types.
- **Python** — 4 spaces, `snake_case`, type hints where practical.
- **TypeScript/JavaScript** — 2 spaces, `camelCase`, single quotes in agents.
- **Meson** — 2 spaces, sorted arguments.
- Keep comments meaningful (explain *why*, not *what*).
- Never commit build artifacts (`build/`, `deps/`, `node_modules/`, `*.pdb`).

## Hardened-code rules

This fork's whole point is stealth. Any change must respect these invariants:

1. No new `frida` / `gum` identifiers, strings, symbol names or paths in runtime code.
2. New threads must be created **unnamed** (`NULL` / `""`).
3. New IPC pipes / sockets / temp files must not carry a product prefix.
4. Do not patch function prologues where a pointer redirect works — use `PtrHook`
   (`subprojects/kestrel-tools/stealth/silenthook.js`) or the underlying pointer-redirection path.
5. Document any new visibility in [docs/hardening.md](docs/hardening.md).

## Licence

By contributing you agree your contributions are licensed under the repository licence
([`COPYING`](COPYING), wxWindows Library Licence 3.1).
