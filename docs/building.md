# Building Kestrel (Windows x64)

## Requirements

- Windows 10/11 x64
- Visual Studio 2022 **Build Tools** with the *Desktop development with C++* workload
  (MSVC v143 toolset + Windows 10/11 SDK). Full Visual Studio also works.
- Python 3.10+ (3.12 tested)
- Node.js ≥ 18 (22 tested) with npm
- Git
- Network access for the first configure (downloads the pinned toolchain + dependency bundle)

## Configure

From the repository root:

```bat
configure.bat
```

or explicitly:

```bat
python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_configure import main; main()" .
```

This creates `build/` and prints a summary. Options:

```bat
configure.bat --disable-kestrel-tools      :: skip CLI tools (and their npm agents)
configure.bat --disable-kestrel-python     :: skip Python bindings
configure.bat --enable-symbols             :: debug symbols
```

## Compile

```bat
make.bat
```

or:

```bat
python -c "import sys; sys.path.insert(0, sys.argv[1]); from releng.meson_make import main; main()" . .\build
```

## Outputs

| Path | What |
|---|---|
| `build\subprojects\kestrel-core\lib\agent\kestrel-agent.dll` | x64 agent (embeds Resin + QuickJS) |
| `build\subprojects\kestrel-core\compat\kestrel-agent.dll` | x86 agent (arch-support bundle) |
| `build\subprojects\kestrel-core\src\kestrel-helper.exe` | x64 injector helper |
| `build\subprojects\kestrel-python\kestrel\_kestrel.pyd` | Python extension (`import kestrel`) |
| `build\subprojects\kestrel-tools\agents\*\*_agent.js` | compiled JS agents for the CLI tools |
| `build\subprojects\kestrel-tools\scripts\kestrel-*` | generated CLI launchers |

To use the Python bindings without installing:

```bat
set PYTHONPATH=%CD%\build\subprojects\kestrel-python
python -c "import kestrel; print(kestrel.__version__)"
```

## Notes & troubleshooting

- **V8 is disabled** (`v8=disabled` in the root `meson.build`); QuickJS is the script runtime.
  V8 can be re-enabled if your SDK ships a `libv8` matching your MSVC toolset.
- **`Visual Studio is not installed`** — `releng/winenv.py` runs `vswhere -products *` so
  Build Tools installations are found. Update to the latest `releng` if you see this.
- **npm 404 on `@types/…` / `frida-compile`** — npm package names are upstream registry names
  and must not be rebranded (they are build-time only). See `package.json` / `package-lock.json`.
- **`frida_binding.node` missing while compiling JS agents** — `frida-compile` needs the native
  binding from the `frida` npm package. Install `prebuild-install` globally
  (`npm install -g prebuild-install`) so `npm install` fetches the prebuilt binary, or run
  `npx prebuild-install` inside each `node_modules\frida`.
- **Dependency bundle** — `releng/deps.py` pulls the pinned `toolchain` and `SDK` bundles
  (QuickJS, GLib, OpenSSL, …). To rebuild a dependency from source:
  `python -c "... from releng import deps; deps.main()" build --bundle sdk --rebuild glib,openssl --base <version> -v`.
- **Clean build** — delete `build\` and re-run `configure.bat`.
