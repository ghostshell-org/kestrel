# Resin

Cross-platform instrumentation and introspection library written in C.

This library is consumed by [kestrel-core][] through its JavaScript bindings,
[ResinJS][].

Provides:

- Instrumentation core
  - Inline hooking: [Interceptor][]
  - Stealthy code tracing: [Stalker][]
  - Memory monitoring: [MemoryAccessMonitor][]

- Cross-platform introspection
  - Running threads and other [process][] state
  - Loaded modules, including their:
    - Imports
    - Exports
    - Symbols
  - [Memory][] scanning
  - [DebugSymbol][] lookups
  - [Backtracer][] implementations
  - [Kernel][] state (iOS only for now)

- Out-of-process dynamic linker for i/macOS: [Resin.Darwin.Mapper][]

- Code generation:
  - [X86Writer][]
  - [ArmWriter][]
  - [ThumbWriter][]
  - [Arm64Writer][]
  - [MipsWriter][]

- Code relocation:
  - [X86Relocator][]
  - [ArmRelocator][]
  - [ThumbRelocator][]
  - [Arm64Relocator][]
  - [MipsRelocator][]

- Helper libraries for developers needing highly granular:

  - [Heap][] allocation tracking and leak checking.
  - [Profiling][] with [worst-case inspector][] callback.

## Build Instructions

Builds can be configured with the `configure` script. `configure.bat` is
available for Windows users.

```bash
./configure --enable-resinpp --enable-resinjs --enable-tests
make
```

Run configure with `--help` to see all options.

## Testing

Tests are built with `make test` and run with `./build/tests/resin-tests`.
You can specify a test path with `-p` to run a specific test or group of
tests.

Test paths follow the pattern `/<Area>/<Module>/<test_name>` where the
area/module come from TESTENTRY macros in the fixture files (e.g.
`TESTENTRY_WITH_FIXTURE("Core/Interceptor", ...)`).

```bash
./build/tests/resin-tests
./build/tests/resin-tests -p /Core/Interceptor/attach_one
```

## Binaries

Download a devkit for statically linking into your own projects from the
Kestrel [releases][] page.


[kestrel-core]: https://github.com/frida/kestrel-core
[ResinJS]: https://github.com/frida/kestrel-resin/tree/master/bindings/resinjs
[Interceptor]: https://github.com/frida/kestrel-resin/blob/master/resin/resininterceptor.h
[Stalker]: https://github.com/frida/kestrel-resin/blob/master/resin/resinstalker.h
[MemoryAccessMonitor]: https://github.com/frida/kestrel-resin/blob/master/resin/resinmemoryaccessmonitor.h
[process]: https://github.com/frida/kestrel-resin/blob/master/resin/resinprocess.h
[Memory]: https://github.com/frida/kestrel-resin/blob/master/resin/resinmemory.h
[DebugSymbol]: https://github.com/frida/kestrel-resin/blob/master/resin/resinsymbolutil.h
[Backtracer]: https://github.com/frida/kestrel-resin/blob/master/resin/resinbacktracer.h
[Kernel]: https://github.com/frida/kestrel-resin/blob/master/resin/resinkernel.h
[Resin.Darwin.Mapper]: https://github.com/frida/kestrel-resin/blob/master/resin/backend-darwin/include/resin/resindarwinmapper.h
[X86Writer]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-x86/resinx86writer.h
[ArmWriter]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-arm/resinarmwriter.h
[ThumbWriter]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-arm/resinthumbwriter.h
[Arm64Writer]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-arm64/resinarm64writer.h
[MipsWriter]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-mips/resinmipswriter.h
[X86Relocator]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-x86/resinx86relocator.h
[ArmRelocator]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-arm/resinarmrelocator.h
[ThumbRelocator]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-arm/resinthumbrelocator.h
[Arm64Relocator]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-arm64/resinarm64relocator.h
[MipsRelocator]: https://github.com/frida/kestrel-resin/blob/master/resin/arch-mips/resinmipsrelocator.h
[Heap]: https://github.com/frida/kestrel-resin/tree/master/libs/resin/heap
[Profiling]: https://github.com/frida/kestrel-resin/tree/master/libs/resin/prof
[worst-case inspector]: https://github.com/frida/kestrel-resin/blob/7e4c5b547b035ae05d2f9e160652101bf741e6c3/libs/resin/prof/resinprofiler.h#L40-L42
[releases]: https://github.com/frida/kestrel/releases
