# kestrel-core

Kestrel core library.

- Lets you inject your own JavaScript instrumentation code
  into other processes, optionally with your own [C code][]
  for performance-sensitive bits.
- Acts as a logistics layer that packages up [ResinJS][] into
  a shared library.
- Provides a two-way communication channel for talking to
  your scripts, if needed, and later unload them.
- Also lets you enumerate installed apps, running processes,
  and connected devices.
- Written in [Vala][], with OS-specific glue code in
  C/Objective-C/asm.

## Binaries

Typically used through one of the available language bindings:

- [Python][]
- [Node.js][]
- [.NET][]
- [Swift][]
- [Qml][]

E.g.:

```console
$ pip install kestrel-tools # CLI tools
$ pip install kestrel # Python bindings
$ npm install kestrel # Node.js bindings
```

Or, for static linking into your own project written in a
C-compatible language, download a devkit from the Kestrel
[releases][] page.

## Distro Packaging

For building a shared library suitable for distro packaging:

```console
$ ./configure --enable-shared --without-prebuilds=sdk && make
```

This builds `libkestrel-core-1.0.so` against system dependencies,
while `kestrel-agent.so` is built using Kestrel's SDK (with its GLib
fork, needed for the agent's inject/unload lifecycle).

Prerequisites on Fedora:

```console
$ sudo dnf install libgee-devel json-glib-devel \
      libsoup3-devel libunwind-devel libdwarf-devel \
      libnice-devel ngtcp2-crypto-ossl-devel
```

Prerequisites on Ubuntu:

```console
$ sudo apt install libgee-0.8-dev libjson-glib-dev \
      libsoup-3.0-dev libunwind-dev libdwarf-dev \
      libnice-dev libngtcp2-crypto-ossl-dev
```

Prerequisites on macOS:

```console
$ brew install libgee json-glib libsoup libnice capstone
```

## Internals

For a higher level view of the internals, check out the [architecture diagram][]
and its links to the different parts of the codebase.


[C code]: https://kestrel.re/docs/javascript-api/#cmodule
[Vala]: https://wiki.gnome.org/Projects/Vala
[ResinJS]: https://github.com/frida/kestrel-resin
[Python]: https://github.com/frida/kestrel-python
[Node.js]: https://github.com/frida/kestrel-node
[.NET]: https://github.com/frida/kestrel-clr
[Swift]: https://github.com/frida/kestrel-swift
[Qml]: https://github.com/frida/kestrel-qml
[releases]: https://github.com/frida/kestrel/releases
[architecture diagram]: https://kestrel.re/docs/hacking/
