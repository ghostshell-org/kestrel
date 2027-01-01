## Getting the SDK and the devkit

The agent is built against the bare soft-float SDK, which carries picolibc and the
compiler runtime, and against a ResinJS devkit built for the same machine. Which machine
is the target's, listed under Targets below; this walks through the XNU one. The SDK
is published prebuilt, and the devkit is built from kestrel-resin:

    machine=none-arm64-softfloat_pic

    sdk=~/sdk-$machine
    releng/deps.py sync sdk $machine $sdk

    resin=~/src/kestrel-resin
    mkdir -p $resin/build/$machine
    (cd $resin/build/$machine \
        && CC=clang CXX=clang++ ../../configure --host=$machine --enable-resinjs \
            --with-devkits=resinjs --with-devkit-symbol-scope=original \
        && make)

## Building

    export RESINJS_DEVKIT_DIR=$resin/build/$machine/bindings/resinjs/devkit
    export CC="clang -I$sdk/include -I$sdk/include/glib-2.0 -I$sdk/lib/glib-2.0/include \
        -I$sdk/include/capstone -I$sdk/include/json-glib-1.0"
    export RUSTFLAGS="-L native=$sdk/lib"

    RUSTC_BOOTSTRAP=1 cargo build --release --features xnu \
        --target ./aarch64-unknown-none-pic.json -Z json-target-spec \
        --target-dir target-xnu -Z build-std=core,alloc,compiler_builtins

Every flavor names its target by path, as Rust has no built-in one for a
position-independent bare-metal image. The others differ only in feature, machine
and target spec, listed under Targets below.

## Targets

The agent supports four kernels. One of them has to be picked; none is a default,
since none follows from the host you build on:

- `xnu` — a freestanding ELF executable that the Barebone backend
  injects into a running kernel from the outside, over a remote stub.
- `win9x` — the same, for a 32-bit Windows 9x guest.
- `winnt` — the same, for a Windows NT guest, either word size, on x86 or arm64.
- `linux` — a static library that becomes a kernel module, loaded from the
  inside. See `linux/README.md`.

Each flavor has an SDK and a devkit of its own, since the addressing differs: an
image the host places goes in position-independent, a Linux module is absolute,
and NT's 64-bit half is called in the Microsoft ABI.

| Flavor  | Machine                           | Rust target                      |
|---------|-----------------------------------|----------------------------------|
| `xnu`   | `none-arm64-softfloat_pic`        | `aarch64-unknown-none-pic.json`  |
| `win9x` | `none-x86-softfloat_pic`          | `i686-unknown-none-pic.json`     |
| `winnt` | `none-x86-softfloat_pic`          | `i686-unknown-none-pic.json`     |
| `winnt` | `none-x86_64-softfloat_pic_msabi` | `x86_64-unknown-none-pic.json`   |
| `winnt` | `none-arm64-softfloat_pic`        | `aarch64-unknown-none-pic.json`  |
| `linux` | `none-<arch>-softfloat_nopic`     | see `linux/README.md`            |

Everything above the `kernel` module is shared; each backend supplies the same
set of primitives (logging, allocation, threads, waiting, time, symbols) plus its
half of Resin's platform backend (`resin_xnu.rs` / `resin_windows.rs` / `resin_linux.rs`).

## Development loop

    export KESTREL_BAREBONE_CONFIG=$PWD/etc/xnu.json
    RUSTC_BOOTSTRAP=1 cargo build --release --features xnu \
            --target ./aarch64-unknown-none-pic.json -Z json-target-spec \
            --target-dir target-xnu -Z build-std=core,alloc,compiler_builtins \
        && make -C ~/src/kestrel-python \
        && killall -9 qemu-system-aarch64 && sleep 2 \
        && kestrel -D barebone -p 0

## Speeding up loop

    ./configure \
        -- \
        -Dkestrel-core:compat=disabled \
        -Dkestrel-core:local_backend=disabled \
        -Dkestrel-core:simmy_backend=disabled \
        -Dkestrel-core:fruity_backend=disabled \
        -Dkestrel-core:droidy_backend=disabled \
        -Dkestrel-core:socket_backend=disabled \
        -Dkestrel-core:compiler_backend=disabled \
        -Dkestrel-core:gadget=disabled \
        -Dkestrel-core:server=disabled \
        -Dkestrel-core:portal=disabled \
        -Dkestrel-core:inject=disabled \
        -Dkestrel-core:tests=enabled
