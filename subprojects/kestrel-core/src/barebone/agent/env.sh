export KESTREL_BAREBONE_CONFIG=$PWD/etc/xnu.json
export PYTHONPATH=$HOME/src/kestrel-python

sdk=$HOME/src/kestrel-core/deps/sdk-none-arm64-softfloat_pic
export CC="clang --target=aarch64-none-elf -ffixed-x18 -I$sdk/include -I$sdk/include/glib-2.0 -I$sdk/lib/glib-2.0/include \
    -I$sdk/include/capstone -I$sdk/include/json-glib-1.0"
export RUSTFLAGS="-L native=$sdk/lib"
export RESINJS_DEVKIT_DIR=$HOME/src/kestrel-resin/build/none-arm64-softfloat_pic/bindings/resinjs/devkit
