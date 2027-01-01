#!/bin/sh

arch=x86_64

kestrel_tests=$(dirname "$0")
cd "$kestrel_tests/../../build/tmp-macos-$arch/kestrel-core" || exit 1
. ../../kestrel-env-macos-x86_64.rc
ninja || exit 1
tests/kestrel-tests "$@"
