#!/bin/sh

arch=x86_64

kestrel_tests=$(dirname "$0")
cd "$kestrel_tests/../../build/tmp_thin-linux-$arch/kestrel-core" || exit 1
. ../../kestrel_thin-env-linux-x86_64.rc
ninja || exit 1
tests/kestrel-tests "$@"
