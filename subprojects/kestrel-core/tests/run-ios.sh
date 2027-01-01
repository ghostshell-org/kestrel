#!/bin/sh

arch=arm64e

remote_host=iphone
remote_prefix=/usr/local/opt/kestrel-tests-$arch

core_tests=$(cd $(dirname "$0") && pwd)

make -C .. build/.core-ios-stamp-kestrel-ios-$arch

cd "$core_tests/../../build/tmp-ios-$arch/kestrel-core" || exit 1

. ../../kestrel-env-macos-x86_64.rc
ninja || exit 1

cd tests

ssh "$remote_host" "mkdir -p '$remote_prefix'"
rsync -rLz \
  kestrel-tests \
  labrats \
  ../lib/agent/kestrel-agent.dylib \
  ../../../kestrel-ios-arm64e/lib/kestrel-gadget.dylib \
  "$core_tests/test-gadget-standalone.js" \
  "$remote_host:$remote_prefix/" || exit 1

ssh "$remote_host" "$remote_prefix/kestrel-tests" "$@"
