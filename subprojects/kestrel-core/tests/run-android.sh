#!/bin/sh

remote_prefix=/data/local/tmp/kestrel-core-tests

set -e

core_tests=$(dirname "$0")
cd "$core_tests/../"
make
cd build/tests
adb shell "mkdir -p $remote_prefix"
adb push kestrel-tests labrats ../lib/agent/kestrel-agent.so $remote_prefix
adb shell "su -c '$remote_prefix/kestrel-tests $@'"
