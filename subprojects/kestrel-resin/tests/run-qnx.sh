#!/bin/bash

runner_tarball=$(mktemp "/tmp/resin-tests.XXXXXX")

function dispose {
  rm -f "$runner_tarball"
}
trap dispose EXIT

set -ex

make

cd build/tests
tar -cf "$runner_tarball" resin-tests data/
/opt/sabrelite/run.sh "$runner_tarball" /opt/kestrel/resin-tests
