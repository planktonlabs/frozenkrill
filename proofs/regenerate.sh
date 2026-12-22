#!/bin/sh
set -eu
cd "$(dirname "$0")"
lake build
.lake/build/bin/frozenkrill_oracle > ../frozenkrill-core/tests/data/guard.json
