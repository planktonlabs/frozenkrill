#!/bin/sh
set -eu
cd "$(dirname "$0")"
lake build
.lake/build/bin/frozenkrill_oracle > ../frozenkrill-core/tests/data/guard.json
.lake/build/bin/frozenkrill_oracle v2 > ../frozenkrill-core/tests/data/v2.json
# Recompute the verdicts of the fuzzer's regression cases.
.lake/build/bin/frozenkrill_oracle replay < ../frozenkrill-core/tests/data/fuzz.jsonl > .lake/fuzz.jsonl
mv .lake/fuzz.jsonl ../frozenkrill-core/tests/data/fuzz.jsonl
