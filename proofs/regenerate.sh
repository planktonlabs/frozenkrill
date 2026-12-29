#!/bin/sh
set -eu
cd "$(dirname "$0")"
lake build
# Through other files, so that a failure leaves the fixtures as they are.
.lake/build/bin/frozenkrill_oracle > .lake/guard.json
.lake/build/bin/frozenkrill_oracle v2 > .lake/v2.json
# Recompute the verdicts of the fuzzer's regression cases.
.lake/build/bin/frozenkrill_oracle replay < ../frozenkrill-core/tests/data/fuzz.jsonl > .lake/fuzz.jsonl
mv .lake/guard.json .lake/v2.json .lake/fuzz.jsonl ../frozenkrill-core/tests/data/
