# Signing proofs

The [Lean package](../proofs/) checks five properties of the signing rules. The
Rust wallet and its release builds have no dependency on these tools.

- A successful guard has outputs, equally many inputs and input maps, distinct
  outpoints, and only omitted, DEFAULT or ALL sighashes. Every spent output
  exists in a full previous transaction with the matching ID. Supplied witness
  data and script commitments agree. Verified inputs cover outputs plus the
  exact fee within the unsigned 64-bit limit. Admission does not promise a signature.
- Signing admits exactly what the guard admits when every input that requests
  DEFAULT (0x00) spends a Taproot output (`psbt_signing_rule_exact`).
- A change index implies a matching derived script, even with arbitrary hints.
  The search uses 100 scanned indexes and up to 15 hints per output. This only
  says the search returns an index whose script matched.
- Recording supplied signatures in decoded v2 maps preserves the
  reconstructed transaction (including locktime) and opaque pairs. It clears
  bits 0 and 1 of existing modifiable flags and preserves the other bits.
- With the same opened singlesig wallet, PSBT and decoy choice, changing the
  optional real passphrase cannot affect the result of the signing function.
  This holds by the model's definition, which copies how both singlesig
  signing commands pick the wallet.

These are proofs about Lean definitions. Tests and the fuzzer below tie the
guard, the signing rule and the v2 update to the Rust code; the change and
duress models were checked by reading the code. IDs, commitments and successful
derivation are inputs. The proofs exclude cryptography, wire parsing, prompts,
side channels and memory erasure. They do not establish that the real
passphrase was never entered. See [duress](duress.md).

## Reproduce

From the repository root with Lean 4.35.0 and Rust available, run

```sh
(cd proofs && lake build)
proofs/regenerate.sh
git diff --exit-code -- frozenkrill-core/tests/data
cargo test --locked --release -p frozenkrill-core --test psbt_review
```

The default build audits axiom dependencies. The oracle writes deterministic
JSON fixtures. Rust compares guard acceptance and fee in v0 and v2, with
short map lists checked in memory. Two of the 16 v2 cases must be rejected; the
others are signed with a test key and checked after serialization for the
transaction, flags, sample unknown fields and the number of partial
signatures. Cargo reads the checked-in fixtures without invoking Lean.

## Randomized oracle fuzzing

`oracle_fuzz` in [the review tests](../frozenkrill-core/tests/psbt_review/fuzz.rs)
generates signing requests from a seed: 1 to 8 inputs and 0 to 8 outputs;
missing, mismatched and shared previous transactions; wrong txids and vouts;
duplicate outpoints; witness UTXOs that disagree in amount or script; native,
nested and implicit P2WSH, nested P2WPKH and P2SH wrappers with wrong scripts;
Taproot and other spent outputs; absent, DEFAULT, ALL, NONE, SINGLE,
ANYONECANPAY and arbitrary sighash values; amounts at zero and near the signed
and unsigned 64-bit limits; required height and time locktimes, valid or not;
fallback locktimes and modifiable flags. A long-running
`frozenkrill_oracle fuzz` decides each case: the review fee
(`ensure_sighash_all` and `verified_fee`), the signing fee
(`validate_for_signing`), the v2 locktime and the flags after signing. Rust
checks each case in memory, as PSBT v0 and as v2, then signs with a test wallet
and expects one signature per wallet input exactly when signing is allowed.

```sh
(cd proofs && lake build)
FROZENKRILL_ORACLE=$PWD/proofs/.lake/build/bin/frozenkrill_oracle \
FROZENKRILL_FUZZ_SECONDS=300 \
cargo test --locked --release -p frozenkrill-core --test psbt_review -- --ignored oracle_fuzz --nocapture
```

`FROZENKRILL_FUZZ_SEED` and `FROZENKRILL_FUZZ_CASES` fix the run. A
disagreement prints the case seed, which reruns it alone, and a shrunk JSON
case with its verdict. Shrunk cases go in
[`fuzz.jsonl`](../frozenkrill-core/tests/data/fuzz.jsonl), which plain
`cargo test` replays and `proofs/regenerate.sh` re-decides. A
[separate workflow](../.github/workflows/oracle-fuzz.yml), not a required
check, builds the proofs and fuzzes for five minutes on each pull request and
daily.

On one machine the fuzzer checks about 4,000 cases a second; 2,415,419 cases
in 600 seconds found no disagreement. Each of 24 deliberate faults was found
within 1,100 cases: removing any one of the 15 checks of the guard and
signing rule, and nine changed rules (ANYONECANPAY masked, the nested witness
program or implicit nesting, Taproot detection, DEFAULT refused in review,
duplicates by txid, the v2 locktime choice, the time threshold and the flag
update). The replayed cases alone catch every one of them.

The generator only writes well-formed maps, so map framing is left to Kani.
It does not cover signing with multisig wallets, Taproot keys, existing
signatures, or global extended keys.

## Bounded Rust checks

The guard and the v2 map reader decide in a
[pure module](../frozenkrill-core/src/psbt/policy.rs) without errors, text,
allocation or hashing: callers compute transaction IDs, script commitments
and output lookups and map refusals to messages. With Kani 0.68.0 on x86-64
Linux, run

```sh
CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu cargo kani -p frozenkrill-core -Z stubbing
```

The [harnesses](../frozenkrill-core/src/psbt/policy/checks.rs) use `u8` tokens
for IDs and scripts, like the Lean model. Each verified within 16 GiB, at most
12 GB, in the solver time shown:

| Harness | Bound | Time |
| --- | --- | --- |
| `compact_size_is_the_minimal_encoding` | every prefix of 9 bytes | 2 s |
| `read_item_frames` | every input of up to 8 bytes | 4 s |
| `read_map_round_trips` | every input of up to 8 bytes (two pairs) | 411 s |
| `read_map_reads_encoded_pairs` | 2 pairs, keys of 1 to 3 bytes, values of 0 or 1 | 86 s |
| `fee_matches_the_model` | 4 inputs, 4 outputs, all amounts | 178 s |
| `signing_refuses_default_off_taproot` | 4 inputs, 4 outputs, all amounts | 219 s |
| `sighash_types_that_commit` | 4 input maps, all values | 2 s |
| [`record_flags`](../frozenkrill-core/src/psbt/v2/checks.rs) | every flag byte | 34 s |

They check that CompactSize decoding is exactly the minimal encoding; that an
item takes its stated length or nothing; that an accepted map re-encodes to
the bytes it consumed with valid key types, proprietary identifiers and
subtypes and no repeated key, and that encoded pairs are read back or refused
when keys repeat; that the fee equals the Lean model's `admit`, written out
again in the harness; that signing adds only the DEFAULT rule; and which
sighash values pass. Each of 25 deliberate faults in the pure module made a
harness fail: removing any of the 11 fee checks that compare tokens or amounts,
the DEFAULT rule or the sighash check; the nested and implicit P2WSH changes,
DEFAULT refused in review and ANYONECANPAY masked; any CompactSize minimality
bound or item truncation; and removing the map reader's key type, proprietary
identifier, subtype or repeated-key check. Over 10 bytes the round-trip
harness ran out of memory.

Left unchecked: the callers' hashing, lookups and error text (covered by the
fuzzer and the tests); map insertion, which the harnesses model with a small
array and the code does with `BTreeMap` and `HashMap`; the v2 field decoding
and locktime choice (covered by the fuzzer); larger maps and requests.
