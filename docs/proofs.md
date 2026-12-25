# Signing proofs

The [Lean package](../proofs/) checks six properties of the signing rules. The
Rust wallet and its release builds have no dependency on these tools.

- A successful guard has outputs, equally many inputs and input maps, distinct
  outpoints, and only omitted, DEFAULT or ALL sighashes. Every spent output
  exists in a full previous transaction with the matching ID, except as below.
  Supplied witness data and script commitments agree. The inputs cover outputs
  plus the exact fee within the unsigned 64-bit limit. Admission does not promise
  a signature.
- If any input spends something other than Taproot, every input has its full
  previous transaction (`psbt_mixed_inputs_all_verified`). Inputs that are all
  Taproot may give only a witness UTXO, because under SIGHASH_DEFAULT
  or SIGHASH_ALL each Taproot signature commits to the amount and script of
  every spent output (BIP 341). If a signature made
  for the claimed outputs commits to the real ones, the reviewed fee is the fee
  paid (`taproot_signature_binds_reviewed_fee`).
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

The proofs say nothing about MuSig2: the model has no nonces, partial signatures
or second round. Its signing starts with the same guard, but the checks of the
second round, and which script of a hybrid is signed, are only tested.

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
short map lists checked in memory. The 160 guard cases include all-Taproot and
mixed requests with witness UTXOs alone. Two of the 16 v2 cases must be
rejected; the others are signed with a test key and checked after serialization for the
transaction, flags, sample unknown fields and the number of partial
signatures. Cargo reads the checked-in fixtures without invoking Lean.

## Randomized oracle fuzzing

`oracle_fuzz` in [the review tests](../frozenkrill-core/tests/psbt_review/fuzz.rs)
generates signing requests from a seed: 1 to 8 inputs and 0 to 8 outputs;
missing, mismatched and shared previous transactions; wrong txids and vouts;
duplicate outpoints; witness UTXOs that disagree in amount or script; native,
nested and implicit P2WSH, nested P2WPKH and P2SH wrappers with wrong scripts;
Taproot and other spent outputs, with a fifth of the cases mostly Taproot;
absent, DEFAULT, ALL, NONE, SINGLE, ANYONECANPAY and arbitrary sighash values;
amounts at zero and near the signed and unsigned 64-bit limits; required height
and time locktimes, valid or not; fallback locktimes and modifiable flags. A
long-running
`frozenkrill_oracle fuzz` returns the fees for review and signing (or a
refusal), the v2 locktime and the flags after signing. Rust checks review with
`verified_fee`. It checks signing acceptance with `validate_for_signing`, which
returns unit, and compares the accepted fee using `verified_fee`. Both checks
run in memory and after decoding v0 and accepted v2 requests. Two test wallets
then sign the decoded requests, or the in-memory request when the input/map
counts differ. One is a 2-of-3 Taproot multisig with two signers. It must make
two script-path signatures for each of its own coins, and none for the SegWit and
Taproot coins of its first signer, whose keys it has loaded. The other is that
signer alone, which makes one signature for each of these coins. The test checks
the signature counts and the v2 flags.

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

On one machine under load the fuzzer checks about 1,000 cases a second;
290,669 cases in 300 seconds found no disagreement. The multisig signed 7,091 of
them and its signer alone 17,558. Most of the time goes to the 200 addresses that
the multisig compares with each coin of its signer before refusing it.
Before Taproot signing was added, each of 24 deliberate faults was found within
1,100 cases: removing any one of the 15 checks of the guard and
signing rule, and nine changed rules (ANYONECANPAY masked, the nested witness
program or implicit nesting, Taproot detection, DEFAULT refused in review,
duplicates by txid, the v2 locktime choice, the time threshold and the flag
update). The review suite with the replayed cases catches all 24 faults.

The review suite also catches 15 later faults: seven in the checks of Taproot
inputs and one in the spent outputs given to the signer, which the fuzzer finds
too, five more in the Taproot signer, one in the v2 write-back and one in change
detection.

The tests catch 41 faults in multisig wallets: eight in the checks and key order
of descriptors, two in their codec and error text, four in the network, branches
and accounts of keys, five in the coin type, depth and child number of key
origins, two in the script type and keys of signers, three in the checks before a
file is written, four in the choice of the inputs to sign, six in the checks of a
script before signing, four in the choice and use of its key, two in the v2
write-back and one in the signature count of the command line.

They also catch 82 faults in MuSig2 multisigs: 20 in the keys, signers and text of
its descriptors, two in the refusal to write singlesig wallets as MuSig2 ones, three
in the checks of the first round and 13 in those of the second, eleven in what a
PSBT says about the keys or how it names its fields, four in the choice of the
inputs to sign, four in the derivation of the keys, five in the v2 write-back, six
in the use of nonces and the participants of a session (one doesn't compile), two in
the signers of a single round, one in the sighash type of the signature and eleven
in the command line.

The k-of-n MuSig2 multisigs, which also have a script, have 44 more faults, and the
tests catch them all: two leave the script out of the key, six are in the text of
their descriptors, two in their codec, two in the comparison of k with the
configuration of the wallet, two in the count of the opened signers, four in the check
of the scripts that a PSBT gives, five in keeping both ways to spend apart, four in what
the script path does with nonces and other MuSig2 fields, seven in the signatures for
the script, one in the v2 write-back of the second round and nine in the command line.

The official vectors of BIPs 327, 328, 373 and 390 are part of the tests, except six of
BIP 327 that the library can't run: four with messages that aren't 32 bytes long, one
with a used nonce and one with a signer that isn't a participant.

The generator only writes well-formed maps, so map framing is left to Kani.
It does not cover signing with SegWit or MuSig2 multisig wallets, wrong Taproot
key data or scripts, existing signatures, or global extended keys. The review
suite tests the Taproot ones, both rounds of MuSig2, the script of its hybrids, and
that no kind of multisig signs the other coins of its signers.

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
| `fee_matches_the_model` | 4 inputs, 4 outputs, all amounts and sighash values | 182 s |
| `signing_refuses_default_off_taproot` | 4 inputs, 4 outputs, all amounts | 156 s |
| `missing_previous_needs_all_taproot` | 4 inputs, 4 outputs, all amounts | 78 s |
| `sighash_types_that_commit` | 4 input maps, all values | 2 s |
| [`record_flags`](../frozenkrill-core/src/psbt/v2/checks.rs) | every flag byte | 34 s |

The map round trip checks the bytes consumed by each accepted map. The
encoded-pair check also asserts that valid pairs are accepted. Both use the
CompactSize decoder for key classification, which has its own encoding check.
The fee harness runs the sighash check and then the fee check, like
`verified_fee`, and compares the result against a Rust transcription of the
Lean guard using 128-bit arithmetic. Another states the all-Taproot rule
without that model, and a third checks which sighash values pass. Each of 25
deliberate faults in the pure module made a harness fail, as did four later
ones in the all-Taproot rule. The round-trip harness hit the 16 GiB memory cap
at a 10-byte bound.

`record_flags` covers an update without signatures. The harness, and only it,
replaces the function that reads an input's Taproot signature with a stub that
finds none (`-Z stubbing`), because the solver otherwise needs over 16 GiB. The
stored signatures are checked by the review suite, not by Kani.

Kani leaves caller hashing, lookups and error formatting unchecked. The
harnesses use a small array in place of `BTreeMap` and `HashMap`. The fuzzer
exercises the v2 field decoding and locktime choice within the generator's
scope. Larger maps and requests are outside the Kani bounds.
