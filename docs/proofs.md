# Signing proofs

The [Lean package](../proofs/) checks four properties of the signing rules. The
Rust wallet and its release builds have no dependency on these tools.

- A successful guard has outputs, equally many inputs and input maps, distinct
  outpoints, and only omitted, DEFAULT or ALL sighashes. Every spent output
  exists in a full previous transaction with the matching ID. Supplied witness
  data and script commitments agree. Verified inputs cover outputs plus the
  exact fee within the unsigned 64-bit limit. Admission does not promise a signature.
- A change index implies a matching derived script, even with arbitrary hints.
  The search uses 100 scanned indexes and up to 15 hints per output.
- Recording ALL signatures in decoded v2 maps preserves the reconstructed
  transaction (including locktime) and opaque pairs. It clears bits 0 and 1 of
  existing modifiable flags and preserves the other bits.
- With the same opened singlesig wallet, PSBT and decoy choice, changing the
  optional real passphrase cannot affect the result of the signing function.

These are proofs about Lean definitions. IDs, commitments and successful
derivation are inputs. The proofs exclude cryptography, wire parsing, prompts,
side channels and memory erasure. They do not establish that the real
passphrase was never entered. See [duress](duress.md).

## Reproduce

From the repository root with Lean 4.35.0 and Rust available, run

```sh
(cd proofs && lake build)
proofs/regenerate.sh
git diff --exit-code -- frozenkrill-core/tests/data
cargo test --locked --release -p frozenkrill-core --test psbt_review oracle::
```

The default build audits axiom dependencies. The oracle writes deterministic
JSON fixtures. Rust compares the combined guard and fee in v0 and v2 (short
map lists are tested in memory), then signs v2 cases with a test key and checks
locktime, flags, opaque fields and signatures after serialization. Cargo reads
the checked-in fixtures without invoking Lean.

## Bounded Rust checks

With Kani 0.68.0 on x86-64 Linux, run

```sh
CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu cargo kani -p frozenkrill-core -Z stubbing
```

The [harnesses](../frozenkrill-core/src/psbt/v2/checks.rs) check one-byte map
keys and values, a duplicate key, and the flag update with one opaque input
and no new signature bytes (unwind 3). The fee check uses one input and two
outputs with arbitrary 64-bit amounts (unwind 4). It substitutes a fixed
matching transaction ID to avoid CPU-specific hashing instructions.
