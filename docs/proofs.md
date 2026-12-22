# Signing proofs

The [Lean package](../proofs/) checks four properties of the signing rules. The
Rust wallet and its release builds have no dependency on these tools.

- A successful guard has outputs, equally many inputs and input maps, distinct
  outpoints, and only omitted, DEFAULT or ALL sighashes. Every spent output
  exists in a full previous transaction with the matching ID. Supplied witness
  data and script commitments agree. Verified inputs cover outputs plus the
  exact fee within the unsigned 64-bit limit. Admission does not promise a signature.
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

These are proofs about Lean definitions. Tests tie only the guard and the v2
update to the Rust code; the change and duress models were checked by reading
the code. IDs, commitments and successful derivation are inputs. The proofs exclude cryptography, wire parsing, prompts,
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
JSON fixtures. Rust compares guard acceptance and fee in v0 and v2, with
short map lists checked in memory. Two of the 16 v2 cases must be rejected; the
others are signed with a test key and checked after serialization for the
transaction, flags, sample unknown fields and the number of partial
signatures. Each guard fault is tested alone: removing any one of the 15
checks in `ensure_sighash_all` and `verified_fee` made the test fail. Cargo reads the checked-in fixtures without
invoking Lean.

## Bounded Rust checks

With Kani 0.68.0 on x86-64 Linux, run

```sh
CARGO_BUILD_TARGET=x86_64-unknown-linux-gnu cargo kani -p frozenkrill-core -Z stubbing
```

The [harnesses](../frozenkrill-core/src/psbt/v2/checks.rs) each verified in
15 to 100 seconds within 16 GiB and check:

- `read_item` on every 3-byte input: a length takes exactly that many bytes and
  anything longer is refused;
- the v2 flag update on every flag byte, with one opaque input field kept and
  no signature added;
- the arithmetic of a stubbed `verified_fee` with two inputs and two outputs
  over all 64-bit amounts: the fee is exact, and any overflow or overspend is
  refused.

Stubs drop error text and backtraces. The fee check also replaces the
previous-output verification and the duplicate-outpoint map, which the
differential test covers, and the script hashing that its input never reaches.
Kani does not check `read_map` (key types, proprietary identifiers, duplicate
keys), which exceeded the memory or time limits, nor `verified_fee` beyond
two inputs. Existing tests exercise selected malformed maps, and the oracle
vectors exercise the previous-output, duplicate-outpoint and script checks.
