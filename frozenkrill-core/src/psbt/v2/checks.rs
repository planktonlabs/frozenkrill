//! Bounded checks against the same parser, signature recorder and fee guard as the CLI.
// Verification ends at the postcondition. Do not unroll destruction of all the
// unrelated BTreeMaps in a PSBT after the last assertion.
use super::*;
use bitcoin::transaction::Version;
use std::mem::forget;

#[kani::proof]
#[kani::unwind(3)]
fn read_one_pair() {
    // One raw key byte, one value byte and a terminator. Extended and proprietary
    // types are truncated in this shape and must fail.
    let ty: u8 = kani::any();
    let value: u8 = kani::any();
    let raw = [1, ty, 1, value, 0, 42];
    let mut bytes = raw.as_slice();
    let result = read_map(&mut bytes);
    if ty < PROPRIETARY {
        let map = result.unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[&unkeyed(ty)], [value]);
        assert_eq!(bytes, [42]);
        forget(map);
    } else {
        assert!(result.is_err());
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn reject_duplicate() {
    let value: u8 = kani::any();
    let raw = [1, 4, 0, 1, 4, 1, value, 0];
    assert!(read_map(&mut raw.as_slice()).is_err());
}

fn transaction(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input,
        output,
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn record_flags() {
    let flags: u8 = kani::any();
    let unknown: u8 = kani::any();
    let mut v2 = V2 {
        global: Map::new(),
        inputs: vec![Map::new()],
        outputs: vec![],
    };
    v2.global.insert(unkeyed(TX_MODIFIABLE), vec![flags]);
    v2.inputs[0].insert(unkeyed(0xaa), vec![unknown]);
    let psbt = Psbt::from_unsigned_tx(transaction(vec![TxIn::default()], vec![])).unwrap();
    v2.record_signatures(&psbt);
    assert_eq!(v2.global[&unkeyed(TX_MODIFIABLE)], [flags & 0xfc]);
    assert_eq!(v2.inputs[0][&unkeyed(0xaa)], [unknown]);
    forget(psbt);
    forget(v2);
}

fn output(sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new(),
    }
}

// The fee harness needs one matching txid. Avoid CPU-specific SHA instructions.
fn fixture_txid(_: &Transaction) -> bitcoin::Txid {
    OutPoint::null().txid
}

#[kani::proof]
#[kani::stub(Transaction::compute_txid, fixture_txid)]
#[kani::unwind(4)]
fn checked_fee() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let amount: u64 = kani::any();
    let previous = transaction(vec![TxIn::default()], vec![output(amount)]);
    let input = TxIn {
        previous_output: OutPoint::new(fixture_txid(&previous), 0),
        ..Default::default()
    };
    let mut psbt =
        Psbt::from_unsigned_tx(transaction(vec![input], vec![output(a), output(b)])).unwrap();
    psbt.inputs[0].non_witness_utxo = Some(previous);
    let fee = super::super::verified_fee(&psbt).ok().map(Amount::to_sat);
    forget(psbt);
    let total = u128::from(a) + u128::from(b);
    if total <= u128::from(amount) {
        assert_eq!(fee, Some(amount - total as u64));
    } else {
        assert_eq!(fee, None);
    }
}
