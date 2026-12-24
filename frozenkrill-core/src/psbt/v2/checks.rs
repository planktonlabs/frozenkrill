//! Bounded check of the v2 flag update. The pure map reader and fee checks are in
//! `policy/checks.rs`; see docs/proofs.md.
// Verification ends at the postcondition: `forget` skips destructors of values the
// properties don't concern.
use super::*;
use bitcoin::transaction::Version;
use std::mem::forget;

fn transaction(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input,
        output,
    }
}

fn no_signature(_: &Input) -> Option<taproot::Signature> {
    None
}

// Nothing is signed here. Without the stub the solver also explores storing a Taproot signature,
// which needs over 16 GiB.
#[kani::proof]
#[kani::stub(key_path_signature, no_signature)]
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
