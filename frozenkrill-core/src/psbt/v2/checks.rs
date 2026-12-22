//! Bounded checks of the PSBT item framing, the v2 flag update and the fee arithmetic.
//! See docs/proofs.md for what each stub removes and what is left unchecked.
// Verification ends at the postcondition: `forget` skips destructors of values the
// properties don't concern.
use super::*;
use bitcoin::psbt::Input;
use bitcoin::transaction::Version;
use std::alloc::Allocator;
use std::collections::HashMap;
use std::hash::RandomState;
use std::mem::forget;

// Error text, panic messages and backtraces are not part of any checked property.
fn no_text(_: &mut dyn std::fmt::Write, _: std::fmt::Arguments<'_>) -> std::fmt::Result {
    Ok(())
}

// The bound makes 'a early-bound, matching the lifetime parameter of the original.
#[allow(clippy::extra_unused_lifetimes)]
fn no_capacity<'a>(_: &std::fmt::Arguments<'a>) -> usize
where
    'a: 'a,
{
    0
}

#[kani::proof]
#[kani::unwind(4)]
#[kani::stub(std::fmt::write, no_text)]
#[kani::stub(
    std::backtrace::Backtrace::capture,
    std::backtrace::Backtrace::disabled
)]
fn read_item_frames() {
    // Every 3-byte input: a one-byte length takes exactly that many bytes, and any
    // longer or multi-byte length is truncated.
    let raw: [u8; 3] = kani::any();
    let mut bytes = raw.as_slice();
    let result = read_item(&mut bytes);
    let len = usize::from(raw[0]);
    match &result {
        Ok(item) => {
            assert!(len <= 2);
            assert_eq!(*item, &raw[1..1 + len]);
            assert_eq!(bytes, &raw[1 + len..]);
        }
        Err(_) => assert!(len > 2),
    }
    forget(result);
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

// The differential test covers previous-output checks and duplicate outpoints.
// Here they are replaced so the bounded check covers the amount arithmetic.
fn unchecked_previous_output(input: &Input, outpoint: OutPoint) -> Result<&TxOut, String> {
    let previous = input.non_witness_utxo.as_ref().ok_or_else(String::new)?;
    previous
        .output
        .get(outpoint.vout as usize)
        .ok_or_else(String::new)
}

// The input carries no redeem or witness script, so script hashing is unreachable.
fn no_script(_: &bitcoin::Script) -> ScriptBuf {
    ScriptBuf::new()
}

fn first_insert<K, V, S, A: Allocator>(_: &mut HashMap<K, V, S, A>, _: K, _: V) -> Option<V> {
    None
}

// Random hashing keys need a system call. The map stays empty, so any keys do.
fn fixed_keys() -> RandomState {
    // SAFETY: RandomState holds exactly two u64 keys.
    unsafe { std::mem::transmute([0u64; 2]) }
}

#[kani::proof]
#[kani::stub(super::super::verified_previous_output, unchecked_previous_output)]
#[kani::stub(std::collections::HashMap::insert, first_insert)]
#[kani::stub(bitcoin::Script::to_p2sh, no_script)]
#[kani::stub(bitcoin::Script::to_p2wsh, no_script)]
#[kani::stub(std::hash::RandomState::new, fixed_keys)]
#[kani::stub(std::fmt::write, no_text)]
#[kani::stub(std::fmt::Arguments::estimated_capacity, no_capacity)]
#[kani::stub(
    std::backtrace::Backtrace::capture,
    std::backtrace::Backtrace::disabled
)]
#[kani::unwind(4)]
fn checked_fee() {
    let [x, y, a, b]: [u64; 4] = kani::any();
    let spend = |vout| TxIn {
        previous_output: OutPoint::new(OutPoint::null().txid, vout),
        ..Default::default()
    };
    // Input i spends output i of its previous transaction.
    let coin = |outputs| Input {
        non_witness_utxo: Some(transaction(vec![], outputs)),
        ..Default::default()
    };
    let psbt = Psbt {
        unsigned_tx: transaction(vec![spend(0), spend(1)], vec![output(a), output(b)]),
        version: 0,
        xpub: BTreeMap::new(),
        proprietary: BTreeMap::new(),
        unknown: BTreeMap::new(),
        inputs: vec![coin(vec![output(x)]), coin(vec![output(0), output(y)])],
        outputs: vec![Default::default(), Default::default()],
    };
    let result = super::super::verified_fee(&psbt);
    let fee = result.as_ref().ok().map(|fee| fee.to_sat());
    forget(result);
    forget(psbt);
    let spent = u128::from(x) + u128::from(y);
    let sent = u128::from(a) + u128::from(b);
    if spent <= u128::from(u64::MAX) && sent <= spent {
        assert_eq!(fee, Some((spent - sent) as u64));
    } else {
        assert_eq!(fee, None);
    }
}
