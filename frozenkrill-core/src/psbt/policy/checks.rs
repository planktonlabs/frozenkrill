//! Bounded checks of the pure signing policy and map reader. Transaction IDs and scripts are
//! `u8` tokens, as in the Lean model. See docs/proofs.md for the bounds and what is left out.
use super::*;

/// The minimal CompactSize encoding of `n` and its length.
fn encode(n: u64) -> ([u8; 9], usize) {
    let mut out = [0u8; 9];
    let le = n.to_le_bytes();
    let len = if n < 0xfd {
        out[0] = le[0];
        return (out, 1);
    } else if n <= 0xffff {
        out[0] = 0xfd;
        2
    } else if n <= 0xffff_ffff {
        out[0] = 0xfe;
        4
    } else {
        out[0] = 0xff;
        8
    };
    out[1..=len].copy_from_slice(&le[..len]);
    (out, 1 + len)
}

#[kani::proof]
#[kani::unwind(10)]
fn compact_size_is_the_minimal_encoding() {
    // Every prefix of every 9-byte input decodes to the value whose minimal encoding it starts
    // with, and every minimal encoding decodes whatever follows it.
    let bytes: [u8; 9] = kani::any();
    let len: usize = kani::any_where(|&len| len <= 9);
    if let Some((n, used)) = compact_size(&bytes[..len]) {
        let (expected, expected_len) = encode(n);
        assert_eq!(used, expected_len);
        assert_eq!(bytes[..used], expected[..used]);
    }
    let n: u64 = kani::any();
    let (mut encoded, used) = encode(n);
    let tail: u8 = kani::any();
    if used < 9 {
        encoded[used] = tail;
    }
    assert_eq!(compact_size(&encoded), Some((n, used)));
    assert_eq!(compact_size(&encoded[..used - 1]), None);
}

#[kani::proof]
#[kani::unwind(10)]
fn read_item_frames() {
    // An item takes exactly its stated length after the CompactSize, or nothing at all.
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any_where(|&len| len <= 8);
    let mut bytes = &raw[..len];
    let result = read_item(&mut bytes);
    match (compact_size(&raw[..len]), result) {
        (Some((n, used)), Ok(item)) => {
            let end = used + n as usize;
            assert!(end <= len);
            assert_eq!(item, &raw[used..end]);
            assert_eq!(bytes, &raw[end..len]);
        }
        (Some((n, used)), Err(error)) => {
            assert_eq!(error, ItemError::Truncated);
            assert!(used as u128 + n as u128 > len as u128);
            assert_eq!(bytes.len(), len);
        }
        (None, result) => {
            assert_eq!(result, Err(ItemError::Length));
            assert_eq!(bytes.len(), len);
        }
    }
}

const MAX_PAIRS: usize = 3;

const NO_PAIR: Pair<'static> = Pair {
    type_value: 0,
    key: &[],
    value: &[],
};

fn same_key(a: &Pair<'_>, b: &Pair<'_>) -> bool {
    a.type_value == b.type_value && a.key == b.key
}

/// Accepts pairs whose keys are new, like a map insert.
struct Pairs<'a> {
    stored: [Pair<'a>; MAX_PAIRS],
    count: usize,
}

impl<'a> Pairs<'a> {
    fn new() -> Self {
        Self {
            stored: [NO_PAIR; MAX_PAIRS],
            count: 0,
        }
    }

    fn insert(&mut self, pair: Pair<'a>) -> bool {
        assert!(self.count < MAX_PAIRS, "bound too small for the input");
        let mut repeated = false;
        for i in 0..self.count {
            repeated |= same_key(&self.stored[i], &pair);
        }
        self.stored[self.count] = pair;
        self.count += 1;
        !repeated
    }
}

/// Whether a key (type byte and data) is a valid CompactSize type, and for proprietary keys,
/// has an identifier item and a CompactSize subtype.
fn valid_key(type_value: u8, data: &[u8]) -> bool {
    let mut key = [0u8; 9];
    let len = (1 + data.len()).min(9);
    key[0] = type_value;
    key[1..len].copy_from_slice(&data[..len - 1]);
    let Some((n, used)) = compact_size(&key[..len]) else {
        return false;
    };
    // Types above 0xfc continue into the key data.
    assert_eq!(used == 1, n <= 0xfc);
    if type_value != PROPRIETARY {
        return true;
    }
    let Some((id_len, prefix)) = compact_size(data) else {
        return false;
    };
    let Some(rest) = usize::try_from(id_len)
        .ok()
        .and_then(|id_len| id_len.checked_add(prefix))
        .and_then(|start| data.get(start..))
    else {
        return false;
    };
    compact_size(rest).is_some()
}

#[kani::proof]
#[kani::unwind(9)]
fn read_map_round_trips() {
    // Every input of up to 8 bytes: an accepted map re-encodes to exactly the bytes it
    // consumed, with valid key types, proprietary identifiers and subtypes, and no repeated key.
    const N: usize = 8;
    let raw: [u8; N] = kani::any();
    let len: usize = kani::any_where(|&len| len <= N);
    let mut bytes = &raw[..len];
    let mut pairs = Pairs::new();
    let result = read_map(&mut bytes, |pair| pairs.insert(pair));
    if result.is_ok() {
        let consumed = len - bytes.len();
        let mut at = 0;
        for index in 0..pairs.count {
            let pair = pairs.stored[index];
            assert!(valid_key(pair.type_value, pair.key));
            for earlier in 0..index {
                assert!(!same_key(&pairs.stored[earlier], &pair));
            }
            let (key_len, used) = encode(1 + pair.key.len() as u64);
            assert_eq!(raw[at..at + used], key_len[..used]);
            at += used;
            assert_eq!(raw[at], pair.type_value);
            assert_eq!(&raw[at + 1..at + 1 + pair.key.len()], pair.key);
            at += 1 + pair.key.len();
            let (value_len, used) = encode(pair.value.len() as u64);
            assert_eq!(raw[at..at + used], value_len[..used]);
            at += used;
            assert_eq!(&raw[at..at + pair.value.len()], pair.value);
            at += pair.value.len();
        }
        assert_eq!(raw[at], 0);
        assert_eq!(at + 1, consumed);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn read_map_reads_encoded_pairs() {
    // Two encoded pairs with keys of up to three bytes and values of up to one byte: the reader
    // returns them when their keys are valid and distinct, and refuses a repeated key.
    let keys: [[u8; 3]; 2] = kani::any();
    let key_lens: [usize; 2] = [kani::any_where(|&n| n <= 3), kani::any_where(|&n| n <= 3)];
    let values: [u8; 2] = kani::any();
    let value_lens: [usize; 2] = [kani::any_where(|&n| n <= 1), kani::any_where(|&n| n <= 1)];
    let mut raw = [0u8; 13];
    let mut len = 0;
    for i in 0..2 {
        kani::assume(key_lens[i] >= 1);
        raw[len] = key_lens[i] as u8;
        raw[len + 1..len + 1 + key_lens[i]].copy_from_slice(&keys[i][..key_lens[i]]);
        len += 1 + key_lens[i];
        raw[len] = value_lens[i] as u8;
        raw[len + 1..len + 1 + value_lens[i]].copy_from_slice(&values[i..i + value_lens[i]]);
        len += 1 + value_lens[i];
    }
    raw[len] = 0;
    len += 1;
    let key = |i: usize| &keys[i][..key_lens[i]];
    let valid = |i: usize| valid_key(key(i)[0], &key(i)[1..]);
    let mut bytes = &raw[..len];
    let mut pairs = Pairs::new();
    let result = read_map(&mut bytes, |pair| pairs.insert(pair));
    if valid(0) && valid(1) && key(0) != key(1) {
        assert_eq!(result, Ok(()));
        assert!(bytes.is_empty());
        assert_eq!(pairs.count, 2);
        for (i, pair) in pairs.stored[..2].iter().enumerate() {
            assert_eq!(pair.type_value, key(i)[0]);
            assert_eq!(pair.key, &key(i)[1..]);
            assert_eq!(pair.value, &values[i..i + value_lens[i]]);
        }
    } else if valid(0) && valid(1) {
        assert_eq!(result, Err(MapError::Duplicate));
    } else {
        assert!(result.is_err());
    }
}

const INPUTS: usize = 4;
const OUTPUTS: usize = 4;

fn any_coin() -> Coin<u8> {
    Coin {
        sats: kani::any(),
        script: kani::any(),
    }
}

fn any_spent() -> Spent<u8> {
    Spent {
        coin: any_coin(),
        taproot: kani::any(),
    }
}

fn any_committed() -> Option<Committed<u8>> {
    kani::any::<bool>().then(|| Committed {
        script: kani::any(),
        commitment: kani::any(),
    })
}

/// A spend of output `vout` of transaction `txid`, with arbitrary map contents.
fn any_spend(txid: u8) -> Spend<u8, u8> {
    Spend {
        txid,
        sighash: kani::any(),
        previous: kani::any::<bool>().then(|| Previous {
            txid: kani::any(),
            outputs: kani::any(),
            spent: kani::any::<bool>().then(any_spent),
        }),
        witness: kani::any::<bool>().then(any_spent),
        redeem: any_committed(),
        witness_program: any_committed(),
    }
}

/// The Lean model's `lookup`: the full previous transaction's output, or without that
/// transaction the witness UTXO.
fn lookup(spend: &Spend<u8, u8>) -> Option<Spent<u8>> {
    match spend.previous {
        Some(previous) => previous.spent,
        None => spend.witness,
    }
}

/// The Lean model's `commitsAll`.
fn model_commits_all(sighash: Option<u32>) -> bool {
    matches!(sighash, None | Some(0 | 1))
}

/// The checks of one spend, written as in the Lean model's `valid`.
fn valid(spend: &Spend<u8, u8>) -> Option<u64> {
    let o = lookup(spend)?.coin;
    let txid_agrees = spend.previous.is_none_or(|p| p.txid == spend.txid);
    let witness_agrees = spend.witness.is_none_or(|w| w.coin == o);
    let redeem_agrees = spend.redeem.is_none_or(|r| o.script == r.commitment);
    let program_agrees = spend.witness_program.is_none_or(|w| match spend.redeem {
        Some(r) => r.script == w.script,
        None => o.script == w.script || o.script == w.commitment,
    });
    let agrees = txid_agrees && witness_agrees && redeem_agrees && program_agrees;
    (model_commits_all(spend.sighash) && agrees).then_some(o.sats)
}

struct Request {
    points: [(u8, u8); INPUTS],
    spends: [Spend<u8, u8>; INPUTS],
    tx_inputs: usize,
    maps: usize,
    outputs: [u64; OUTPUTS],
    output_count: usize,
}

impl Request {
    fn any() -> Self {
        let points: [(u8, u8); INPUTS] = kani::any();
        Self {
            spends: points.map(|(txid, _)| any_spend(txid)),
            points,
            tx_inputs: kani::any_where(|&n| n <= INPUTS),
            maps: kani::any_where(|&n| n <= INPUTS),
            outputs: kani::any(),
            output_count: kani::any_where(|&n| n <= OUTPUTS),
        }
    }

    fn paired(&self) -> usize {
        self.tx_inputs.min(self.maps)
    }

    fn fee(&self, signing: bool) -> Result<u64, Refusal<u8>> {
        let points = &self.points[..self.paired()];
        fee(
            self.tx_inputs,
            self.maps,
            self.outputs[..self.output_count].iter().copied(),
            signing,
            |index| self.spends[index],
            |index| points[..index].iter().position(|p| *p == points[index]),
        )
    }

    /// The checks of `verified_fee`: the sighash type of every input map, then the fee.
    fn review(&self) -> Option<u64> {
        let sighashes = self.spends[..self.maps].iter().map(|spend| spend.sighash);
        match uncommitted_sighash(sighashes) {
            Some(_) => None,
            None => self.fee(false).ok(),
        }
    }

    /// The Lean model's `admit`, with sums in 128 bits.
    fn admit(&self) -> Option<u64> {
        let n = self.paired();
        let mut spent = 0u128;
        for i in 0..n {
            for j in 0..i {
                if self.points[i] == self.points[j] {
                    return None;
                }
            }
            spent += u128::from(valid(&self.spends[i])?);
        }
        let sent: u128 = self.outputs[..self.output_count]
            .iter()
            .map(|&sats| u128::from(sats))
            .sum();
        let fits = spent <= u128::from(u64::MAX) && sent <= u128::from(u64::MAX);
        let counts = self.output_count > 0 && self.tx_inputs == self.maps;
        (counts && self.proven() && fits && sent <= spent).then(|| (spent - sent) as u64)
    }

    /// The Lean model's `proven`: every input has its full previous transaction, or every input
    /// spends Taproot.
    fn proven(&self) -> bool {
        let spends = &self.spends[..self.paired()];
        spends.iter().all(|spend| spend.previous.is_some())
            || spends
                .iter()
                .all(|spend| lookup(spend).is_some_and(|spent| spent.taproot))
    }

    /// Whether every spend that requests DEFAULT spends a Taproot output.
    fn default_on_taproot(&self) -> bool {
        self.spends[..self.paired()].iter().all(|spend| {
            spend.sighash != Some(0) || lookup(spend).is_some_and(|spent| spent.taproot)
        })
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn fee_matches_the_model() {
    // Up to four inputs and four outputs over all 64-bit amounts, sighash types and token values:
    // the guard returns exactly the model's fee, and refuses whatever the model refuses.
    let request = Request::any();
    assert_eq!(request.review(), request.admit());
}

#[kani::proof]
#[kani::unwind(5)]
fn signing_refuses_default_off_taproot() {
    // Signing admits exactly what the guard admits when every DEFAULT input spends Taproot,
    // like the Lean theorem `psbt_signing_rule_exact`. Both run the same sighash check first, so
    // it is left out here and the rule holds whatever the other types are.
    let request = Request::any();
    let review = request.fee(false).ok();
    let signing = request.fee(true).ok();
    assert_eq!(signing, review.filter(|_| request.default_on_taproot()));
}

#[kani::proof]
#[kani::unwind(5)]
fn missing_previous_needs_all_taproot() {
    // Whatever else a request holds, once it is accepted, one input that isn't Taproot means that
    // every input was checked against its full previous transaction. Stated without the model.
    let request = Request::any();
    if request.fee(kani::any()).is_ok() {
        let spends = &request.spends[..request.tx_inputs];
        let verified = |spend: &Spend<u8, u8>| {
            spend
                .previous
                .is_some_and(|previous| previous.txid == spend.txid && previous.spent.is_some())
        };
        let taproot = |spend: &Spend<u8, u8>| match spend.previous {
            Some(previous) => previous.spent.is_some_and(|spent| spent.taproot),
            None => spend.witness.is_some_and(|claimed| claimed.taproot),
        };
        assert!(spends.iter().all(verified) || spends.iter().all(taproot));
        // The exception is reachable, and so is a mix with every previous transaction.
        kani::cover!(!spends.iter().all(verified) && spends.len() == INPUTS);
        kani::cover!(spends.iter().any(taproot) && !spends.iter().all(taproot));
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn sighash_types_that_commit() {
    // Only an absent type, DEFAULT and ALL pass, and the first other one is reported.
    let sighashes: [Option<u32>; INPUTS] = kani::any();
    let allowed = |s: &Option<u32>| model_commits_all(*s);
    match uncommitted_sighash(sighashes) {
        None => {
            assert!(sighashes.iter().all(allowed));
        }
        Some((index, ty)) => {
            assert_eq!(sighashes[index], Some(ty));
            assert!(!allowed(&sighashes[index]));
            assert!(sighashes[..index].iter().all(allowed));
        }
    }
}
