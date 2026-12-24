//! The decisions of the signing guard and the version 2 map reader, without errors, text,
//! allocation or hashing.
//!
//! Callers compute transaction IDs, script commitments and output lookups, pass them in as
//! equality tokens, and turn a refusal into their error message. Kani checks this module
//! with small tokens; see docs/proofs.md.

/// An amount and a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Coin<S> {
    pub sats: u64,
    pub script: S,
}

/// The output an input spends, according to the full previous transaction or to the witness UTXO.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Spent<S> {
    pub coin: Coin<S>,
    /// Whether the script is a Taproot output.
    pub taproot: bool,
}

/// The full previous transaction: its ID, its number of outputs and its output at the spent
/// index if there is one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Previous<T, S> {
    pub txid: T,
    pub outputs: usize,
    pub spent: Option<Spent<S>>,
}

/// A script and the script that commits to it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Committed<S> {
    pub script: S,
    pub commitment: S,
}

/// One input of the unsigned transaction with its PSBT input map.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Spend<T, S> {
    /// The ID of the transaction this input spends from.
    pub txid: T,
    pub sighash: Option<u32>,
    pub previous: Option<Previous<T, S>>,
    pub witness: Option<Spent<S>>,
    /// The redeem script and its P2SH script.
    pub redeem: Option<Committed<S>>,
    /// The P2WSH program of the witness script, and that program's P2SH script.
    pub witness_program: Option<Committed<S>>,
}

pub(crate) const SIGHASH_DEFAULT: u32 = 0x00;
pub(crate) const SIGHASH_ALL: u32 = 0x01;

/// DEFAULT and ALL commit to every input and output. An absent type means ALL for an ECDSA
/// signature and DEFAULT for a Taproot one.
pub(crate) fn commits_all(sighash: Option<u32>) -> bool {
    matches!(sighash, None | Some(SIGHASH_DEFAULT | SIGHASH_ALL))
}

/// The first input map, and its type, that requests a sighash not committing to everything.
pub(crate) fn uncommitted_sighash(
    sighashes: impl IntoIterator<Item = Option<u32>>,
) -> Option<(usize, u32)> {
    sighashes
        .into_iter()
        .enumerate()
        .find_map(|(index, sighash)| match sighash {
            Some(ty) if !commits_all(sighash) => Some((index, ty)),
            _ => None,
        })
}

/// What is wrong with the full previous transaction of an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PreviousProblem<T> {
    Missing,
    /// The ID of the transaction supplied instead.
    WrongTxid(T),
    NoSuchOutput {
        outputs: usize,
    },
    WitnessAmount {
        claimed: u64,
        actual: u64,
    },
    WitnessScript,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal<T> {
    NoOutputs,
    MapCount,
    Duplicate {
        index: usize,
        earlier: usize,
    },
    Previous {
        index: usize,
        problem: PreviousProblem<T>,
    },
    RedeemScript {
        index: usize,
    },
    WitnessScript {
        index: usize,
    },
    DefaultNotTaproot {
        index: usize,
    },
    InputOverflow,
    OutputOverflow,
    Overspend {
        sent: u64,
        spent: u64,
    },
}

/// The output an input spends, checked against its full previous transaction if supplied.
/// Otherwise it is the Taproot output claimed by the witness UTXO, which nothing here verifies:
/// `fee` accepts it only when every input spends Taproot.
pub(crate) fn resolved_spent<T: PartialEq + Copy, S: PartialEq>(
    spend: &Spend<T, S>,
) -> Result<&Spent<S>, PreviousProblem<T>> {
    let Some(previous) = &spend.previous else {
        let claimed = spend.witness.as_ref().filter(|claimed| claimed.taproot);
        return claimed.ok_or(PreviousProblem::Missing);
    };
    if previous.txid != spend.txid {
        return Err(PreviousProblem::WrongTxid(previous.txid));
    }
    let spent = previous
        .spent
        .as_ref()
        .ok_or(PreviousProblem::NoSuchOutput {
            outputs: previous.outputs,
        })?;
    match &spend.witness {
        Some(Spent { coin: claimed, .. }) if claimed.sats != spent.coin.sats => {
            Err(PreviousProblem::WitnessAmount {
                claimed: claimed.sats,
                actual: spent.coin.sats,
            })
        }
        Some(Spent { coin: claimed, .. }) if claimed.script != spent.coin.script => {
            Err(PreviousProblem::WitnessScript)
        }
        _ => Ok(spent),
    }
}

/// Supplied redeem and witness scripts must be the ones the spent script commits to.
pub(crate) fn scripts_match<T, S: PartialEq>(
    spend: &Spend<T, S>,
    spent: &S,
    index: usize,
) -> Result<(), Refusal<T>> {
    if let Some(redeem) = &spend.redeem
        && *spent != redeem.commitment
    {
        return Err(Refusal::RedeemScript { index });
    }
    if let Some(program) = &spend.witness_program {
        let matches = match &spend.redeem {
            Some(redeem) => redeem.script == program.script,
            None => *spent == program.script || *spent == program.commitment,
        };
        if !matches {
            return Err(Refusal::WitnessScript { index });
        }
    }
    Ok(())
}

/// The fee, after checking that the transaction has outputs, that every input map belongs to
/// an input, spends a distinct output and agrees with the full previous transaction, and that
/// the amounts fit in 64 bits. When `signing`, DEFAULT is refused on non-Taproot inputs.
///
/// A Taproot signature commits to the amount and script of every spent output, so a lie in a
/// witness UTXO makes it invalid. A SegWit v0 signature commits only to its own input's amount.
/// The full previous transactions can therefore be left out only if all inputs spend Taproot.
///
/// `spend` prepares a transaction input and its map once the counts and outpoint are checked.
/// `earlier_spender(index)` returns the first earlier spend with the same outpoint.
pub(crate) fn fee<T: PartialEq + Copy, S: PartialEq>(
    tx_inputs: usize,
    maps: usize,
    mut outputs: impl ExactSizeIterator<Item = u64>,
    signing: bool,
    mut spend: impl FnMut(usize) -> Spend<T, S>,
    mut earlier_spender: impl FnMut(usize) -> Option<usize>,
) -> Result<u64, Refusal<T>> {
    if outputs.len() == 0 {
        return Err(Refusal::NoOutputs);
    }
    if maps != tx_inputs {
        return Err(Refusal::MapCount);
    }
    let mut spent_total = 0u64;
    let mut all_taproot = true;
    let mut first_unverified = None;
    for index in 0..tx_inputs {
        if let Some(earlier) = earlier_spender(index) {
            return Err(Refusal::Duplicate { index, earlier });
        }
        let spend = spend(index);
        let spent =
            resolved_spent(&spend).map_err(|problem| Refusal::Previous { index, problem })?;
        all_taproot &= spent.taproot;
        if spend.previous.is_none() {
            first_unverified = first_unverified.or(Some(index));
        }
        if let Some(index) = first_unverified
            && !all_taproot
        {
            let problem = PreviousProblem::Missing;
            return Err(Refusal::Previous { index, problem });
        }
        scripts_match(&spend, &spent.coin.script, index)?;
        if signing && spend.sighash == Some(SIGHASH_DEFAULT) && !spent.taproot {
            return Err(Refusal::DefaultNotTaproot { index });
        }
        spent_total = spent_total
            .checked_add(spent.coin.sats)
            .ok_or(Refusal::InputOverflow)?;
    }
    let sent = outputs
        .try_fold(0u64, u64::checked_add)
        .ok_or(Refusal::OutputOverflow)?;
    spent_total.checked_sub(sent).ok_or(Refusal::Overspend {
        sent,
        spent: spent_total,
    })
}

/// The value and length of the minimal CompactSize at the start of `bytes`, like the
/// consensus decoder of the `bitcoin` crate.
pub(crate) fn compact_size(bytes: &[u8]) -> Option<(u64, usize)> {
    let (&first, rest) = bytes.split_first()?;
    let (len, min) = match first {
        0xfd => (2, 0xfd),
        0xfe => (4, 0x1_0000),
        0xff => (8, 0x1_0000_0000),
        n => return Some((u64::from(n), 1)),
    };
    let mut le = [0u8; 8];
    le[..len].copy_from_slice(rest.get(..len)?);
    let n = u64::from_le_bytes(le);
    (n >= min).then_some((n, 1 + len))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ItemError {
    /// The length is not a minimal CompactSize.
    Length,
    /// The length doesn't fit in `usize`.
    Range(u64),
    Truncated,
}

/// A length-prefixed item from the start of `bytes`, which advances past it on success.
pub(crate) fn read_item<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], ItemError> {
    let (len, prefix) = compact_size(bytes).ok_or(ItemError::Length)?;
    let len = usize::try_from(len).map_err(|_| ItemError::Range(len))?;
    let (item, rest) = bytes[prefix..]
        .split_at_checked(len)
        .ok_or(ItemError::Truncated)?;
    *bytes = rest;
    Ok(item)
}

/// A key-value pair of a PSBT map. The key type is the first byte of the key; for types
/// above 0xfc the rest of the CompactSize type stays in `key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pair<'a> {
    pub type_value: u8,
    pub key: &'a [u8],
    pub value: &'a [u8],
}

pub(crate) const PROPRIETARY: u8 = 0xfc;

/// Each variant carries the bytes where the problem starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MapError<'a> {
    Item(ItemError, &'a [u8]),
    KeyType(&'a [u8]),
    ProprietaryIdentifier(ItemError, &'a [u8]),
    ProprietarySubtype(&'a [u8]),
    Duplicate,
}

/// Reads one PSBT map up to its terminator. `insert` stores a pair and returns whether its
/// key was new; a repeated key is refused.
pub(crate) fn read_map<'a>(
    bytes: &mut &'a [u8],
    mut insert: impl FnMut(Pair<'a>) -> bool,
) -> Result<(), MapError<'a>> {
    loop {
        let at = *bytes;
        let key = read_item(bytes).map_err(|error| MapError::Item(error, at))?;
        let Some((&type_value, data)) = key.split_first() else {
            return Ok(());
        };
        if compact_size(key).is_none() {
            return Err(MapError::KeyType(key));
        }
        if type_value == PROPRIETARY {
            let mut rest = data;
            read_item(&mut rest).map_err(|error| MapError::ProprietaryIdentifier(error, data))?;
            if compact_size(rest).is_none() {
                return Err(MapError::ProprietarySubtype(rest));
            }
        }
        let at = *bytes;
        let value = read_item(bytes).map_err(|error| MapError::Item(error, at))?;
        let pair = Pair {
            type_value,
            key: data,
            value,
        };
        if !insert(pair) {
            return Err(MapError::Duplicate);
        }
    }
}

#[cfg(kani)]
mod checks;

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{VarInt, consensus::deserialize_partial};

    #[test]
    fn fee_checks_counts_and_duplicates_before_preparing_inputs() {
        let spend = |_| -> Spend<u8, u8> { panic!("prepared an input before refusing") };
        let first_input = |_| None;
        assert_eq!(
            fee(1, 1, [].into_iter(), false, spend, first_input),
            Err(Refusal::NoOutputs)
        );
        assert_eq!(
            fee(1, 0, [0].into_iter(), false, spend, first_input),
            Err(Refusal::MapCount)
        );
        let prepare = |index| {
            assert_eq!(index, 0);
            Spend {
                txid: 0u8,
                sighash: None,
                previous: Some(Previous {
                    txid: 0,
                    outputs: 1,
                    spent: Some(Spent {
                        coin: Coin {
                            sats: 0,
                            script: 0u8,
                        },
                        taproot: false,
                    }),
                }),
                witness: None,
                redeem: None,
                witness_program: None,
            }
        };
        assert_eq!(
            fee(2, 2, [0].into_iter(), false, prepare, |index| (index == 1)
                .then_some(0)),
            Err(Refusal::Duplicate {
                index: 1,
                earlier: 0
            })
        );
    }

    fn agrees_with_bitcoin(bytes: &[u8]) {
        let expected = deserialize_partial::<VarInt>(bytes)
            .ok()
            .map(|(VarInt(n), len)| (n, len));
        assert_eq!(compact_size(bytes), expected, "{bytes:02x?}");
    }

    #[test]
    fn compact_size_matches_the_consensus_decoder() {
        // Every first byte, then the boundaries of each width with every truncation.
        for first in 0..=u8::MAX {
            agrees_with_bitcoin(&[first, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0]);
        }
        for n in [
            0u64,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            u64::MAX,
        ] {
            for width in [0xfdu8, 0xfe, 0xff] {
                let encoded = [&[width][..], &n.to_le_bytes()].concat();
                for len in 0..=encoded.len() {
                    agrees_with_bitcoin(&encoded[..len]);
                }
            }
        }
    }
}
