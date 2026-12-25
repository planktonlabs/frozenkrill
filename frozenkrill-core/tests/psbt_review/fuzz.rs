//! Randomized signing requests, each decided by the Lean oracle (proofs/Frozenkrill/Fuzz.lean)
//! and by the Rust code, which must agree.
//!
//! `oracle_fuzz` runs only on request, with FROZENKRILL_ORACLE naming the built
//! `frozenkrill_oracle`; see docs/proofs.md. `fuzz_regressions_match_oracle` replays the
//! checked-in cases and their oracle verdicts in every test run, without Lean.
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

use bitcoin::{
    Amount, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
    absolute::LockTime,
    consensus::Decodable,
    hashes::Hash,
    psbt::{Input, PsbtSighashType, raw::Key},
    secp256k1::{All, Secp256k1},
};
use frozenkrill_core::{
    psbt::{SigningPsbt, SigningWallet, validate_for_signing, verified_fee},
    wallet_description::{MultiSigWalletDescriptionV0, PsbtWallet, SingleSigWalletDescriptionV0},
};
use miniscript::psbt::PsbtExt;
use serde::{Deserialize, Serialize};

use super::{SEEDS, ScriptType, get_secp, multisig_of, transaction, v2_with, wallet_of};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
struct Coin {
    sats: u64,
    script: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Tx {
    outputs: Vec<Coin>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
struct Point {
    tx: u64,
    vout: u32,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
struct InputMap {
    previous: Option<u64>,
    witness: Option<Coin>,
    redeem: Option<u64>,
    witness_script: Option<u64>,
    sighash: Option<u32>,
    height: Option<u32>,
    time: Option<u32>,
}

/// A signing request in the oracle's terms. Scripts are numbers: see `Harness::script`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Case {
    txs: Vec<Tx>,
    points: Vec<Point>,
    inputs: Vec<InputMap>,
    outputs: Vec<Coin>,
    fallback: u32,
    flags: Option<u8>,
}

/// The guard's fee, the fee if signing is allowed, the version 2 locktime (none: decoding
/// refuses) and the modifiable flags after signing.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
struct Verdict {
    review: Option<u64>,
    signing: Option<u64>,
    lock: Option<u32>,
    locked: Option<u8>,
}

/// The receiving addresses that cases can spend from of each account that a test wallet signs for:
/// the SegWit and Taproot accounts of the multisig's first signer, and the Taproot multisig itself.
const OWN: u64 = 4;

/// The Taproot scripts of the generator: those of the two accounts, then foreign ones.
const TAPROOT: u64 = 2 * OWN + 4;

/// splitmix64: a small generator whose sequence doesn't depend on any crate version.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn index(&mut self, len: usize) -> usize {
        self.below(len as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.index(items.len())]
    }
}

/// Script numbers, as in the oracle: 3k is a base script (P2WPKH for even k, Taproot for odd
/// k), 3s + 1 is the P2SH of script s and 3s + 2 the P2WSH of script s.
fn p2sh(script: u64) -> u64 {
    3 * script + 1
}

fn p2wsh(script: u64) -> u64 {
    3 * script + 2
}

fn key(k: u64) -> u64 {
    6 * k
}

fn taproot(k: u64) -> u64 {
    6 * k + 3
}

/// The position in `Harness::own` of a script, if the test wallets have a key of it.
fn own_index(script: u64) -> Option<usize> {
    let k = script / 6;
    match script % 6 {
        0 if k < OWN => Some(k as usize),
        3 if k < 2 * OWN => Some((OWN + k) as usize),
        _ => None,
    }
}

/// Mostly small amounts, sometimes zero or near the limits of signed and unsigned 64 bits.
fn amount(rng: &mut Rng) -> u64 {
    match rng.below(32) {
        0 | 1 => 0,
        2 => 1,
        3 => 546,
        4 => (1 << 63) - 1 - rng.below(3),
        5 => 1 << 63,
        6 => u64::MAX - rng.below(3),
        7 => 1 << 62,
        8 => rng.next(),
        9..=14 => rng.below(2_100_000_000_000_000),
        15..=23 => rng.below(100_000_000),
        _ => rng.below(1_000_000),
    }
}

fn sighash(rng: &mut Rng) -> Option<u32> {
    match rng.below(20) {
        0..=7 => None,
        8..=12 => Some(1),
        13..=15 => Some(0),
        16 => Some(rng.pick(&[2, 3, 0x80, 0x81, 0x82, 0x83])),
        17 => Some(rng.pick(&[0x100, 0x101, 0x181, u32::MAX])),
        18 => Some(rng.below(256) as u32),
        _ => Some(rng.next() as u32),
    }
}

/// A small script for redeem or witness scripts and for mutations.
fn small_script(rng: &mut Rng) -> u64 {
    match rng.below(4) {
        0 => p2wsh(3 * rng.below(8)),
        1 => key(rng.below(8)),
        _ => 3 * rng.below(16),
    }
}

/// A spendable script with the redeem and witness scripts an honest updater would supply.
fn shape(rng: &mut Rng) -> (u64, Option<u64>, Option<u64>) {
    let w = small_script(rng);
    match rng.below(9) {
        0 | 1 => (key(rng.below(OWN)), None, None),
        2 => (key(OWN + rng.below(4)), None, None),
        3 => (taproot(rng.below(TAPROOT)), None, None),
        4 => (p2wsh(w), None, Some(w)),
        5 => (p2sh(p2wsh(w)), Some(p2wsh(w)), Some(w)),
        // Nested P2WSH without the redeem script, which the guard accepts.
        6 => (p2sh(p2wsh(w)), None, Some(w)),
        7 => {
            let k = key(rng.below(OWN + 4));
            (p2sh(k), Some(k), None)
        }
        _ => (p2sh(w), Some(w), None),
    }
}

/// Outputs that spend the honest input amounts with a small, zero or negative fee, or
/// arbitrary amounts.
fn outputs(rng: &mut Rng, spent: u128) -> Vec<Coin> {
    let count = rng.below(9) as usize;
    let script = |rng: &mut Rng| key(rng.below(12));
    if count == 0 || rng.chance(20) {
        return (0..count)
            .map(|_| Coin {
                sats: amount(rng),
                script: script(rng),
            })
            .collect();
    }
    let fee = match rng.below(5) {
        0 => 0,
        1 => 1,
        2 => rng.below(10_000) as u128,
        3 => spent,
        _ => u128::MAX,
    };
    // u128::MAX stands for a fee of -1: the outputs spend one more than the inputs.
    let mut left = if fee == u128::MAX {
        spent + 1
    } else {
        spent.saturating_sub(fee)
    };
    let mut coins = Vec::with_capacity(count);
    for i in 0..count {
        let most = left.min(u128::from(u64::MAX));
        let sats = if i + 1 == count {
            most
        } else {
            u128::from(rng.next()) % (most + 1)
        };
        left -= sats;
        coins.push(Coin {
            sats: sats as u64,
            script: script(rng),
        });
    }
    coins
}

fn mutate(rng: &mut Rng, case: &mut Case) {
    let i = rng.index(case.points.len());
    let txs = case.txs.len() as u64;
    let kind = rng.below(15);
    if kind < 4 {
        match kind {
            0 => case.points[i].tx = txs + rng.below(2),
            1 => case.points[i].vout = rng.below(4) as u32,
            2 => case.points[i] = case.points[rng.index(case.points.len())],
            _ => {
                let point = case.points[i];
                if let Some(coin) = case
                    .txs
                    .get_mut(point.tx as usize)
                    .and_then(|tx| tx.outputs.get_mut(point.vout as usize))
                {
                    if rng.chance(50) {
                        coin.sats = amount(rng);
                    } else if rng.chance(50) {
                        coin.script = taproot(rng.below(TAPROOT));
                    } else {
                        coin.script = small_script(rng);
                    }
                }
            }
        }
        return;
    }
    if case.inputs.is_empty() {
        return;
    }
    let maps = case.inputs.len();
    let m = rng.index(maps);
    let input = &mut case.inputs[m];
    match kind {
        4 => input.previous = None,
        5 => input.previous = Some(rng.below(txs)),
        6 => {
            if let Some(w) = &mut input.witness {
                w.sats = match rng.below(3) {
                    0 => w.sats.wrapping_add(1),
                    1 => w.sats.wrapping_sub(1),
                    _ => amount(rng),
                };
            }
        }
        7 => {
            if let Some(w) = &mut input.witness {
                w.script = small_script(rng);
            }
        }
        8 => input.witness = None,
        9 => {
            input.redeem = match rng.below(3) {
                0 => None,
                1 => input.witness_script.map(p2wsh),
                _ => Some(small_script(rng)),
            }
        }
        10 => input.witness_script = rng.chance(50).then(|| small_script(rng)),
        11 => input.sighash = sighash(rng),
        12 => {
            // A duplicate outpoint, with the same map or its own.
            if m < case.points.len() {
                case.points[m] = case.points[rng.index(case.points.len())];
            }
            if rng.chance(50) {
                case.inputs[m] = case.inputs[rng.index(maps)];
            }
        }
        13 => case.inputs.swap(m, rng.index(maps)),
        _ => {
            if rng.chance(50) {
                case.inputs.pop();
            } else {
                case.inputs.push(case.inputs[m]);
            }
        }
    }
}

fn locktimes(rng: &mut Rng, input: &mut InputMap) {
    if rng.chance(10) {
        input.height = Some(match rng.below(6) {
            0 => 1,
            1 => 499_999_999,
            2 => 0,
            3 => 500_000_000,
            _ => 1 + rng.below(1_000_000) as u32,
        });
    }
    if rng.chance(10) {
        input.time = Some(match rng.below(5) {
            0 => 500_000_000,
            1 => u32::MAX,
            2 => 499_999_999,
            _ => 500_000_000 + rng.below(1_000_000_000) as u32,
        });
    }
}

/// The request for one seed: 1 to 8 inputs spending outputs of up to 8 previous
/// transactions, 0 to 8 outputs, then up to three mutations. In one of five requests almost
/// every input spends Taproot and half of them leave out the previous transaction.
fn generate(seed: u64) -> Case {
    let mut rng = Rng(seed);
    let mut case = Case {
        txs: vec![],
        points: vec![],
        inputs: vec![],
        outputs: vec![],
        fallback: match rng.below(5) {
            0 => 0,
            1 => rng.below(500_000_000) as u32,
            2 => 500_000_000 + rng.below(1_000_000) as u32,
            3 => u32::MAX,
            _ => rng.next() as u32,
        },
        flags: rng.chance(70).then(|| rng.below(256) as u8),
    };
    let mut spent = 0u128;
    let mostly_taproot = rng.chance(20);
    for _ in 0..1 + rng.below(8) {
        let (script, redeem, witness_script) = if mostly_taproot && rng.chance(95) {
            (taproot(rng.below(TAPROOT)), None, None)
        } else {
            shape(&mut rng)
        };
        let coin = Coin {
            sats: amount(&mut rng),
            script,
        };
        spent += u128::from(coin.sats);
        let tx = if !case.txs.is_empty() && rng.chance(30) {
            rng.index(case.txs.len())
        } else {
            case.txs.push(Tx { outputs: vec![] });
            case.txs.len() - 1
        };
        for _ in 0..rng.pick(&[0, 0, 1, 2]) {
            let other = Coin {
                sats: amount(&mut rng),
                script: key(rng.below(12)),
            };
            case.txs[tx].outputs.push(other);
        }
        case.points.push(Point {
            tx: tx as u64,
            vout: case.txs[tx].outputs.len() as u32,
        });
        case.txs[tx].outputs.push(coin);
        let previous = (!mostly_taproot || rng.chance(50)).then_some(tx as u64);
        let mut input = InputMap {
            previous,
            witness: (previous.is_none() || rng.chance(80)).then_some(coin),
            redeem,
            witness_script,
            sighash: sighash(&mut rng),
            ..Default::default()
        };
        locktimes(&mut rng, &mut input);
        case.inputs.push(input);
    }
    case.outputs = outputs(&mut rng, spent);
    if rng.chance(50) {
        for _ in 0..1 + rng.below(3) {
            mutate(&mut rng, &mut case);
        }
    }
    case
}

/// Builds the real scripts, transactions and key origins of a case.
struct Harness {
    secp: Secp256k1<All>,
    /// A 2-of-3 Taproot multisig with two signers. It must sign only for itself, though their root
    /// keys could sign for their accounts too.
    multisig: MultiSigWalletDescriptionV0,
    /// The first signer alone, which signs for all of its keys.
    signer: SingleSigWalletDescriptionV0,
    /// Scripts the wallets can sign for, each with an input map holding its key origins and the
    /// number of signatures to expect.
    own: Vec<(ScriptBuf, Input, Signatures)>,
}

/// How many signatures each test wallet makes.
#[derive(Clone, Copy, Default, Debug)]
struct Signatures {
    multisig: usize,
    signer: usize,
}

impl Harness {
    fn new() -> anyhow::Result<Self> {
        let secp = get_secp(&mut rand::rng());
        let multisig = multisig_of(ScriptType::Taproot, &[0, 1], &secp)?;
        let segwit = wallet_of(SEEDS[0], ScriptType::SegwitNative, &secp)?;
        let signer = wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?;
        let mut own = vec![];
        for (descriptor, by_multisig) in [
            (segwit.receiving_singlesig_output_descriptor()?.into(), 0),
            (signer.receiving_singlesig_output_descriptor()?.into(), 0),
            (multisig.receiving_descriptor.clone(), 2),
        ] {
            let signatures = Signatures {
                multisig: by_multisig,
                signer: 1,
            };
            for index in 0..OWN as u32 {
                let derived = descriptor.at_derivation_index(index)?;
                let script = derived.script_pubkey();
                let mut psbt = Psbt::from_unsigned_tx(transaction(
                    vec![TxIn::default()],
                    vec![(script.clone(), 1)],
                ))?;
                psbt.inputs[0].witness_utxo = Some(TxOut {
                    value: Amount::ONE_SAT,
                    script_pubkey: script.clone(),
                });
                psbt.update_input_with_descriptor(0, &derived)?;
                own.push((script, psbt.inputs.remove(0), signatures));
            }
        }
        Ok(Self {
            secp,
            multisig,
            signer,
            own,
        })
    }

    fn script(&self, n: u64) -> ScriptBuf {
        let padded = |k: u64, len: usize| {
            let mut bytes = vec![0u8; len];
            bytes[..8].copy_from_slice(&k.to_le_bytes());
            bytes
        };
        match n % 3 {
            1 => self.script(n / 3).to_p2sh(),
            2 => self.script(n / 3).to_p2wsh(),
            _ => {
                let k = n / 6;
                if let Some(own) = own_index(n) {
                    self.own[own].0.clone()
                } else if n / 3 % 2 == 1 {
                    ScriptBuf::from_bytes([&[0x51, 0x20][..], &padded(k, 32)].concat())
                } else {
                    let hash = padded(k, 20).try_into().expect("20 bytes");
                    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(hash))
                }
            }
        }
    }

    fn txout(&self, coin: &Coin) -> TxOut {
        TxOut {
            value: Amount::from_sat(coin.sats),
            script_pubkey: self.script(coin.script),
        }
    }

    /// The PSBT of a case, and how many signatures the test wallets must make: one for each input
    /// map and key origin of their own.
    fn build(&self, case: &Case) -> anyhow::Result<(Psbt, Signatures)> {
        // Previous transaction n spends a different made-up output, so IDs differ.
        let previous: Vec<Transaction> = case
            .txs
            .iter()
            .enumerate()
            .map(|(n, tx)| Transaction {
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::all_zeros(), n as u32),
                    ..Default::default()
                }],
                output: tx.outputs.iter().map(|coin| self.txout(coin)).collect(),
                ..transaction(vec![], vec![])
            })
            .collect();
        let txid = |n: u64| match previous.get(n as usize) {
            Some(tx) => tx.compute_txid(),
            None => {
                let mut unknown = [0xee; 32];
                unknown[..8].copy_from_slice(&n.to_le_bytes());
                Txid::from_byte_array(unknown)
            }
        };
        let inputs = case
            .points
            .iter()
            .map(|point| TxIn {
                previous_output: OutPoint::new(txid(point.tx), point.vout),
                ..Default::default()
            })
            .collect();
        let outputs = case
            .outputs
            .iter()
            .map(|coin| (self.script(coin.script), coin.sats))
            .collect();
        let mut psbt = Psbt::from_unsigned_tx(transaction(inputs, outputs))?;
        psbt.unsigned_tx.lock_time = LockTime::from_consensus(case.fallback);
        let mut owned = Signatures::default();
        psbt.inputs = case
            .inputs
            .iter()
            .enumerate()
            .map(|(index, map)| {
                let non_witness_utxo = map.previous.and_then(|n| previous.get(n as usize).cloned());
                // The claimed coin, or the one the previous transaction has at the spent index.
                let spent = map.witness.map(|coin| coin.script).or_else(|| {
                    let point = case.points.get(index)?;
                    let tx = case.txs.get(map.previous? as usize)?;
                    Some(tx.outputs.get(point.vout as usize)?.script)
                });
                let origin = match spent.and_then(own_index) {
                    Some(own) => {
                        let (_, origin, signatures) = &self.own[own];
                        owned.multisig += signatures.multisig;
                        owned.signer += signatures.signer;
                        origin.clone()
                    }
                    None => Input::default(),
                };
                Input {
                    non_witness_utxo,
                    witness_utxo: map.witness.map(|coin| self.txout(&coin)),
                    redeem_script: map.redeem.map(|n| self.script(n)),
                    witness_script: map.witness_script.map(|n| self.script(n)),
                    sighash_type: map.sighash.map(PsbtSighashType::from_u32),
                    ..origin
                }
            })
            .collect();
        Ok((psbt, owned))
    }

    /// The case encoded as PSBT version 2, with its required locktimes and flags.
    fn v2(&self, case: &Case, psbt: &Psbt) -> anyhow::Result<Vec<u8>> {
        let mut psbt = psbt.clone();
        for (input, map) in psbt.inputs.iter_mut().zip(&case.inputs) {
            for (type_value, value) in [(0x11, map.time), (0x12, map.height)] {
                if let Some(n) = value {
                    let key = Key {
                        type_value,
                        key: vec![],
                    };
                    input.unknown.insert(key, n.to_le_bytes().to_vec());
                }
            }
        }
        v2_with(&psbt, case.flags)
    }

    /// Checks one case against the oracle's verdict in memory, as PSBT version 0 and as
    /// version 2, then signs with each wallet. Returns the signatures made.
    fn check(&self, case: &Case, verdict: &Verdict) -> Result<Signatures, String> {
        let (psbt, owned) = self.build(case).map_err(|e| format!("building: {e:#}"))?;
        compare("in memory", &psbt, verdict)?;
        if case.points.len() != case.inputs.len() {
            // The wire format has exactly one input map per input.
            let sign = |wallet: &dyn PsbtWallet, owned| {
                let result = wallet.sign_psbt(&mut psbt.clone(), &self.secp);
                signs("in memory", result, verdict, owned)
            };
            return Ok(Signatures {
                multisig: sign(&self.multisig, owned.multisig)?,
                signer: sign(&self.signer, owned.signer)?,
            });
        }
        let v0_bytes = psbt.serialize();
        let v0 =
            SigningPsbt::from_bytes(&v0_bytes).map_err(|e| format!("version 0 refused: {e:#}"))?;
        if v0.version() != 0 {
            return Err("version 0 decoded as another version".into());
        }
        compare("version 0", v0.as_psbt(), verdict)?;
        let signed = self.sign(&v0_bytes, verdict, owned, None)?;
        let bytes = self
            .v2(case, &psbt)
            .map_err(|e| format!("encoding: {e:#}"))?;
        match (SigningPsbt::from_bytes(&bytes), verdict.lock) {
            (Err(_), None) => Ok(signed),
            (Err(e), Some(_)) => Err(format!("version 2 refused: {e:#}")),
            (Ok(_), None) => Err("version 2 decoded, but the oracle refuses it".into()),
            (Ok(v2), Some(lock)) => {
                let actual = v2.as_psbt().unsigned_tx.lock_time.to_consensus_u32();
                if v2.version() != 2 || actual != lock {
                    return Err(format!("version 2 locktime {actual}, oracle {lock}"));
                }
                compare("version 2", v2.as_psbt(), verdict)?;
                self.sign(&bytes, verdict, owned, Some(case.flags))?;
                Ok(signed)
            }
        }
    }

    /// Signs a request with each wallet by itself.
    fn sign(
        &self,
        request: &[u8],
        verdict: &Verdict,
        owned: Signatures,
        flags: Option<Option<u8>>,
    ) -> Result<Signatures, String> {
        let multisig = self.sign_with(&self.multisig, request, verdict, owned.multisig, flags);
        let signer = self.sign_with(&self.signer, request, verdict, owned.signer, flags);
        Ok(Signatures {
            multisig: multisig.map_err(|e| format!("multisig, {e}"))?,
            signer: signer.map_err(|e| format!("signer, {e}"))?,
        })
    }

    /// Decodes a request and signs it: refused requests stay unchanged, and version 2 flags lose
    /// bits 0 and 1 exactly when a signature is added.
    fn sign_with(
        &self,
        wallet: &impl SigningWallet,
        request: &[u8],
        verdict: &Verdict,
        owned: usize,
        flags: Option<Option<u8>>,
    ) -> Result<usize, String> {
        let mut request = SigningPsbt::from_bytes(request).map_err(|e| format!("{e:#}"))?;
        let before = request.serialize();
        let label = format!("version {}", request.version());
        let result = request.sign(wallet, &self.secp);
        let signed = signs(&label, result, verdict, owned)?;
        let after = request.serialize();
        if signed == 0 && after != before {
            return Err(format!("{label}: changed without a signature"));
        }
        // What was written has every signature
        let reread = SigningPsbt::from_bytes(&after).map_err(|e| format!("{label}: {e:#}"))?;
        if reread.as_psbt().inputs != request.as_psbt().inputs {
            return Err(format!("{label}: signatures lost when saving"));
        }
        if let Some(flags) = flags {
            let expected = if signed > 0 { verdict.locked } else { flags };
            let actual = global_flags(&after).map_err(|e| format!("{label}: {e:#}"))?;
            if actual != expected {
                return Err(format!("{label}: flags {actual:?}, expected {expected:?}"));
            }
        }
        Ok(signed)
    }
}

/// The review verdict and the signing verdict of the Rust guard.
fn compare(label: &str, psbt: &Psbt, verdict: &Verdict) -> Result<(), String> {
    let review = verified_fee(psbt);
    let fee = review.as_ref().ok().map(|fee| fee.to_sat());
    if fee != verdict.review {
        let error = review.err().map(|e| e.to_string()).unwrap_or_default();
        return Err(format!(
            "{label}: review fee {fee:?}, oracle {:?} {error}",
            verdict.review
        ));
    }
    let signing = validate_for_signing(psbt);
    // The public signing guard returns unit. Once it accepts, its fee is the verified fee.
    let signing_fee_matches = verdict.signing.is_none_or(|expected| fee == Some(expected));
    if signing.is_ok() != verdict.signing.is_some() || !signing_fee_matches {
        let error = signing
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        return Err(format!(
            "{label}: signing allowed {}, verified fee {fee:?}, oracle signing fee {:?} {error}",
            signing.is_ok(),
            verdict.signing
        ));
    }
    Ok(())
}

/// A signing result must follow the signing verdict, with every signature of the wallet.
fn signs(
    label: &str,
    result: anyhow::Result<usize>,
    verdict: &Verdict,
    owned: usize,
) -> Result<usize, String> {
    match (result, verdict.signing) {
        (Ok(signed), Some(_)) if signed == owned => Ok(signed),
        (Ok(signed), Some(_)) => Err(format!(
            "{label}: made {signed} signatures, expected {owned}"
        )),
        (Ok(_), None) => Err(format!("{label}: signed, but the oracle refuses")),
        (Err(e), Some(_)) => Err(format!("{label}: signing refused: {e:#}")),
        (Err(_), None) => Ok(0),
    }
}

/// The modifiable flags in a version 2 PSBT's global map.
fn global_flags(bytes: &[u8]) -> anyhow::Result<Option<u8>> {
    let mut global = &bytes[5..];
    loop {
        let key = Vec::<u8>::consensus_decode(&mut global)?;
        if key.is_empty() {
            return Ok(None);
        }
        let value = Vec::<u8>::consensus_decode(&mut global)?;
        if key == [6] {
            anyhow::ensure!(value.len() == 1, "flags of {} bytes", value.len());
            return Ok(Some(value[0]));
        }
    }
}

/// A running `frozenkrill_oracle fuzz`, one JSON case per line in and one verdict out.
struct Oracle {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Oracle {
    fn start(path: &str) -> anyhow::Result<Self> {
        let mut child = Command::new(path)
            .arg("fuzz")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take().expect("piped stdin");
        let output = BufReader::new(child.stdout.take().expect("piped stdout"));
        Ok(Self {
            child,
            input,
            output,
        })
    }

    fn verdict(&mut self, case: &Case) -> anyhow::Result<Verdict> {
        writeln!(self.input, "{}", serde_json::to_string(case)?)?;
        self.input.flush()?;
        let mut line = String::new();
        anyhow::ensure!(self.output.read_line(&mut line)? > 0, "the oracle exited");
        let answer: serde_json::Value = serde_json::from_str(&line)?;
        // A missing field would read as a refusal, so require all of them.
        for field in ["review", "signing", "lock", "locked"] {
            anyhow::ensure!(answer.get(field).is_some(), "oracle answered {line}");
        }
        Ok(serde_json::from_value(answer)?)
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Smaller variants of a case, tried in order by `shrink`.
fn simpler(case: &Case) -> Vec<Case> {
    let mut out = vec![];
    let mut push = |change: &dyn Fn(&mut Case)| {
        let mut smaller = case.clone();
        change(&mut smaller);
        if smaller != *case {
            out.push(smaller);
        }
    };
    for i in 0..case.points.len().max(case.inputs.len()) {
        push(&|c: &mut Case| {
            if i < c.points.len() && i < c.inputs.len() {
                c.points.remove(i);
                c.inputs.remove(i);
            }
        });
        push(&|c: &mut Case| {
            if i < c.points.len() {
                c.points.remove(i);
            }
        });
        push(&|c: &mut Case| {
            if i < c.inputs.len() {
                c.inputs.remove(i);
            }
        });
    }
    for i in 0..case.outputs.len() {
        push(&|c: &mut Case| {
            c.outputs.remove(i);
        });
        push(&|c: &mut Case| c.outputs[i].sats = 0);
        push(&|c: &mut Case| c.outputs[i].sats /= 2);
    }
    for i in 0..case.inputs.len() {
        push(&|c: &mut Case| c.inputs[i].witness = None);
        push(&|c: &mut Case| c.inputs[i].redeem = None);
        push(&|c: &mut Case| c.inputs[i].witness_script = None);
        push(&|c: &mut Case| c.inputs[i].sighash = None);
        push(&|c: &mut Case| c.inputs[i].height = None);
        push(&|c: &mut Case| c.inputs[i].time = None);
        push(&|c: &mut Case| c.inputs[i].previous = None);
    }
    // Dropping the last transaction or output keeps the indexes of the others.
    push(&|c: &mut Case| {
        c.txs.pop();
    });
    for t in 0..case.txs.len() {
        push(&|c: &mut Case| {
            c.txs[t].outputs.pop();
        });
        for o in 0..case.txs[t].outputs.len() {
            push(&|c: &mut Case| c.txs[t].outputs[o].sats = 0);
            push(&|c: &mut Case| c.txs[t].outputs[o].sats /= 2);
            push(&|c: &mut Case| c.txs[t].outputs[o].script = 0);
        }
    }
    for i in 0..case.points.len() {
        push(&|c: &mut Case| c.points[i].vout = 0);
    }
    push(&|c: &mut Case| c.flags = None);
    push(&|c: &mut Case| c.fallback = 0);
    out
}

/// The smallest variant found that still disagrees with the oracle, with its verdict.
fn shrink(
    harness: &Harness,
    oracle: &mut Oracle,
    mut case: Case,
    mut verdict: Verdict,
) -> anyhow::Result<(Case, Verdict)> {
    'progress: loop {
        for candidate in simpler(&case) {
            if candidate.points.is_empty() {
                continue;
            }
            let answer = oracle.verdict(&candidate)?;
            if harness.check(&candidate, &answer).is_err() {
                (case, verdict) = (candidate, answer);
                continue 'progress;
            }
        }
        return Ok((case, verdict));
    }
}

fn env_number(name: &str) -> Option<u64> {
    std::env::var(name).ok().map(|v| {
        v.parse()
            .unwrap_or_else(|_| panic!("{name} must be a number"))
    })
}

#[derive(Default, Debug)]
struct Counts {
    cases: u64,
    review_accepted: u64,
    signing_accepted: u64,
    refused_only_for_signing: u64,
    v2_refused: u64,
    signed_by_multisig: u64,
    signed_by_signer: u64,
    witness_only: u64,
}

#[test]
#[ignore = "needs FROZENKRILL_ORACLE, the built Lean oracle; see docs/proofs.md"]
fn oracle_fuzz() -> anyhow::Result<()> {
    let path = std::env::var("FROZENKRILL_ORACLE")
        .expect("FROZENKRILL_ORACLE must name proofs/.lake/build/bin/frozenkrill_oracle");
    let seed = env_number("FROZENKRILL_FUZZ_SEED").unwrap_or_else(rand::random);
    let limit = env_number("FROZENKRILL_FUZZ_CASES").unwrap_or(u64::MAX);
    let seconds = env_number("FROZENKRILL_FUZZ_SECONDS").unwrap_or(60);
    println!("seed {seed}, up to {limit} cases or {seconds} s");
    let harness = Harness::new()?;
    let mut oracle = Oracle::start(&path)?;
    let start = Instant::now();
    let mut counts = Counts::default();
    while counts.cases < limit && start.elapsed() < Duration::from_secs(seconds) {
        let case_seed = seed.wrapping_add(counts.cases);
        let case = generate(case_seed);
        let verdict = oracle.verdict(&case)?;
        let signed = match harness.check(&case, &verdict) {
            Ok(signed) => signed,
            Err(problem) => {
                let (small, small_verdict) = shrink(&harness, &mut oracle, case, verdict)?;
                let reason = harness.check(&small, &small_verdict).unwrap_err();
                panic!(
                    "case seed {case_seed} disagrees with the oracle: {problem}\n\
                 Rerun with FROZENKRILL_FUZZ_SEED={case_seed} FROZENKRILL_FUZZ_CASES=1.\n\
                 Minimized ({reason}):\n{}\nOracle verdict: {}",
                    serde_json::to_string(&small)?,
                    serde_json::to_string(&small_verdict)?
                );
            }
        };
        counts.cases += 1;
        counts.review_accepted += u64::from(verdict.review.is_some());
        counts.signing_accepted += u64::from(verdict.signing.is_some());
        counts.refused_only_for_signing +=
            u64::from(verdict.review.is_some() && verdict.signing.is_none());
        counts.v2_refused += u64::from(verdict.lock.is_none());
        counts.signed_by_multisig += u64::from(signed.multisig > 0);
        counts.signed_by_signer += u64::from(signed.signer > 0);
        counts.witness_only += u64::from(
            verdict.signing.is_some() && case.inputs.iter().any(|i| i.previous.is_none()),
        );
    }
    println!("{counts:?} in {:.1} s", start.elapsed().as_secs_f64());
    if counts.cases >= 10_000 {
        // Each kind of verdict must keep showing up, or the generator has drifted.
        for (name, n) in [
            ("review accepted", counts.review_accepted),
            ("refused only for signing", counts.refused_only_for_signing),
            ("version 2 refused", counts.v2_refused),
            ("signed by the multisig", counts.signed_by_multisig),
            ("signed by its signer alone", counts.signed_by_signer),
            (
                "accepted without a previous transaction",
                counts.witness_only,
            ),
        ] {
            assert!(n * 100 >= counts.cases, "only {n} cases {name}");
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Regression {
    name: String,
    case: Case,
    verdict: Verdict,
}

#[test]
fn fuzz_regressions_match_oracle() -> anyhow::Result<()> {
    let harness = Harness::new()?;
    let mut count = 0;
    for line in include_str!("../data/fuzz.jsonl").lines() {
        let regression: Regression = serde_json::from_str(line)?;
        if let Err(problem) = harness.check(&regression.case, &regression.verdict) {
            panic!("{}: {problem}", regression.name);
        }
        count += 1;
    }
    assert!(count > 0);
    Ok(())
}
