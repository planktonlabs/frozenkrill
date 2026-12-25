use std::collections::BTreeMap;

use anyhow::{Context, anyhow, ensure};
use bitcoin::{
    Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, VarInt, absolute,
    consensus::{Decodable, Encodable, deserialize, deserialize_partial},
    ecdsa,
    hashes::Hash,
    psbt::{Input, raw::Key},
    taproot,
};

use super::{
    musig2::{PARTIAL_SIGNATURE, PUBLIC_NONCE},
    policy::{self, ItemError, MapError},
};

pub(super) const MAGIC: &[u8] = b"psbt\xff";

const UNSIGNED_TX: u8 = 0x00;
const TX_VERSION: u8 = 0x02;
const FALLBACK_LOCKTIME: u8 = 0x03;
const INPUT_COUNT: u8 = 0x04;
const OUTPUT_COUNT: u8 = 0x05;
const TX_MODIFIABLE: u8 = 0x06;
const PSBT_VERSION: u8 = 0xfb;
const PROPRIETARY: u8 = 0xfc;

const PARTIAL_SIG: u8 = 0x02;
const PREVIOUS_TXID: u8 = 0x0e;
const OUTPUT_INDEX: u8 = 0x0f;
const SEQUENCE: u8 = 0x10;
const REQUIRED_TIME: u8 = 0x11;
const REQUIRED_HEIGHT: u8 = 0x12;
const TAP_KEY_SIG: u8 = 0x13;
const TAP_SCRIPT_SIG: u8 = 0x14;

const AMOUNT: u8 = 0x03;
const SCRIPT: u8 = 0x04;

/// Keys are split at their first wire byte. For types above 0xfc the rest of the
/// CompactSize type stays in the key bytes, so unknown extended types round-trip.
type Map = BTreeMap<Key, Vec<u8>>;

pub(super) struct V2 {
    global: Map,
    inputs: Vec<Map>,
    outputs: Vec<Map>,
}

impl V2 {
    pub(super) fn decode(
        bytes: &[u8],
        v0_error: bitcoin::psbt::Error,
    ) -> anyhow::Result<(Psbt, Self)> {
        let mut bytes = bytes.strip_prefix(MAGIC).context("invalid PSBT header")?;
        let global = read_map(&mut bytes).context("global map")?;
        let version = field::<u32>(&global, PSBT_VERSION, "PSBT version")?.unwrap_or(0);
        if version == 0 {
            return Err(v0_error.into());
        }
        ensure!(version == 2, "unsupported PSBT version {version}");
        ensure!(
            !global.keys().any(|key| key.type_value == UNSIGNED_TX),
            "version 2 forbids the global unsigned transaction"
        );

        let version = required(&global, TX_VERSION, "transaction version")?;
        let fallback = field(&global, FALLBACK_LOCKTIME, "fallback locktime")?.unwrap_or(0);
        let VarInt(inputs) = required(&global, INPUT_COUNT, "input count")?;
        let VarInt(outputs) = required(&global, OUTPUT_COUNT, "output count")?;
        field::<u8>(&global, TX_MODIFIABLE, "transaction modifiable flags")?;
        ensure!(
            inputs.saturating_add(outputs) <= bytes.len() as u64,
            "input and output counts exceed the PSBT data"
        );
        let mut v2 = Self {
            global,
            inputs: Vec::new(),
            outputs: Vec::new(),
        };
        let mut tx = Transaction {
            version,
            lock_time: absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        // None means an input ruled out this locktime type.
        let mut height = Some(0);
        let mut time = Some(0);
        for index in 0..inputs {
            let map = read_map(&mut bytes).with_context(|| format!("input map {index}"))?;
            let (input, required_height, required_time) =
                tx_input(&map).with_context(|| format!("input {index}"))?;
            tx.input.push(input);
            if required_height.is_some() || required_time.is_some() {
                height = height.zip(required_height).map(|(a, b)| a.max(b));
                time = time.zip(required_time).map(|(a, b)| a.max(b));
            }
            v2.inputs.push(map);
        }
        let locktime = height
            .or(time)
            .context("inputs require incompatible height and time locktimes")?;
        tx.lock_time =
            absolute::LockTime::from_consensus(if locktime == 0 { fallback } else { locktime });
        for index in 0..outputs {
            let map = read_map(&mut bytes).with_context(|| format!("output map {index}"))?;
            tx.output
                .push(tx_output(&map).with_context(|| format!("output {index}"))?);
            v2.outputs.push(map);
        }
        ensure!(bytes.is_empty(), "extra data after the declared PSBT maps");

        Ok((v2.to_v0(tx)?, v2))
    }

    fn to_v0(&self, tx: Transaction) -> anyhow::Result<Psbt> {
        let mut bytes = MAGIC.to_vec();
        // Use legacy transaction serialization even for a zero-input Creator PSBT.
        let mut unsigned_tx = Vec::new();
        tx.version.consensus_encode(&mut unsigned_tx)?;
        tx.input.consensus_encode(&mut unsigned_tx)?;
        tx.output.consensus_encode(&mut unsigned_tx)?;
        tx.lock_time.consensus_encode(&mut unsigned_tx)?;
        write_pair(&unkeyed(UNSIGNED_TX), &unsigned_tx, &mut bytes);
        // Keep opaque fields in the original maps. The typed parser models key
        // types and proprietary subtypes as u8, and doesn't need them for signing.
        write_map(&self.global, &mut bytes, |t| {
            t < PROPRIETARY && t != PSBT_VERSION && !(TX_VERSION..=TX_MODIFIABLE).contains(&t)
        });
        for map in &self.inputs {
            write_map(map, &mut bytes, |t| {
                t < PROPRIETARY && !(PREVIOUS_TXID..=REQUIRED_HEIGHT).contains(&t)
            });
        }
        for map in &self.outputs {
            write_map(map, &mut bytes, |t| {
                t < PROPRIETARY && t != AMOUNT && t != SCRIPT
            });
        }
        let psbt = Psbt::deserialize(&bytes).context("invalid shared PSBT fields")?;
        ensure!(
            psbt.xpub
                .iter()
                .all(|(xpub, (_, path))| path.len() == usize::from(xpub.depth)),
            "global extended public key depth does not match its derivation path"
        );
        Ok(psbt)
    }

    pub(super) fn record_signatures(&mut self, psbt: &Psbt) {
        // SIGHASH_ALL commits to all inputs and outputs. Keep Has SIGHASH_SINGLE
        // for any other signer's signatures, and preserve all unassigned bits.
        if let Some(flags) = self.global.get_mut(&unkeyed(TX_MODIFIABLE)) {
            flags[0] &= !0b11;
        }
        for (map, input) in self.inputs.iter_mut().zip(&psbt.inputs) {
            for (key, sig) in &input.partial_sigs {
                let key = Key {
                    type_value: PARTIAL_SIG,
                    key: key.to_bytes(),
                };
                if map
                    .get(&key)
                    .and_then(|old| ecdsa::Signature::from_slice(old).ok())
                    != Some(*sig)
                {
                    map.insert(key, sig.to_vec());
                }
            }
            if let Some(sig) = key_path_signature(input) {
                record_taproot(map, unkeyed(TAP_KEY_SIG), sig);
            }
            for ((public_key, leaf_hash), sig) in &input.tap_script_sigs {
                let key = Key {
                    type_value: TAP_SCRIPT_SIG,
                    key: [public_key.serialize(), leaf_hash.to_byte_array()].concat(),
                };
                record_taproot(map, key, *sig);
            }
        }
    }

    /// Adds the new public nonces and signatures of a MuSig2 round. Only the signatures commit to
    /// the transaction, so the first round leaves the flags as they are.
    pub(super) fn record_musig2(&mut self, psbt: &Psbt) {
        let mut signed = false;
        for (map, input) in self.inputs.iter_mut().zip(&psbt.inputs) {
            for (key, value) in &input.unknown {
                if matches!(key.type_value, PUBLIC_NONCE | PARTIAL_SIGNATURE)
                    && map.get(key) != Some(value)
                {
                    map.insert(key.clone(), value.clone());
                    signed |= key.type_value == PARTIAL_SIGNATURE;
                }
            }
        }
        if signed {
            self.record_signatures(psbt);
        }
    }

    pub(super) fn serialize(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        for map in std::iter::once(&self.global)
            .chain(&self.inputs)
            .chain(&self.outputs)
        {
            write_map(map, &mut bytes, |_| true);
        }
        bytes
    }
}

/// Writes a signature unless the map already has it, perhaps in another signer's malformed bytes.
fn record_taproot(map: &mut Map, key: Key, sig: taproot::Signature) {
    if map
        .get(&key)
        .and_then(|old| taproot::Signature::from_slice(old).ok())
        != Some(sig)
    {
        map.insert(key, sig.to_vec());
    }
}

// A function of its own so that the `record_flags` harness can leave it out.
fn key_path_signature(input: &Input) -> Option<taproot::Signature> {
    input.tap_key_sig
}

fn unkeyed(type_value: u8) -> Key {
    Key {
        type_value,
        key: Vec::new(),
    }
}

fn value<'a>(map: &'a Map, ty: u8, name: &str) -> anyhow::Result<Option<&'a [u8]>> {
    let key = unkeyed(ty);
    let mut entries = map.range(key..);
    match entries.next() {
        Some((first, data)) if first.type_value == ty => {
            ensure!(
                first.key.is_empty()
                    && entries.next().is_none_or(|(next, _)| next.type_value != ty),
                "unexpected key data for {name}"
            );
            Ok(Some(data))
        }
        _ => Ok(None),
    }
}

fn field<T: Decodable>(map: &Map, ty: u8, name: &str) -> anyhow::Result<Option<T>> {
    value(map, ty, name)?
        .map(|data| deserialize(data).with_context(|| format!("invalid {name}")))
        .transpose()
}

fn required<T: Decodable>(map: &Map, ty: u8, name: &str) -> anyhow::Result<T> {
    field(map, ty, name)?.with_context(|| format!("missing {name}"))
}

fn tx_input(map: &Map) -> anyhow::Result<(TxIn, Option<u32>, Option<u32>)> {
    let input = TxIn {
        previous_output: OutPoint {
            txid: required(map, PREVIOUS_TXID, "previous transaction ID")?,
            vout: required(map, OUTPUT_INDEX, "previous output index")?,
        },
        sequence: field(map, SEQUENCE, "sequence")?.unwrap_or(Sequence::MAX),
        ..TxIn::default()
    };
    let height = field(map, REQUIRED_HEIGHT, "required height locktime")?;
    let time = field(map, REQUIRED_TIME, "required time locktime")?;
    ensure!(
        height.is_none_or(|n| (1..absolute::LOCK_TIME_THRESHOLD).contains(&n)),
        "required height locktime must be between 1 and 499999999"
    );
    ensure!(
        time.is_none_or(|n| n >= absolute::LOCK_TIME_THRESHOLD),
        "required time locktime must be at least 500000000"
    );
    Ok((input, height, time))
}

fn tx_output(map: &Map) -> anyhow::Result<TxOut> {
    let amount = required::<i64>(map, AMOUNT, "output amount")?;
    let script = value(map, SCRIPT, "output script")?.context("missing output script")?;
    Ok(TxOut {
        value: Amount::from_sat(u64::try_from(amount).context("negative output amount")?),
        script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
    })
}

fn read_map(bytes: &mut &[u8]) -> anyhow::Result<Map> {
    let mut map = Map::new();
    policy::read_map(bytes, |pair| {
        let key = Key {
            type_value: pair.type_value,
            key: pair.key.to_vec(),
        };
        map.insert(key, pair.value.to_vec()).is_none()
    })
    .map_err(|error| match error {
        MapError::Item(error, at) => item_error(error, at),
        MapError::KeyType(key) => compact_size_error(key).context("invalid CompactSize key type"),
        MapError::ProprietaryIdentifier(error, at) => {
            item_error(error, at).context("invalid proprietary identifier")
        }
        MapError::ProprietarySubtype(at) => {
            compact_size_error(at).context("invalid proprietary subtype")
        }
        MapError::Duplicate => anyhow!("duplicate PSBT key"),
    })?;
    Ok(map)
}

fn item_error(error: ItemError, at: &[u8]) -> anyhow::Error {
    match error {
        ItemError::Length => compact_size_error(at).context("invalid PSBT item length"),
        ItemError::Range(len) => match usize::try_from(len) {
            Err(error) => error.into(),
            Ok(_) => anyhow!("PSBT item length {len} refused"),
        },
        ItemError::Truncated => anyhow!("truncated PSBT item"),
    }
}

/// The consensus decoder's error for a CompactSize that the policy refused. The unit tests
/// check that both decoders agree.
fn compact_size_error(at: &[u8]) -> anyhow::Error {
    match deserialize_partial::<VarInt>(at) {
        Err(error) => error.into(),
        Ok((VarInt(n), _)) => anyhow!("CompactSize {n} refused"),
    }
}

fn write_pair(key: &Key, value: &[u8], bytes: &mut Vec<u8>) {
    VarInt::from(key.key.len() + 1)
        .consensus_encode(bytes)
        .unwrap();
    bytes.push(key.type_value);
    bytes.extend_from_slice(&key.key);
    VarInt::from(value.len()).consensus_encode(bytes).unwrap();
    bytes.extend_from_slice(value);
}

fn write_map(map: &Map, bytes: &mut Vec<u8>, include: impl Fn(u8) -> bool) {
    for (key, value) in map {
        if include(key.type_value) {
            write_pair(key, value, bytes);
        }
    }
    bytes.push(0);
}

#[cfg(kani)]
mod checks;
