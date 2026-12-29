use anyhow::{Context, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::secp256k1::{All, Keypair, Message, Secp256k1, schnorr};
use bitcoin::{
    Amount, OutPoint, Psbt, PublicKey, Script, TapLeafHash, TapSighashType, Transaction, TxOut,
    Txid,
    bip32::{DerivationPath, KeySource, Xpriv},
    ecdsa,
    key::{TapTweak, XOnlyPublicKey},
    opcodes::all::OP_CODESEPARATOR,
    psbt::{
        IndexOutOfBoundsError, Input, OutputType, PsbtSighashType, SignError, SigningAlgorithm,
    },
    script::Instruction,
    sighash::{Prevouts, SighashCache},
    taproot::{self, LeafVersion},
};
use itertools::Itertools;
use log::{debug, warn};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;
type Secret<T> = SecretBox<T>;
type KeyGroup<'a> = &'a [&'a Secret<WExtendedPrivKey>];
use std::{
    borrow::{Borrow, Cow},
    collections::{BTreeSet, HashMap},
    fs::OpenOptions,
    io::Read,
    path::Path,
};

use crate::{
    utils::create_file,
    wallet_description::{
        MultiSigWalletDescriptionV0, PsbtWallet, SingleSigWalletDescriptionV0, WExtendedPrivKey,
    },
};

pub mod musig2;
mod policy;
mod v2;

pub(crate) mod sealed {
    use super::*;

    #[derive(Debug, Default)]
    pub struct SignatureCounts {
        pub signed: usize,
        pub added: usize,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Mode {
        /// Finds out what can be signed, without making any signature
        Preview,
        Sign,
    }

    pub trait Sealed {
        fn sign_inputs(
            &self,
            psbt: &mut Psbt,
            mode: Mode,
            secp: &Secp256k1<All>,
        ) -> anyhow::Result<Preview>;
    }
}

use sealed::{Mode, SignatureCounts};

/// What a wallet can sign in a PSBT.
#[derive(Debug, Default)]
pub struct Preview {
    /// How many distinct signatures it can make
    pub signed: usize,
    /// How many of them the PSBT doesn't have yet
    pub added: usize,
    /// The coin that each input spends
    pub coins: Vec<SpentCoin>,
    /// What the user should know about each input before signing, like why it stays unsigned
    pub notes: Vec<String>,
}

/// A coin that an input spends.
#[derive(Debug)]
pub struct SpentCoin {
    pub output: TxOut,
    /// Whether the wallet signs for it
    pub signed: bool,
}

/// A built-in wallet whose signer only adds or updates partial and Taproot signatures.
pub trait SigningWallet: PsbtWallet + sealed::Sealed {}
impl SigningWallet for SingleSigWalletDescriptionV0 {}
impl SigningWallet for MultiSigWalletDescriptionV0 {}

pub fn open_psbt_file(p: &Path) -> anyhow::Result<Psbt> {
    Psbt::deserialize(&read_file(p)?).context("failure deserializing PSBT file")
}

/// Far more than any PSBT needs, even with many large previous transactions.
const MAX_FILE_LENGTH: u64 = 256 * 1024 * 1024;

fn read_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .context("failure opening PSBT file")?;
    read_all(file, MAX_FILE_LENGTH)
}

fn read_all(reader: impl Read, max: u64) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let length = reader
        .take(max + 1)
        .read_to_end(&mut bytes)
        .context("failure reading PSBT file")?;
    ensure!(
        length as u64 <= max,
        "The file has more than {max} bytes, so it can't be a PSBT to sign"
    );
    Ok(bytes)
}

/// A PSBT for review and signing, with its original format retained for write-back.
pub struct SigningPsbt {
    psbt: Psbt,
    v2: Option<v2::V2>,
}

impl SigningPsbt {
    /// Parses a binary or base64 PSBT file.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        Self::from_bytes(&read_file(path)?).context("failure deserializing PSBT file")
    }

    /// Parses either binary PSBT bytes or base64 text.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.starts_with(v2::MAGIC) {
            return Self::from_binary(bytes);
        }
        let text = std::str::from_utf8(bytes).context("invalid PSBT header or base64 text")?;
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let binary = STANDARD.decode(compact).context("invalid PSBT base64")?;
        Self::from_binary(&binary)
    }

    fn from_binary(bytes: &[u8]) -> anyhow::Result<Self> {
        let mut rest = bytes;
        match Psbt::deserialize_from_reader(&mut rest) {
            Ok(psbt) => {
                ensure!(
                    rest.is_empty(),
                    "extra data after the last output map ({} bytes)",
                    rest.len()
                );
                refuse_v2_fields(&psbt)?;
                Ok(Self { psbt, v2: None })
            }
            Err(error) => {
                let (psbt, v2) = v2::V2::decode(bytes, error)?;
                Ok(Self { psbt, v2: Some(v2) })
            }
        }
    }

    /// A read-only view of the transaction and its signing data.
    pub fn as_psbt(&self) -> &Psbt {
        &self.psbt
    }

    pub fn version(&self) -> u32 {
        if self.v2.is_some() { 2 } else { 0 }
    }

    /// Finds out what [`Self::sign`] would do, to show it to the user first. It makes the same checks
    /// but no signature. For MuSig2 there is [`Self::check_musig2`].
    pub fn preview(
        &self,
        wallet: &impl SigningWallet,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Preview> {
        wallet.sign_inputs(&mut self.psbt.clone(), Mode::Preview, secp)
    }

    /// Signs with a built-in wallet, which checks the inputs, fee and sighash.
    /// Returns the number of distinct signatures made (one per input and key, and for a Taproot
    /// script path per input, key and script), including replacements
    /// so the caller can distinguish re-signing from an unrelated wallet.
    pub fn sign(
        &mut self,
        wallet: &impl SigningWallet,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<usize> {
        let signed = wallet.sign_inputs(&mut self.psbt, Mode::Sign, secp)?.signed;
        if let Some(v2) = &mut self.v2
            && signed > 0
        {
            v2.record_signatures(&self.psbt);
        }
        Ok(signed)
    }

    /// Serializes the PSBT in binary, using the input PSBT version.
    pub fn serialize(&self) -> Vec<u8> {
        match &self.v2 {
            Some(v2) => v2.serialize(),
            None => self.psbt.serialize(),
        }
    }

    pub fn save<'a>(&self, path: &'a Path) -> anyhow::Result<&'a Path> {
        create_file(&self.serialize(), path)
    }
}

/// BIP 370 keeps these fields out of version 0. Another program could read another transaction in
/// them than the one that is reviewed and signed here.
fn refuse_v2_fields(psbt: &Psbt) -> anyhow::Result<()> {
    let maps = [("global", &psbt.unknown, 0x02..=0x06)]
        .into_iter()
        .chain(
            psbt.inputs
                .iter()
                .map(|i| ("input", &i.unknown, 0x0e..=0x12)),
        )
        .chain(
            psbt.outputs
                .iter()
                .map(|o| ("output", &o.unknown, 0x03..=0x04)),
        );
    for (map, unknown, forbidden) in maps {
        if let Some(key) = unknown.keys().find(|k| forbidden.contains(&k.type_value)) {
            bail!(
                "the {map} field 0x{:02x} is only for version 2, but the PSBT has version 0",
                key.type_value
            );
        }
    }
    Ok(())
}

pub fn save_psbt_file<'a>(psbt: &Psbt, path: &'a Path) -> anyhow::Result<&'a Path> {
    create_file(&psbt.serialize(), path)
}

/// Refuses PSBTs whose inputs request a sighash type that doesn't commit to the whole
/// transaction.
///
/// With SIGHASH_NONE, SIGHASH_SINGLE or ANYONECANPAY the signature leaves some outputs or
/// inputs uncommitted, so whoever holds the signed PSBT can change them after the user
/// approved the outputs shown on screen. Taproot's SIGHASH_DEFAULT commits to the whole transaction
/// just like SIGHASH_ALL; `validate_for_signing` checks that its input spends a Taproot output.
/// An absent type is accepted: it means SIGHASH_ALL for ECDSA and SIGHASH_DEFAULT for Taproot.
pub fn ensure_sighash_all(psbt: &Psbt) -> anyhow::Result<()> {
    let sighashes = psbt
        .inputs
        .iter()
        .map(|input| input.sighash_type.map(PsbtSighashType::to_u32));
    if let Some((index, sighash_type)) = policy::uncommitted_sighash(sighashes) {
        let sighash_type = PsbtSighashType::from_u32(sighash_type);
        anyhow::bail!(
            "Input {index} requests sighash type {sighash_type}, refusing to sign: only SIGHASH_ALL, and SIGHASH_DEFAULT on Taproot inputs, are supported because other types allow the transaction to be changed after it is signed"
        );
    }
    Ok(())
}

/// Checks the fee, previous outputs and sighash types before signing.
pub fn validate_for_signing(psbt: &Psbt) -> anyhow::Result<()> {
    ensure_sighash_all(psbt)?;
    check_fee(psbt, true)?;
    Ok(())
}

/// Returns the fee after checking the transaction has outputs and the input scripts match
/// commitments in the outputs they spend.
///
/// A segwit v0 signature commits to the amount of its own input, but not to the amounts of the
/// others. Whoever writes the PSBT can lie about them to show a small fee, and combine the
/// signatures of two such sessions into a transaction with a huge one. So every input, ours or
/// not, must include its full previous transaction, whose txid the signature does commit to.
///
/// The exception is a transaction whose inputs all spend Taproot outputs: `witness_utxo` is
/// enough there, because a Taproot signature commits to the amounts and scripts of all inputs
/// (BIP 341) and is invalid if any of them was a lie. That holds only for the sighash types that
/// `ensure_sighash_all` accepts, so any other type is refused here too. A previous transaction
/// supplied anyway is still checked.
pub fn verified_fee(psbt: &Psbt) -> anyhow::Result<Amount> {
    ensure_sighash_all(psbt)?;
    check_fee(psbt, false)
}

fn check_fee(psbt: &Psbt, signing: bool) -> anyhow::Result<Amount> {
    let tx_inputs = &psbt.unsigned_tx.input;
    let outputs = psbt
        .unsigned_tx
        .output
        .iter()
        .map(|output| output.value.to_sat());
    let mut first_spender = HashMap::new();
    policy::fee(
        tx_inputs.len(),
        psbt.inputs.len(),
        outputs,
        signing,
        |index| spend(&psbt.inputs[index], tx_inputs[index].previous_output),
        |index| first_spender.insert(tx_inputs[index].previous_output, index),
    )
    .map(Amount::from_sat)
    .map_err(|refusal| refusal_error(psbt, refusal))
}

/// What an input map says about the output it spends, with transaction IDs and script
/// commitments computed for the policy.
fn spend(input: &Input, outpoint: OutPoint) -> policy::Spend<Txid, Cow<'_, Script>> {
    fn spent(output: &TxOut) -> policy::Spent<Cow<'_, Script>> {
        policy::Spent {
            coin: policy::Coin {
                sats: output.value.to_sat(),
                script: Cow::Borrowed(output.script_pubkey.as_script()),
            },
            taproot: output.script_pubkey.is_p2tr(),
        }
    }
    let previous = input.non_witness_utxo.as_ref().map(|tx| policy::Previous {
        txid: tx.compute_txid(),
        outputs: tx.output.len(),
        spent: usize::try_from(outpoint.vout)
            .ok()
            .and_then(|vout| tx.output.get(vout))
            .map(spent),
    });
    policy::Spend {
        txid: outpoint.txid,
        sighash: input.sighash_type.map(PsbtSighashType::to_u32),
        previous,
        witness: input.witness_utxo.as_ref().map(spent),
        redeem: input
            .redeem_script
            .as_ref()
            .map(|script| policy::Committed {
                script: Cow::Borrowed(script.as_script()),
                commitment: Cow::Owned(script.to_p2sh()),
            }),
        witness_program: input.witness_script.as_ref().map(|script| {
            let program = script.to_p2wsh();
            policy::Committed {
                commitment: Cow::Owned(program.to_p2sh()),
                script: Cow::Owned(program),
            }
        }),
    }
}

fn refusal_error(psbt: &Psbt, refusal: policy::Refusal<Txid>) -> anyhow::Error {
    use policy::{PreviousProblem, Refusal};
    let outpoint = |index: usize| psbt.unsigned_tx.input[index].previous_output;
    match refusal {
        Refusal::NoOutputs => anyhow::anyhow!("The PSBT has no outputs, better avoid signing that"),
        Refusal::MapCount => anyhow::anyhow!(
            "The PSBT describes {} inputs but its transaction has {}, refusing to sign",
            psbt.inputs.len(),
            psbt.unsigned_tx.input.len()
        ),
        Refusal::Duplicate { index, earlier } => anyhow::anyhow!(
            "Input {index} ({}) spends the same output as input {earlier}, refusing to sign",
            outpoint(index)
        ),
        Refusal::Previous { index, problem } => {
            let problem = match problem {
                PreviousProblem::Missing => {
                    "doesn't include its full previous transaction (non_witness_utxo)".to_string()
                }
                PreviousProblem::WrongTxid(txid) => {
                    format!("includes the wrong previous transaction ({txid})")
                }
                PreviousProblem::NoSuchOutput { outputs } => format!(
                    "spends an output that doesn't exist, its previous transaction has only {outputs}"
                ),
                PreviousProblem::WitnessAmount { claimed, actual } => format!(
                    "claims an amount of {} in witness_utxo, but its previous transaction says {}",
                    Amount::from_sat(claimed),
                    Amount::from_sat(actual)
                ),
                PreviousProblem::WitnessScript => {
                    "has a script in witness_utxo that differs from its previous transaction"
                        .to_string()
                }
            };
            anyhow::anyhow!(
                "Input {index} ({}) {problem}. Refusing to sign because the fee can't be verified: export the PSBT again with full previous transactions included",
                outpoint(index)
            )
        }
        Refusal::RedeemScript { index } => anyhow::anyhow!(
            "Input {index} ({}) has a redeem_script that doesn't match the previous output, refusing to sign",
            outpoint(index)
        ),
        Refusal::WitnessScript { index } => anyhow::anyhow!(
            "Input {index} ({}) has a witness_script that doesn't match its P2WSH commitment, refusing to sign",
            outpoint(index)
        ),
        Refusal::DefaultNotTaproot { index } => anyhow::anyhow!(
            "Input {index} ({}) requests sighash type 0x00 (SIGHASH_DEFAULT), which frozenkrill accepts only on Taproot inputs, refusing to sign",
            outpoint(index)
        ),
        Refusal::InputOverflow => {
            anyhow::anyhow!("The sum of the PSBT input amounts overflows, refusing to sign")
        }
        Refusal::OutputOverflow => {
            anyhow::anyhow!("The sum of the PSBT output amounts overflows, refusing to sign")
        }
        Refusal::Overspend { sent, spent } => anyhow::anyhow!(
            "The PSBT outputs ({}) are above its inputs ({}), refusing to sign",
            Amount::from_sat(sent),
            Amount::from_sat(spent)
        ),
    }
}

/// Whose coin an input spends, for a wallet with keys that can sign for others, too.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Coin {
    Ours,
    /// Signed, but the user should know that it isn't in one of the wallet's own addresses
    Elsewhere,
    /// Never signed
    NotOurs,
}

/// Signs every input that the keys can sign, but none that `whose` says isn't ours. It tells that
/// from the input and the output it spends, for all of them before anything is signed.
pub(super) fn sign_psbt_inputs(
    psbt: &mut Psbt,
    key_groups: &[KeyGroup<'_>],
    secp: &Secp256k1<All>,
    mode: Mode,
    mut whose: impl FnMut(&Input, &TxOut) -> anyhow::Result<Coin>,
) -> anyhow::Result<Preview> {
    anyhow::ensure!(
        key_groups.iter().any(|keys| !keys.is_empty()),
        "No keys given for sign psbt"
    );
    validate_for_signing(psbt)?;
    let prevouts = spent_outputs(psbt).context("a spent output is missing")?;
    let coins = std::iter::zip(&psbt.inputs, &prevouts)
        .map(|(input, spent)| whose(input, spent))
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(psbt.sign_partial(key_groups, &prevouts, &coins, mode, secp))
}

/// A key pair erased on drop. Best effort: it is `Copy`, so libraries and the compiler can leave
/// copies.
pub(crate) struct ErasedKeypair(pub(crate) Keypair);

impl Drop for ErasedKeypair {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

/// The key pair at `path` below `key`, if it is the one of `public_key`.
fn derive_keypair<C>(
    key: &Xpriv,
    path: &DerivationPath,
    public_key: &XOnlyPublicKey,
    secp: &Secp256k1<C>,
) -> Option<ErasedKeypair>
where
    C: bitcoin::secp256k1::Signing,
{
    let derived = Zeroizing::new(WExtendedPrivKey(key.derive_priv(secp, path).ok()?));
    let pair = ErasedKeypair(Keypair::from_secret_key(secp, &derived.0.private_key));
    (pair.0.x_only_public_key().0 == *public_key).then_some(pair)
}

/// Signs with fresh auxiliary randomness. A faulty signature can reveal the key, so one that
/// doesn't verify against `public_key` never leaves this function.
fn sign_verified<C>(
    msg: &Message,
    pair: &ErasedKeypair,
    public_key: &XOnlyPublicKey,
    secp: &Secp256k1<C>,
) -> anyhow::Result<schnorr::Signature>
where
    C: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification,
{
    let mut aux_rand = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(aux_rand.as_mut());
    let signature = secp.sign_schnorr_with_aux_rand(msg, &pair.0, &aux_rand);
    secp.verify_schnorr(&signature, msg, public_key)
        .context("the new Taproot signature is invalid")?;
    Ok(signature)
}

/// The key in a Taproot output script.
fn taproot_output_key(script: &Script) -> Option<XOnlyPublicKey> {
    // The script is the version, the push of 32 bytes and the key
    let key = script.is_p2tr().then(|| script.as_bytes().get(2..))??;
    XOnlyPublicKey::from_slice(key).ok()
}

/// Checks that a script pushes exactly the 32 bytes of our key, which is how `sortedmulti_a` and
/// other scripts that need its signature name it.
///
/// Refuses a script with an instruction that can't be decoded, which no signature could satisfy, and
/// one with `OP_CODESEPARATOR`. A signature commits to the position of the last one executed (BIP
/// 342), but ours are made for scripts without any, so it could verify here and fail on the network.
fn check_script(script: &Script, public_key: &XOnlyPublicKey) -> Result<(), &'static str> {
    let key = public_key.serialize();
    let pushes_our_key = script
        .instructions()
        .try_fold(false, |found, instruction| match instruction {
            Err(_) => Err("it has an invalid instruction"),
            Ok(Instruction::Op(OP_CODESEPARATOR)) => Err("it has OP_CODESEPARATOR"),
            Ok(Instruction::PushBytes(bytes)) => Ok(found || bytes.as_bytes() == key),
            Ok(Instruction::Op(_)) => Ok(found),
        })?;
    if pushes_our_key {
        Ok(())
    } else {
        Err("it doesn't push our key")
    }
}

/// Checks that the input spends an output that commits to the script with this hash, and that the
/// script pushes our key. Otherwise the PSBT could ask for a signature that means something else.
fn check_leaf<C>(
    input: &Input,
    leaf_hash: TapLeafHash,
    public_key: &XOnlyPublicKey,
    output_key: XOnlyPublicKey,
    secp: &Secp256k1<C>,
) -> anyhow::Result<()>
where
    C: bitcoin::secp256k1::Verification,
{
    let mut problem = "the PSBT doesn't include it as a BIP 342 script";
    for (control_block, (script, version)) in &input.tap_scripts {
        // Other versions have no rules yet, so a signature for them would promise nothing
        if *version != LeafVersion::TapScript
            || control_block.leaf_version != *version
            || TapLeafHash::from_script(script, *version) != leaf_hash
        {
            continue;
        }
        problem = if input
            .tap_internal_key
            .is_some_and(|key| key != control_block.internal_key)
        {
            "its control block has another internal key than the input"
        } else if !control_block.verify_taproot_commitment(secp, output_key, script) {
            "its control block doesn't match the output it spends"
        } else {
            match check_script(script, public_key) {
                Ok(()) => return Ok(()),
                Err(problem) => problem,
            }
        };
    }
    anyhow::bail!(problem)
}

/// The output that each input spends, from its full previous transaction if supplied. Otherwise
/// from `witness_utxo`, which `validate_for_signing` allows only if every input spends Taproot.
fn spent_outputs(psbt: &Psbt) -> Option<Vec<TxOut>> {
    let inputs = psbt.unsigned_tx.input.iter().zip(&psbt.inputs);
    inputs
        .map(|(tx_input, input)| match &input.non_witness_utxo {
            Some(tx) => {
                let vout = usize::try_from(tx_input.previous_output.vout).ok()?;
                tx.output.get(vout).cloned()
            }
            None => input.witness_utxo.clone(),
        })
        .collect()
}

// Private: it signs without the checks in `sign_psbt`
trait PsbtExt {
    fn sign_partial<C>(
        &mut self,
        key_groups: &[KeyGroup<'_>],
        prevouts: &[TxOut],
        coins: &[Coin],
        mode: Mode,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Preview
    where
        C: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification;
    fn output_type(&self, input_index: usize) -> Result<OutputType, SignError>;
    fn signing_algorithm(&self, input_index: usize) -> Result<SigningAlgorithm, SignError>;
    fn check_index_is_within_bounds(&self, input_index: usize)
    -> Result<(), IndexOutOfBoundsError>;
    fn checked_input(&self, input_index: usize) -> Result<&Input, IndexOutOfBoundsError>;
    fn bip32_sign_ecdsa<C, T>(
        &mut self,
        key_groups: &[KeyGroup<'_>],
        input_index: usize,
        cache: &mut SighashCache<T>,
        mode: Mode,
        problems: &mut Vec<String>,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Result<SignatureCounts, SignError>
    where
        C: bitcoin::secp256k1::Signing,
        T: Borrow<Transaction>;
    #[allow(clippy::too_many_arguments)]
    fn bip32_sign_schnorr<C, T>(
        &mut self,
        key_groups: &[KeyGroup<'_>],
        input_index: usize,
        prevouts: &[TxOut],
        cache: &mut SighashCache<T>,
        mode: Mode,
        problems: &mut Vec<String>,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> anyhow::Result<SignatureCounts>
    where
        C: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification,
        T: Borrow<Transaction>;
}

/// A path to show to the user. Whoever wrote the PSBT may have given an endless one.
fn short(path: &DerivationPath) -> String {
    match path.as_ref().get(..10) {
        Some(start) if path.len() > 10 => format!("{}/...", DerivationPath::from(start)),
        _ => path.to_string(),
    }
}

/// At most three problems of an input. Whoever wrote the PSBT may have made far more of them, to
/// hide the outputs behind them.
fn first_problems(mut problems: Vec<String>) -> String {
    let more = problems.len().saturating_sub(3);
    problems.truncate(3);
    if more > 0 {
        problems.push(format!("{more} more problems"));
    }
    problems.join(", and ")
}

/// Why an input isn't taken for one of the wallet. Without key origins it may still be.
fn not_ours(input: &Input) -> &'static str {
    match input.bip32_derivation.len() + input.tap_key_origins.len() {
        0 => "the PSBT names no key of this wallet for it",
        _ => "it doesn't belong to the opened wallet",
    }
}

/// Why none of the keys that an input names is ours to sign with.
fn no_key_problem<'a>(
    key_groups: &[KeyGroup<'_>],
    origins: impl Iterator<Item = &'a KeySource>,
    secp: &Secp256k1<impl bitcoin::secp256k1::Signing>,
) -> String {
    let named = origins
        .map(|(fingerprint, _)| fingerprint)
        .unique()
        .take(15);
    let named = named.map(ToString::to_string).collect_vec();
    if named.is_empty() {
        return "the PSBT doesn't have the origin of its key".into();
    }
    let ours = key_groups
        .iter()
        .flat_map(|group| group.iter())
        .map(|key| key.expose_secret().0.fingerprint(secp))
        .unique();
    format!(
        "it needs a key of {}, but this wallet has the fingerprints {}",
        named.join(" or "),
        ours.map(|f| f.to_string()).join(" and ")
    )
}

impl PsbtExt for Psbt {
    /// Attempts to create all signatures required by this PSBT's `bip32_derivation` field, adding
    /// them to `partial_sigs`. A preview only counts them.
    ///
    /// # Returns
    ///
    /// - Ok: Counts of signatures made and newly added. If a key of ours can't sign, `problems` says
    ///   why.
    /// - Err: Error encountered trying to calculate the sighash, when a fingerprint and depth match
    ///   one of our keys. That key wasn't derived yet, so it may turn out not to be ours.
    fn bip32_sign_ecdsa<C, T>(
        &mut self,
        key_groups: &[KeyGroup<'_>],
        input_index: usize,
        cache: &mut SighashCache<T>,
        mode: Mode,
        problems: &mut Vec<String>,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Result<SignatureCounts, SignError>
    where
        C: bitcoin::secp256k1::Signing,
        T: Borrow<Transaction>,
    {
        let msg_sighash_ty_res = self.sighash_ecdsa(input_index, cache);

        let input = &mut self.inputs[input_index]; // Index checked in call to `sighash_ecdsa`.

        let mut counts = SignatureCounts::default();
        let mut used = BTreeSet::new();

        for (public_key, (fingerprint, path)) in &input.bip32_derivation {
            // Preserve the first match in each legacy pass when fingerprints collide.
            let keys = key_groups
                .iter()
                .filter_map(|group| {
                    group
                        .iter()
                        .map(|key| &key.expose_secret().0)
                        .find(|key| key.fingerprint(secp) == *fingerprint)
                })
                .dedup();
            for key in keys {
                let (msg, sighash_type) = msg_sighash_ty_res.clone()?;
                // Best effort: dependencies, the compiler and allocator can leave copies.
                let derived = (path.len() <= usize::from(u8::MAX - key.depth))
                    .then(|| key.derive_priv(secp, path).ok())
                    .flatten()
                    .map(|key| Zeroizing::new(WExtendedPrivKey(key)));
                let Some(derived) = derived else {
                    problems.push(format!(
                        "the path {} of its key {public_key} is invalid",
                        short(path)
                    ));
                    continue;
                };
                let sk = &derived.0.private_key;
                let pk = PublicKey::new(sk.public_key(secp));
                // The network would never accept a signature by a key that the script doesn't have
                if pk.inner != *public_key {
                    problems.push(format!(
                        "the wallet has another key than {public_key} at the path {}",
                        short(path)
                    ));
                    continue;
                }
                if used.insert(pk) {
                    counts.signed += 1;
                    counts.added += usize::from(!input.partial_sigs.contains_key(&pk));
                    if mode == Mode::Preview {
                        continue;
                    }
                    let sig = ecdsa::Signature {
                        signature: secp.sign_ecdsa(&msg, sk),
                        sighash_type,
                    };
                    debug!("Signed input {input_index} with pubkey {pk}");
                    input.partial_sigs.insert(pk, sig);
                }
            }
        }

        if counts.signed == 0 && problems.is_empty() {
            problems.push(no_key_problem(
                key_groups,
                input.bip32_derivation.values(),
                secp,
            ));
        }
        Ok(counts)
    }

    /// Makes every Taproot signature (BIP 341 and BIP 342) that our keys can give for an input: by
    /// the key path into `tap_key_sig`, and for each script of each key into `tap_script_sigs`. A
    /// preview only counts them.
    ///
    /// The PSBT's keys and scripts are only hints. Before a private key is derived, the internal key
    /// and merkle root, or the script and its control block, must produce the script of the spent
    /// output. The private key must then derive the public key it signs for.
    ///
    /// # Returns
    ///
    /// - Ok: Counts of signatures made and newly added, zero if the input isn't ours to sign. If a
    ///   key of ours can't sign, `problems` says why.
    /// - Err: A signature couldn't be made or didn't verify, and the input is unchanged.
    fn bip32_sign_schnorr<C, T>(
        &mut self,
        key_groups: &[KeyGroup<'_>],
        input_index: usize,
        prevouts: &[TxOut],
        cache: &mut SighashCache<T>,
        mode: Mode,
        problems: &mut Vec<String>,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> anyhow::Result<SignatureCounts>
    where
        C: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification,
        T: Borrow<Transaction>,
    {
        let input = &mut self.inputs[input_index];
        let mut counts = SignatureCounts::default();
        let Some(output_key) = taproot_output_key(&prevouts[input_index].script_pubkey) else {
            problems.push("it doesn't spend a valid Taproot output".into());
            return Ok(counts);
        };
        let mut key_path = None;
        let mut script_path = Vec::new();
        for (public_key, (leaf_hashes, (fingerprint, path))) in &input.tap_key_origins {
            let mut keys = key_groups
                .iter()
                .flat_map(|group| group.iter())
                .map(|key| &key.expose_secret().0)
                .filter(|key| key.fingerprint(secp) == *fingerprint)
                .peekable();
            if keys.peek().is_none() {
                continue;
            }
            // No leaf hashes means the key path, so a key is never used for both by one origin
            let leaf_hashes: BTreeSet<_> = leaf_hashes.iter().copied().collect();
            let signs_key_path = leaf_hashes.is_empty();
            if signs_key_path {
                if input.tap_internal_key != Some(*public_key) {
                    problems.push(format!(
                        "{public_key} has no script and isn't the Taproot internal key"
                    ));
                    continue;
                }
                if public_key
                    .tap_tweak(secp, input.tap_merkle_root)
                    .0
                    .to_x_only_public_key()
                    != output_key
                {
                    problems
                        .push("its Taproot internal key doesn't match the output it spends".into());
                    continue;
                }
            }
            let leaf_hashes: Vec<_> = leaf_hashes
                .into_iter()
                .filter(|leaf_hash| {
                    let checked = check_leaf(input, *leaf_hash, public_key, output_key, secp);
                    if let Err(problem) = &checked {
                        problems.push(format!("the script {leaf_hash} can't be signed: {problem}"));
                    }
                    checked.is_ok()
                })
                .collect();
            if !signs_key_path && leaf_hashes.is_empty() {
                continue;
            }
            let sighash_type = match input.taproot_hash_ty()? {
                ty @ (TapSighashType::Default | TapSighashType::All) => ty,
                other => anyhow::bail!("sighash type {other} doesn't commit to everything"),
            };
            let pair = keys
                .filter(|key| path.len() <= usize::from(u8::MAX - key.depth))
                .find_map(|key| derive_keypair(key, path, public_key, secp));
            let Some(pair) = pair else {
                problems.push(format!(
                    "the wallet has another key than {public_key} at the path {}",
                    short(path)
                ));
                continue;
            };
            let new =
                |leaf: &TapLeafHash| !input.tap_script_sigs.contains_key(&(*public_key, *leaf));
            counts.signed += usize::from(signs_key_path) + leaf_hashes.len();
            counts.added += usize::from(signs_key_path && input.tap_key_sig.is_none())
                + leaf_hashes.iter().copied().filter(new).count();
            if mode == Mode::Preview {
                continue;
            }
            if signs_key_path {
                let tweaked =
                    ErasedKeypair(pair.0.tap_tweak(secp, input.tap_merkle_root).to_keypair());
                let sighash = cache.taproot_key_spend_signature_hash(
                    input_index,
                    &Prevouts::All(prevouts),
                    sighash_type,
                )?;
                let signature = sign_verified(&sighash.into(), &tweaked, &output_key, secp)?;
                key_path = Some(taproot::Signature {
                    signature,
                    sighash_type,
                });
            }
            for leaf_hash in leaf_hashes {
                let sighash = cache.taproot_script_spend_signature_hash(
                    input_index,
                    &Prevouts::All(prevouts),
                    leaf_hash,
                    sighash_type,
                )?;
                // The script checks the signature against the key as it is, without a tweak
                let signature = sign_verified(&sighash.into(), &pair, public_key, secp)?;
                let signature = taproot::Signature {
                    signature,
                    sighash_type,
                };
                script_path.push(((*public_key, leaf_hash), signature));
            }
        }
        if let Some(signature) = key_path {
            debug!("Signed input {input_index} by the Taproot key path");
            input.tap_key_sig = Some(signature);
        }
        for (key, signature) in script_path {
            debug!(
                "Signed input {input_index} with {} for script {}",
                key.0, key.1
            );
            input.tap_script_sigs.insert(key, signature);
        }
        if counts.signed == 0 && problems.is_empty() {
            let origins = input.tap_key_origins.values().map(|(_, origin)| origin);
            problems.push(no_key_problem(key_groups, origins, secp));
        }
        Ok(counts)
    }

    /// Gets the input at `input_index` after checking that it is a valid index.
    fn checked_input(&self, input_index: usize) -> Result<&Input, IndexOutOfBoundsError> {
        self.check_index_is_within_bounds(input_index)?;
        Ok(&self.inputs[input_index])
    }

    /// Checks `input_index` is within bounds for the PSBT `inputs` array and
    /// for the PSBT `unsigned_tx` `input` array.
    fn check_index_is_within_bounds(
        &self,
        input_index: usize,
    ) -> Result<(), IndexOutOfBoundsError> {
        if input_index >= self.inputs.len() {
            return Err(IndexOutOfBoundsError::Inputs {
                index: input_index,
                length: self.inputs.len(),
            });
        }

        if input_index >= self.unsigned_tx.input.len() {
            return Err(IndexOutOfBoundsError::TxInput {
                index: input_index,
                length: self.unsigned_tx.input.len(),
            });
        }

        Ok(())
    }

    /// Returns the algorithm used to sign this PSBT's input at `input_index`.
    fn signing_algorithm(&self, input_index: usize) -> Result<SigningAlgorithm, SignError> {
        let output_type = self.output_type(input_index)?;
        Ok(output_type.signing_algorithm())
    }

    /// Returns the [`OutputType`] of the spend utxo for this PBST's input at `input_index`.
    fn output_type(&self, input_index: usize) -> Result<OutputType, SignError> {
        let input = self.checked_input(input_index)?;
        let utxo = self.spend_utxo(input_index)?;
        let spk = utxo.script_pubkey.clone();

        // Anything that is not segwit and is not p2sh is `Bare`.
        if !(spk.is_witness_program() || spk.is_p2sh()) {
            return Ok(OutputType::Bare);
        }

        if spk.is_p2wpkh() {
            return Ok(OutputType::Wpkh);
        }

        if spk.is_p2wsh() {
            return Ok(OutputType::Wsh);
        }

        if spk.is_p2sh() {
            if input
                .redeem_script
                .as_ref()
                .map(|s| s.is_p2wpkh())
                .unwrap_or(false)
            {
                return Ok(OutputType::ShWpkh);
            }
            if input
                .redeem_script
                .as_ref()
                .map(|x| x.is_p2wsh())
                .unwrap_or(false)
            {
                return Ok(OutputType::ShWsh);
            }
            return Ok(OutputType::Sh);
        }

        if spk.is_p2tr() {
            return Ok(OutputType::Tr);
        }

        // Something is wrong with the input scriptPubkey or we do not know how to sign
        // because there has been a new softfork that we do not yet support.
        Err(SignError::UnknownOutputType)
    }

    // like sign, but won't generate an error if some input can't be signed, and leaves the inputs
    // that aren't ours unsigned
    fn sign_partial<C>(
        &mut self,
        key_groups: &[KeyGroup<'_>],
        prevouts: &[TxOut],
        coins: &[Coin],
        mode: Mode,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Preview
    where
        C: bitcoin::secp256k1::Signing + bitcoin::secp256k1::Verification,
    {
        let tx = self.unsigned_tx.clone(); // clone because we need to mutably borrow when signing.
        let mut cache = SighashCache::new(&tx);

        let mut result = Preview::default();

        for (i, (coin, spent)) in coins.iter().zip(prevouts).enumerate() {
            let mut problems = Vec::new();
            let counts = match self.signing_algorithm(i) {
                _ if *coin == Coin::NotOurs => Err(anyhow::anyhow!(not_ours(&self.inputs[i]))),
                Ok(SigningAlgorithm::Ecdsa) => self
                    .bip32_sign_ecdsa(key_groups, i, &mut cache, mode, &mut problems, secp)
                    .map_err(Into::into),
                Ok(SigningAlgorithm::Schnorr) => self.bip32_sign_schnorr(
                    key_groups,
                    i,
                    prevouts,
                    &mut cache,
                    mode,
                    &mut problems,
                    secp,
                ),
                Err(other) => Err(other.into()),
            };
            let counts = counts.unwrap_or_else(|e| {
                problems.push(format!("{e:#}"));
                SignatureCounts::default()
            });
            result.signed += counts.signed;
            result.added += counts.added;
            result.coins.push(SpentCoin {
                output: spent.clone(),
                signed: counts.signed > 0,
            });
            let problems = first_problems(problems);
            if counts.signed == 0 {
                result
                    .notes
                    .push(format!("Input {i} can't be signed: {problems}"));
            } else if !problems.is_empty() {
                result
                    .notes
                    .push(format!("Input {i} lacks a signature: {problems}"));
            }
            if counts.signed > 0 && *coin == Coin::Elsewhere {
                result.notes.push(format!(
                    "Input {i} doesn't spend one of this wallet's own addresses, but its seed can sign for it"
                ));
            }
        }
        if mode == Mode::Sign {
            for note in &result.notes {
                warn!("{note}");
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::EcdsaSighashType;

    use super::*;
    use crate::{custom_logger, random_generation_utils::get_secp, slip132::FromSlip132};

    // A testnet P2WPKH spend with one input (sighash type ALL) and two outputs
    const TEST_PSBT_HEX: &str = "70736274ff010071020000000187ca9152f3540a73cfd51115277667e91a548fcf0544276f05fba9628c27fc5c0000000000fdffffff022a6203000000000016001487b78396f6f85213bce62e3374661bc578ae39d610560d00000000001600145c217d465b15f3c3041f9eac8ae88133485d4f6ae6340b00000100710200000001aa20bc793370fb83dba9a87753969fd3b9d7fd361be40a55d302f0d6fa1ddc410000000000feffffff02a8b81000000000001600149ef71340cba5b463069cfa4d781390cc9eefadb234de14d4010000001600140f4a26ef5174291b5c02b258a605d33944081b9f27cd240001011fa8b81000000000001600149ef71340cba5b463069cfa4d781390cc9eefadb2010304010000002206037a0f324d4c7baccc4da3bb2594cee6ee9f3b0771231fa7ce89b14ae191232bab0ccee87ee50000000001000000002202029402da79dd8b0d4f4d8eb625aaa79908088d0b1e10fbf70ab70fd5c84fbabbeb0ccee87ee501000000000000000000";
    // The key that signs the input of TEST_PSBT_HEX
    const TEST_SPRIV: &str = "vprv9Ks2HJ9nwsjejp3mbQnSKEEZfN9jNNAEvrBvZP6N3P473Q2u6Noskm5nSu7wyoyNZB6T4e9U5FWYPjcQFsFKFoATH6hWYkrr2GShCuAwfYs";

    fn sign_psbt(
        psbt: &mut Psbt,
        key_groups: &[KeyGroup<'_>],
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Preview> {
        sign_psbt_inputs(psbt, key_groups, secp, Mode::Sign, |_, _| Ok(Coin::Ours))
    }

    fn test_xpriv() -> anyhow::Result<Secret<WExtendedPrivKey>> {
        Ok(Secret::from(Box::new(WExtendedPrivKey(
            Xpriv::from_slip132_str(TEST_SPRIV)?,
        ))))
    }

    #[test]
    fn endless_files_are_refused() -> anyhow::Result<()> {
        assert_eq!(read_all(&[7; 9][..], 9)?.len(), 9);
        let error = read_all(std::io::repeat(7), 9).unwrap_err();
        assert!(error.to_string().contains("more than 9 bytes"));
        Ok(())
    }

    #[test]
    fn test_sign() -> anyhow::Result<()> {
        custom_logger::init();
        let mut rng = rand::rng();
        let secp = get_secp(&mut rng);
        let tempdir = tempfile::tempdir()?;
        let psbt_path = tempdir.path().join("psbt.psbt");
        create_file(&hex::decode(TEST_PSBT_HEX)?, &psbt_path)?;
        let mut p = open_psbt_file(&psbt_path)?;
        let xpriv = test_xpriv()?;
        assert!(!p.inputs.is_empty());
        for i in &p.inputs {
            assert!(i.partial_sigs.is_empty())
        }
        let n = sign_psbt(&mut p, &[&[&xpriv]], &secp)?;
        assert_eq!(n.added, 1);

        for i in &p.inputs {
            println!("{:?}", i);
            assert!(!i.partial_sigs.is_empty())
        }
        Ok(())
    }

    #[test]
    fn test_sign_without_sighash_type() -> anyhow::Result<()> {
        let mut rng = rand::rng();
        let secp = get_secp(&mut rng);
        let mut p = Psbt::deserialize(&hex::decode(TEST_PSBT_HEX)?)?;
        // An absent sighash type means SIGHASH_ALL for ECDSA
        p.inputs[0].sighash_type = None;
        let xpriv = test_xpriv()?;
        assert_eq!(sign_psbt(&mut p, &[&[&xpriv]], &secp)?.added, 1);
        let sig = p.inputs[0]
            .partial_sigs
            .values()
            .next()
            .expect("a signature");
        assert_eq!(sig.sighash_type, EcdsaSighashType::All);
        Ok(())
    }

    #[test]
    fn test_sign_refuses_sighash_types_other_than_all() -> anyhow::Result<()> {
        let mut rng = rand::rng();
        let secp = get_secp(&mut rng);
        let xpriv = test_xpriv()?;
        for sighash_type in [
            PsbtSighashType::from(EcdsaSighashType::None),
            PsbtSighashType::from(EcdsaSighashType::Single),
            PsbtSighashType::from(EcdsaSighashType::AllPlusAnyoneCanPay),
            PsbtSighashType::from(EcdsaSighashType::NonePlusAnyoneCanPay),
            PsbtSighashType::from(EcdsaSighashType::SinglePlusAnyoneCanPay),
        ] {
            let mut p = Psbt::deserialize(&hex::decode(TEST_PSBT_HEX)?)?;
            p.inputs[0].sighash_type = Some(sighash_type);
            assert!(ensure_sighash_all(&p).is_err(), "{sighash_type} accepted");
            let error = sign_psbt(&mut p, &[&[&xpriv]], &secp)
                .expect_err("signing must be refused")
                .to_string();
            assert!(
                error.contains(&sighash_type.to_string()),
                "unexpected error: {error}"
            );
            assert!(
                p.inputs.iter().all(|i| i.partial_sigs.is_empty()),
                "{sighash_type} produced a signature"
            );
        }
        Ok(())
    }
}
