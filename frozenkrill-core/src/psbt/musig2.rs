//! Signing for a MuSig2 multisig, `tr(musig(...)/branch/*)`, with the PSBT fields of BIP 373, and by
//! the script of a hybrid, `tr(musig(...)/branch/*,sortedmulti_a(...))`.
//!
//! The keys and the messages to sign come from the wallet and from the checked transaction. The
//! PSBT only suggests address indexes, and brings the nonces and signatures of the other signers.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    str::FromStr,
};

use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::{
    Psbt, Script, ScriptBuf, TapLeafHash, TapSighashType, TxOut,
    bip32::ChildNumber,
    consensus::encode::serialize,
    hashes::Hash,
    psbt::{Input, PsbtSighashType, raw::Key},
    secp256k1::{All, Message, PublicKey, Secp256k1, schnorr},
    sighash::{Prevouts, SighashCache},
    taproot::{self, ControlBlock, LeafVersion},
};
use log::{debug, warn};

use crate::{
    musig2::{PartialSignature, PublicNonce, SecretNonce, Session, SpendKey},
    output_descriptor::{MusigTr, OutputDescriptor},
    wallet_description::MultiSigWalletDescriptionV0,
};

use super::{
    ErasedKeypair, SigningPsbt, SpentCoin, check_script, not_ours, sealed::SignatureCounts,
    sign_verified, spent_outputs, validate_for_signing,
};

const OUTPUT_PARTICIPANTS: u8 = 0x08;
const PARTICIPANTS: u8 = 0x1a;
pub(super) const PUBLIC_NONCE: u8 = 0x1b;
pub(super) const PARTIAL_SIGNATURE: u8 = 0x1c;

type Fields = BTreeMap<Key, Vec<u8>>;

/// How to spend from a MuSig2 multisig
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendPath {
    /// All the signers make a single signature with MuSig2
    Key,
    /// The required signers of a hybrid each sign for its script, in a single round
    Script,
}

impl FromStr for SpendPath {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "key" => Ok(Self::Key),
            "script" => Ok(Self::Script),
            _ => bail!("Got unknown spend path: {s}, expected 'key' or 'script'"),
        }
    }
}

fn public_key(bytes: &[u8]) -> anyhow::Result<PublicKey> {
    ensure!(bytes.len() == 33, "a public key must have 33 bytes");
    Ok(PublicKey::from_slice(bytes)?)
}

/// The aggregate keys and their participants in fields of type 0x1a or 0x08
fn participants(
    fields: &Fields,
    field: u8,
) -> impl Iterator<Item = anyhow::Result<(PublicKey, Vec<PublicKey>)>> {
    fields
        .iter()
        .filter(move |(key, _)| key.type_value == field)
        .map(|(key, value)| {
            ensure!(!value.is_empty(), "an aggregate key has no participants");
            let participants = value.chunks(33).map(public_key).collect::<Result<_, _>>()?;
            Ok((public_key(&key.key)?, participants))
        })
}

/// Checks the BIP 373 fields of a whole PSBT, and not only those that this wallet uses.
fn check_fields(psbt: &Psbt) -> anyhow::Result<()> {
    for (index, input) in psbt.inputs.iter().enumerate() {
        let context = || format!("Input {index} has an invalid MuSig2 field");
        for field in participants(&input.unknown, PARTICIPANTS) {
            field.with_context(context)?;
        }
        for (key, value) in &input.unknown {
            let size = match key.type_value {
                PUBLIC_NONCE => 66,
                PARTIAL_SIGNATURE => 32,
                _ => continue,
            };
            // The participant, the key it signs for and maybe the hash of a script
            ensure!(matches!(key.key.len(), 66 | 98), context());
            public_key(&key.key[..33]).with_context(context)?;
            public_key(&key.key[33..66]).with_context(context)?;
            ensure!(value.len() == size, context());
        }
    }
    for (index, output) in psbt.outputs.iter().enumerate() {
        for field in participants(&output.unknown, OUTPUT_PARTICIPANTS) {
            field.with_context(|| format!("Output {index} has an invalid MuSig2 field"))?;
        }
    }
    Ok(())
}

/// An input that spends an address of the wallet, and what has to be signed for it
struct OwnedInput {
    index: usize,
    /// Of the address, below the accounts of the signers
    path: [ChildNumber; 2],
    key: SpendKey,
    /// The only one of a hybrid
    script: Option<ScriptBuf>,
    aggregate: PublicKey,
    sighash_type: TapSighashType,
    message: [u8; 32],
}

impl OwnedInput {
    /// The field of a participant. BIP 373 names the key in the output, not the aggregate key that
    /// it comes from.
    fn field(&self, type_value: u8, participant: &PublicKey) -> Key {
        Key {
            type_value,
            key: [participant.serialize(), self.key.output_key().serialize()].concat(),
        }
    }

    /// Refuses a PSBT that describes this address in another way than the wallet
    fn check(&self, input: &Input, secp: &Secp256k1<All>) -> anyhow::Result<()> {
        for field in participants(&input.unknown, PARTICIPANTS) {
            let (aggregate, participants) = field?;
            ensure!(
                aggregate == self.aggregate && participants == self.key.participants(),
                "Input {} has other MuSig2 participants than the wallet, refusing to sign",
                self.index
            );
        }
        ensure!(
            input
                .tap_internal_key
                .is_none_or(|key| key == self.key.internal_key())
                && input
                    .tap_merkle_root
                    .is_none_or(|root| Some(root) == self.key.merkle_root())
                && input
                    .tap_scripts
                    .iter()
                    .all(|(control_block, script)| self.is_our_script(control_block, script, secp)),
            "Input {} has another Taproot internal key or scripts, which the wallet doesn't have, refusing to sign",
            self.index
        );
        Ok(())
    }

    /// Whether it's the script of the hybrid, with the proof that the output commits to it alone
    fn is_our_script(
        &self,
        control_block: &ControlBlock,
        (script, version): &(ScriptBuf, LeafVersion),
        secp: &Secp256k1<All>,
    ) -> bool {
        self.script.as_ref() == Some(script)
            && *version == LeafVersion::TapScript
            && control_block.leaf_version == *version
            && control_block.internal_key == self.key.internal_key()
            && control_block.merkle_branch.is_empty()
            && control_block.verify_taproot_commitment(
                secp,
                self.key.output_key().x_only_public_key().0,
                script,
            )
    }

    /// The names of nonces and partial signatures for our key. Those of other keys are left alone.
    fn musig2_fields<'a>(&self, input: &'a Input) -> impl Iterator<Item = &'a Key> + use<'a> {
        let output_key = self.key.output_key().serialize();
        input.unknown.keys().filter(move |field| {
            matches!(field.type_value, PUBLIC_NONCE | PARTIAL_SIGNATURE)
                && field.key.get(33..66) == Some(&output_key)
        })
    }

    /// Refuses nonces and signatures of our key for a script, since no script of the wallet uses it
    fn check_no_script_fields(&self, input: &Input) -> anyhow::Result<()> {
        ensure!(
            self.musig2_fields(input).all(|field| field.key.len() != 98),
            "Input {} has a MuSig2 nonce or signature for a script, but the wallet uses MuSig2 only without scripts",
            self.index
        );
        Ok(())
    }

    /// Refuses to start spending by one path what others already signed by the other. A nonce for
    /// the key path signs nothing, and Bitcoin Core adds it together with its signature for the
    /// script, so the script path leaves it alone.
    fn check_path(&self, input: &Input, path: SpendPath) -> anyhow::Result<()> {
        let index = self.index;
        match path {
            SpendPath::Key => {
                ensure!(
                    self.script.is_none() || input.tap_script_sigs.is_empty(),
                    "Input {index} already has signatures for the script path. To use the key path, start again from the PSBT without them"
                );
                self.check_no_script_fields(input)
            }
            SpendPath::Script => {
                self.check_no_script_fields(input)?;
                ensure!(
                    input.tap_key_sig.is_none()
                        && self
                            .musig2_fields(input)
                            .all(|field| field.type_value != PARTIAL_SIGNATURE),
                    "Input {index} already has MuSig2 signatures for the key path. To use the script path, start again from the PSBT without them"
                );
                ensure!(
                    !input.tap_scripts.is_empty(),
                    "Input {index} doesn't include its Taproot script, which is needed to spend with it. Export the PSBT again with the scripts of the wallet"
                );
                Ok(())
            }
        }
    }

    fn nonce(&self, input: &Input, participant: &PublicKey) -> anyhow::Result<PublicNonce> {
        let index = self.index;
        let nonce = input
            .unknown
            .get(&self.field(PUBLIC_NONCE, participant))
            .with_context(|| format!("Input {index} lacks the public nonce of {participant}"))?;
        nonce
            .as_slice()
            .try_into()
            .ok()
            .and_then(|nonce| PublicNonce::from_byte_array(nonce).ok())
            .with_context(|| format!("Input {index} has an invalid public nonce of {participant}"))
    }

    fn partial_signature(
        &self,
        input: &Input,
        participant: &PublicKey,
    ) -> Option<Option<PartialSignature>> {
        let signature = input
            .unknown
            .get(&self.field(PARTIAL_SIGNATURE, participant))?;
        let signature = signature.as_slice().try_into().ok();
        Some(signature.and_then(|signature| PartialSignature::from_byte_array(signature).ok()))
    }

    fn finish(&self, psbt: &mut Psbt, signature: schnorr::Signature) -> bool {
        let signature = taproot::Signature {
            signature,
            sighash_type: self.sighash_type,
        };
        let input = &mut psbt.inputs[self.index];
        input.tap_key_sig.replace(signature).is_none()
    }
}

fn leaf_hash(script: &Script) -> TapLeafHash {
    TapLeafHash::from_script(script, LeafVersion::TapScript)
}

/// What a signature commits to: by the key path, or for a script
fn message(
    psbt: &Psbt,
    prevouts: &[TxOut],
    index: usize,
    script: Option<TapLeafHash>,
) -> anyhow::Result<(TapSighashType, [u8; 32])> {
    let sighash_type = match psbt.inputs[index].taproot_hash_ty()? {
        ty @ (TapSighashType::Default | TapSighashType::All) => ty,
        other => bail!("sighash type {other} doesn't commit to everything"),
    };
    let prevouts = Prevouts::All(prevouts);
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let sighash = match script {
        None => cache.taproot_key_spend_signature_hash(index, &prevouts, sighash_type)?,
        Some(leaf) => {
            cache.taproot_script_spend_signature_hash(index, &prevouts, leaf, sighash_type)?
        }
    };
    Ok((sighash_type, sighash.to_byte_array()))
}

fn descriptor(wallet: &MultiSigWalletDescriptionV0, branch: u32) -> anyhow::Result<&MusigTr> {
    let descriptor = match branch {
        0 => &wallet.receiving_descriptor,
        _ => &wallet.change_descriptor,
    };
    match descriptor {
        OutputDescriptor::MusigTr(descriptor) if descriptor.branch() == branch => Ok(descriptor),
        _ => bail!("This isn't a MuSig2 multisig"),
    }
}

/// Checks the whole PSBT and finds the inputs of the wallet, in order. No private key is needed for
/// that.
fn owned_inputs(
    psbt: &Psbt,
    wallet: &MultiSigWalletDescriptionV0,
    path: SpendPath,
    secp: &Secp256k1<All>,
) -> anyhow::Result<(Vec<TxOut>, Vec<OwnedInput>)> {
    // Also if no input is of the wallet
    for branch in [0, 1] {
        let has_script = descriptor(wallet, branch)?.fallback_required().is_some();
        ensure!(
            path == SpendPath::Key || has_script,
            "A {} MuSig2 multisig has no script to spend with fewer signers: all of them must sign by the key path",
            wallet.configuration
        );
    }
    validate_for_signing(psbt)?;
    check_fields(psbt)?;
    let prevouts = spent_outputs(psbt).context("a spent output is missing")?;
    let mut scanned = None::<HashMap<ScriptBuf, _>>;
    let mut owned = Vec::new();
    for (index, (input, spent)) in psbt.inputs.iter().zip(&prevouts).enumerate() {
        let Some((branch, address)) = wallet.locate(input, spent, &mut scanned, secp)? else {
            continue;
        };
        let descriptor = descriptor(wallet, branch)?;
        let (key, script) = descriptor.spend_key(address, secp)?;
        ensure!(
            key.script_pubkey() == spent.script_pubkey,
            "The MuSig2 key of input {index} doesn't match the output it spends"
        );
        let leaf = match path {
            SpendPath::Key => None,
            SpendPath::Script => script.as_deref().map(leaf_hash),
        };
        let (sighash_type, message) = message(psbt, &prevouts, index, leaf)?;
        let input_to_sign = OwnedInput {
            index,
            path: descriptor.path(address)?,
            key,
            script,
            aggregate: descriptor.aggregate().public_key(),
            sighash_type,
            message,
        };
        input_to_sign.check(input, secp)?;
        input_to_sign.check_path(input, path)?;
        owned.push(input_to_sign);
    }
    Ok((prevouts, owned))
}

/// The keys of the loaded signers. One that was loaded twice is still a single signer.
fn signers(
    wallet: &MultiSigWalletDescriptionV0,
    path: &[ChildNumber],
    secp: &Secp256k1<All>,
) -> anyhow::Result<BTreeMap<PublicKey, ErasedKeypair>> {
    let signers = wallet.inputs.signers.iter();
    signers
        .map(|signer| {
            let pair = signer.multisig_keypair(path, secp)?;
            Ok((pair.0.public_key(), pair))
        })
        .collect()
}

/// Signs by the script of a hybrid with every loaded signer.
///
/// The keys come from the wallet and the place of the address, never from the key origins of the
/// PSBT, so that it also works for keys without an origin.
fn sign_by_script(
    psbt: &mut Psbt,
    wallet: &MultiSigWalletDescriptionV0,
    secp: &Secp256k1<All>,
) -> anyhow::Result<usize> {
    let (_, owned) = owned_inputs(psbt, wallet, SpendPath::Script, secp)?;
    ensure!(wallet.has_signers(), "No signer is loaded");
    let mut signatures = Vec::new();
    for input in &owned {
        let script = input.script.as_ref().context("a script is missing")?;
        for pair in signers(wallet, &input.path, secp)?.values() {
            let key = pair.0.x_only_public_key().0;
            check_script(script, &key).map_err(|problem| {
                anyhow!("Can't sign the script of input {}: {problem}", input.index)
            })?;
            let message = Message::from_digest(input.message);
            let signature = taproot::Signature {
                signature: sign_verified(&message, pair, &key, secp)?,
                sighash_type: input.sighash_type,
            };
            signatures.push((input.index, (key, leaf_hash(script)), signature));
        }
    }
    let signed = signatures.len();
    for (index, key, signature) in signatures {
        debug!("Signed input {index} with {} for its script", key.0);
        psbt.inputs[index].tap_script_sigs.insert(key, signature);
    }
    Ok(signed)
}

/// Makes both rounds at once, with every signer loaded. The nonces never leave this function.
pub(crate) fn sign_with_all(
    psbt: &mut Psbt,
    wallet: &MultiSigWalletDescriptionV0,
    secp: &Secp256k1<All>,
) -> anyhow::Result<SignatureCounts> {
    let (_, owned) = owned_inputs(psbt, wallet, SpendPath::Key, secp)?;
    let signers = signers(wallet, &[], secp)?;
    let mut signatures = Vec::with_capacity(owned.len());
    for input in &owned {
        ensure!(
            input
                .key
                .participants()
                .iter()
                .all(|key| signers.contains_key(key)),
            "Only {} of the {} signers are loaded, so a MuSig2 multisig has to be signed in two rounds",
            signers.len(),
            wallet.configuration.total
        );
        let nonces = signers
            .values()
            .map(|pair| input.key.generate_nonce(&pair.0, input.message))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let public = nonces.iter().map(|n| (n.signer(), n.public())).collect();
        let session = input.key.session(public, input.message)?;
        let partial = nonces
            .into_iter()
            .map(|nonce| {
                let signer = nonce.signer();
                Ok((signer, session.sign(nonce, &signers[&signer].0)?))
            })
            .collect::<anyhow::Result<_>>()?;
        signatures.push(session.aggregate(&partial, secp)?);
    }
    let mut counts = SignatureCounts::default();
    for (input, signature) in owned.iter().zip(signatures) {
        debug!("Signed input {} with MuSig2", input.index);
        counts.signed += 1;
        counts.added += usize::from(input.finish(psbt, signature));
    }
    Ok(counts)
}

/// A MuSig2 signature between its two rounds.
///
/// It has the secret nonces, which exist only here, in memory. They are erased when this is
/// dropped, and [`Ceremony::finish`] consumes them. The rest is what the first round showed to the
/// user and to the other signers, which must be the same in the second one.
pub struct Ceremony<'a> {
    wallet: &'a MultiSigWalletDescriptionV0,
    transaction: Vec<u8>,
    prevouts: Vec<TxOut>,
    sighashes: Vec<u32>,
    inputs: Vec<OwnedInput>,
    /// Those of each loaded signer, for each input
    nonces: Vec<Vec<SecretNonce>>,
}

/// How the second round ended, if nothing was wrong with the PSBT
pub enum SecondRound<'a> {
    /// The PSBT has the partial signatures of the loaded signers for `signed` inputs, and
    /// `complete` of them also have the final signature.
    Signed { signed: usize, complete: usize },
    /// Something that the other signers must provide is missing or invalid. Nothing was signed, so
    /// the ceremony can go on with another PSBT.
    Incomplete(Box<Ceremony<'a>>, anyhow::Error),
}

/// An absent sighash type is `SIGHASH_DEFAULT` for Taproot
fn sighashes(psbt: &Psbt) -> Vec<u32> {
    let types = psbt.inputs.iter().map(|input| input.sighash_type);
    types
        .map(|ty| ty.map_or(0, PsbtSighashType::to_u32))
        .collect()
}

impl<'a> Ceremony<'a> {
    fn start(
        psbt: &mut Psbt,
        wallet: &'a MultiSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Self> {
        let (prevouts, owned) = owned_inputs(psbt, wallet, SpendPath::Key, secp)?;
        ensure!(!owned.is_empty(), "No input of the PSBT is of this wallet");
        let signers = signers(wallet, &[], secp)?;
        ensure!(!signers.is_empty(), "No signer is loaded");
        for input in &owned {
            let fields = &psbt.inputs[input.index];
            // They are for older nonces, which this round is about to replace
            ensure!(
                input
                    .key
                    .participants()
                    .iter()
                    .all(|p| input.partial_signature(fields, p).is_none()),
                "Input {} already has MuSig2 partial signatures. Start again from the PSBT without them",
                input.index
            );
        }
        let nonces = owned
            .iter()
            .map(|input| {
                let nonces = signers
                    .values()
                    .map(|pair| input.key.generate_nonce(&pair.0, input.message));
                nonces.collect::<anyhow::Result<Vec<_>>>()
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        for (input, nonces) in owned.iter().zip(&nonces) {
            let fields = &mut psbt.inputs[input.index].unknown;
            for nonce in nonces {
                fields.insert(
                    input.field(PUBLIC_NONCE, &nonce.signer()),
                    nonce.public().serialize().to_vec(),
                );
            }
        }
        Ok(Self {
            wallet,
            transaction: serialize(&psbt.unsigned_tx),
            sighashes: sighashes(psbt),
            prevouts,
            inputs: owned,
            nonces,
        })
    }

    /// Whether a PSBT is the one of the first round, with the nonces that were made there.
    ///
    /// By now a hybrid may have signatures for its script. Bitcoin Core makes them together with its
    /// nonces, and they are for the same transaction.
    fn check(&self, psbt: &Psbt, secp: &Secp256k1<All>) -> anyhow::Result<()> {
        validate_for_signing(psbt)?;
        ensure!(
            serialize(&psbt.unsigned_tx) == self.transaction,
            "The transaction isn't the one of the first round"
        );
        ensure!(
            spent_outputs(psbt).as_ref() == Some(&self.prevouts),
            "The amounts or scripts of the inputs aren't those of the first round"
        );
        ensure!(
            sighashes(psbt) == self.sighashes,
            "The sighash types aren't those of the first round"
        );
        for (input, nonces) in self.inputs.iter().zip(&self.nonces) {
            let fields = &psbt.inputs[input.index];
            input.check(fields, secp)?;
            // It follows from the checks above, and is what will be signed
            ensure!(
                message(psbt, &self.prevouts, input.index, None)?
                    == (input.sighash_type, input.message),
                "Input {} isn't the one of the first round",
                input.index
            );
            for nonce in nonces {
                ensure!(
                    input.nonce(fields, &nonce.signer()).ok() == Some(nonce.public()),
                    "Input {} doesn't have the public nonce that {} made in the first round",
                    input.index,
                    nonce.signer()
                );
            }
        }
        Ok(())
    }

    /// Signs the PSBT of the first round after it got the public nonces of all the signers.
    ///
    /// Everything is checked for all the inputs before the first nonce is used. If the PSBT isn't
    /// the one of the first round, this returns an error and the nonces are gone.
    pub fn finish(
        self,
        psbt: &mut SigningPsbt,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<SecondRound<'a>> {
        self.check(&psbt.psbt, secp).context(
            "This PSBT can't be signed in the second round. The nonces were erased, so start again from the first round",
        )?;
        let sessions = match sessions(&self.inputs, &self.nonces, &psbt.psbt) {
            Ok(sessions) => sessions,
            Err(problem) => return Ok(SecondRound::Incomplete(Box::new(self), problem)),
        };
        let signers = signers(self.wallet, &[], secp)?;
        let mut signed = Vec::with_capacity(self.inputs.len());
        for ((input, nonces), (session, mut signatures)) in
            self.inputs.iter().zip(self.nonces).zip(sessions)
        {
            let mut own = Vec::with_capacity(nonces.len());
            for nonce in nonces {
                let signer = nonce.signer();
                let pair = signers.get(&signer).context("a signer is missing")?;
                let signature = session.sign(nonce, &pair.0)?;
                signatures.insert(signer, signature);
                own.push((input.field(PARTIAL_SIGNATURE, &signer), signature));
            }
            let complete = signatures.len() == input.key.participants().len();
            let signature = complete
                .then(|| session.aggregate(&signatures, secp))
                .transpose()?;
            signed.push((input, own, signature));
        }
        let mut complete = 0;
        for (input, own, signature) in &signed {
            let fields = &mut psbt.psbt.inputs[input.index].unknown;
            for (field, signature) in own {
                fields.insert(field.clone(), signature.serialize().to_vec());
            }
            if let Some(signature) = signature {
                input.finish(&mut psbt.psbt, *signature);
                complete += 1;
            }
        }
        psbt.record_musig2();
        Ok(SecondRound::Signed {
            signed: signed.len(),
            complete,
        })
    }
}

type SessionAndOthers<'k> = (Session<'k>, BTreeMap<PublicKey, PartialSignature>);

/// The session of each input and the signatures that the other signers already made. An error means
/// that they have to provide something else.
fn sessions<'k>(
    inputs: &'k [OwnedInput],
    nonces: &[Vec<SecretNonce>],
    psbt: &Psbt,
) -> anyhow::Result<Vec<SessionAndOthers<'k>>> {
    check_fields(psbt)?;
    let sessions = inputs.iter().zip(nonces).map(|(input, own)| {
        let fields = &psbt.inputs[input.index];
        input.check_no_script_fields(fields)?;
        let participants = input.key.participants();
        let public = participants
            .iter()
            .map(|p| Ok((*p, input.nonce(fields, p)?)))
            .collect::<anyhow::Result<_>>()?;
        let session = input.key.session(public, input.message)?;
        let mut signatures = BTreeMap::new();
        for participant in participants {
            if own.iter().any(|nonce| nonce.signer() == *participant) {
                continue;
            }
            if let Some(signature) = input.partial_signature(fields, participant) {
                let signature = signature
                    .filter(|signature| session.verify(participant, signature))
                    .with_context(|| {
                        format!(
                            "Input {} has an invalid partial signature of {participant}",
                            input.index
                        )
                    })?;
                signatures.insert(*participant, signature);
            }
        }
        Ok((session, signatures))
    });
    sessions.collect()
}

impl MultiSigWalletDescriptionV0 {
    /// Whether every signer of a MuSig2 multisig is loaded, so that one round is enough. This only
    /// compares public keys, since the user hasn't confirmed anything yet.
    pub fn has_all_musig2_signers(&self) -> anyhow::Result<bool> {
        let participants = descriptor(self, 0)?.aggregate().participants();
        let signers = self.inputs.signers.iter();
        let loaded: BTreeSet<_> = signers.map(|s| s.multisig_public_key()).collect();
        Ok(participants.iter().all(|key| loaded.contains(key)))
    }

    /// Whether this is a hybrid: a MuSig2 multisig that fewer signers can spend with a script
    pub fn has_musig2_fallback(&self) -> bool {
        descriptor(self, 0).is_ok_and(|d| d.fallback_required().is_some())
    }
}

impl SigningPsbt {
    /// Checks a PSBT for a MuSig2 multisig, to be spent by one of its paths, and returns the
    /// coin that each input spends. Only this warns about those of others, since signing repeats the
    /// checks.
    pub fn check_musig2(
        &self,
        wallet: &MultiSigWalletDescriptionV0,
        path: SpendPath,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<SpentCoin>> {
        let (prevouts, owned) = owned_inputs(&self.psbt, wallet, path, secp)?;
        let coins = prevouts.into_iter().enumerate().map(|(index, output)| {
            let signed = owned.binary_search_by_key(&index, |i| i.index).is_ok();
            if !signed {
                let input = &self.psbt.inputs[index];
                warn!("Not signing input {index}: {}", not_ours(input));
            }
            SpentCoin { output, signed }
        });
        Ok(coins.collect())
    }

    /// The first round of a MuSig2 signature: adds a new public nonce of each loaded signer to each
    /// input of the wallet. The user must have reviewed the PSBT before.
    pub fn start_musig2<'a>(
        &mut self,
        wallet: &'a MultiSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Ceremony<'a>> {
        let ceremony = Ceremony::start(&mut self.psbt, wallet, secp)?;
        self.record_musig2();
        Ok(ceremony)
    }

    /// Signs by the script of a hybrid MuSig2 multisig, in a single round, and returns the number of
    /// signatures. The user must have reviewed the PSBT before.
    pub fn sign_musig2_script(
        &mut self,
        wallet: &MultiSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<usize> {
        let signed = sign_by_script(&mut self.psbt, wallet, secp)?;
        if let Some(v2) = &mut self.v2
            && signed > 0
        {
            v2.record_signatures(&self.psbt);
        }
        Ok(signed)
    }

    fn record_musig2(&mut self) {
        if let Some(v2) = &mut self.v2 {
            v2.record_musig2(&self.psbt);
        }
    }
}

#[cfg(test)]
mod tests;
