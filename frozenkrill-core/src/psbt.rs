use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{
    Amount, EcdsaSighashType, OutPoint, PrivateKey, Psbt, PublicKey, TapSighashType, Transaction,
    TxOut, ecdsa,
    psbt::{
        GetKey, GetKeyError, IndexOutOfBoundsError, Input, KeyRequest, OutputType, PsbtSighashType,
        SignError, SigningAlgorithm, SigningKeys, SigningKeysMap,
    },
    sighash::SighashCache,
};
use log::{debug, warn};
use secrecy::{ExposeSecret, SecretBox};
type Secret<T> = SecretBox<T>;
use std::{borrow::Borrow, collections::HashMap, fs::OpenOptions, io::Read, path::Path};

use crate::{
    utils::create_file,
    wallet_description::{
        MultiSigWalletDescriptionV0, PsbtWallet, SingleSigWalletDescriptionV0, WExtendedPrivKey,
    },
};

mod v2;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::SingleSigWalletDescriptionV0 {}
    impl Sealed for super::MultiSigWalletDescriptionV0 {}
}

/// A built-in wallet whose signer only adds or updates partial signatures.
pub trait SigningWallet: PsbtWallet + sealed::Sealed {}
impl SigningWallet for SingleSigWalletDescriptionV0 {}
impl SigningWallet for MultiSigWalletDescriptionV0 {}

pub fn open_psbt_file(p: &Path) -> anyhow::Result<Psbt> {
    Psbt::deserialize(&read_file(p)?).context("failure deserializing PSBT file")
}

fn read_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .context("failure opening PSBT file")?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .context("failure reading PSBT file")?;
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
        match Psbt::deserialize(bytes) {
            Ok(psbt) => Ok(Self { psbt, v2: None }),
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

    /// Signs with a built-in wallet, which checks the inputs, fee and sighash.
    pub fn sign(
        &mut self,
        wallet: &impl SigningWallet,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<usize> {
        let signed = wallet.sign_psbt(&mut self.psbt, secp)?;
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

pub fn save_psbt_file<'a>(psbt: &Psbt, path: &'a Path) -> anyhow::Result<&'a Path> {
    create_file(&psbt.serialize(), path)
}

/// Refuses PSBTs whose inputs request a sighash type that doesn't commit to the whole
/// transaction.
///
/// With SIGHASH_NONE, SIGHASH_SINGLE or ANYONECANPAY the signature leaves some outputs or
/// inputs uncommitted, so whoever holds the signed PSBT can change them after the user
/// approved the outputs shown on screen.
pub fn ensure_sighash_all(psbt: &Psbt) -> anyhow::Result<()> {
    let allowed = [
        PsbtSighashType::from(EcdsaSighashType::All),
        // Taproot's default commits to the whole transaction just like SIGHASH_ALL
        PsbtSighashType::from(TapSighashType::Default),
    ];
    for (index, input) in psbt.inputs.iter().enumerate() {
        if let Some(sighash_type) = input.sighash_type {
            anyhow::ensure!(
                allowed.contains(&sighash_type),
                "Input {index} requests sighash type {sighash_type}, refusing to sign: only SIGHASH_ALL is supported because other types allow the transaction to be changed after it is signed"
            );
        }
    }
    Ok(())
}

/// Returns the fee after checking the transaction has outputs and the input scripts match
/// commitments in the full previous transactions.
///
/// A segwit v0 signature commits to the amount of its own input, but not to the amounts of the
/// others. Whoever writes the PSBT can lie about them to show a small fee, and combine the
/// signatures of two such sessions into a transaction with a huge one. So every input, ours or
/// not, must include its full previous transaction, whose txid the signature does commit to.
pub fn verified_fee(psbt: &Psbt) -> anyhow::Result<Amount> {
    anyhow::ensure!(
        !psbt.unsigned_tx.output.is_empty(),
        "The PSBT has no outputs, better avoid signing that"
    );
    let tx_inputs = &psbt.unsigned_tx.input;
    anyhow::ensure!(
        psbt.inputs.len() == tx_inputs.len(),
        "The PSBT describes {} inputs but its transaction has {}, refusing to sign",
        psbt.inputs.len(),
        tx_inputs.len()
    );
    let mut spent = Amount::ZERO;
    let mut first_spender = HashMap::new();
    for (index, (tx_input, input)) in tx_inputs.iter().zip(&psbt.inputs).enumerate() {
        let outpoint = tx_input.previous_output;
        if let Some(earlier) = first_spender.insert(outpoint, index) {
            anyhow::bail!(
                "Input {index} ({outpoint}) spends the same output as input {earlier}, refusing to sign"
            );
        }
        let output = verified_previous_output(input, outpoint).map_err(|problem| {
            anyhow::anyhow!(
                "Input {index} ({outpoint}) {problem}. Refusing to sign because the fee can't be verified: export the PSBT again with full previous transactions included"
            )
        })?;
        if let Some(redeem_script) = &input.redeem_script {
            anyhow::ensure!(
                output.script_pubkey == redeem_script.to_p2sh(),
                "Input {index} ({outpoint}) has a redeem_script that doesn't match the previous output, refusing to sign"
            );
        }
        if let Some(witness_script) = &input.witness_script {
            let witness_program = witness_script.to_p2wsh();
            let matches = match &input.redeem_script {
                Some(redeem_script) => *redeem_script == witness_program,
                None => {
                    output.script_pubkey == witness_program
                        || output.script_pubkey == witness_program.to_p2sh()
                }
            };
            anyhow::ensure!(
                matches,
                "Input {index} ({outpoint}) has a witness_script that doesn't match its P2WSH commitment, refusing to sign"
            );
        }
        spent = spent
            .checked_add(output.value)
            .context("The sum of the PSBT input amounts overflows, refusing to sign")?;
    }
    let sent = psbt
        .unsigned_tx
        .output
        .iter()
        .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
        .context("The sum of the PSBT output amounts overflows, refusing to sign")?;
    spent.checked_sub(sent).with_context(|| {
        format!("The PSBT outputs ({sent}) are above its inputs ({spent}), refusing to sign")
    })
}

/// The output being spent, or what is wrong with the information about it.
fn verified_previous_output(input: &Input, outpoint: OutPoint) -> Result<&TxOut, String> {
    let previous = input
        .non_witness_utxo
        .as_ref()
        .ok_or("doesn't include its full previous transaction (non_witness_utxo)")?;
    let txid = previous.compute_txid();
    if txid != outpoint.txid {
        return Err(format!("includes the wrong previous transaction ({txid})"));
    }
    let output = usize::try_from(outpoint.vout)
        .ok()
        .and_then(|vout| previous.output.get(vout))
        .ok_or_else(|| {
            format!(
                "spends an output that doesn't exist, its previous transaction has only {}",
                previous.output.len()
            )
        })?;
    match &input.witness_utxo {
        Some(claimed) if claimed.value != output.value => Err(format!(
            "claims an amount of {} in witness_utxo, but its previous transaction says {}",
            claimed.value, output.value
        )),
        Some(claimed) if claimed.script_pubkey != output.script_pubkey => Err(
            "has a script in witness_utxo that differs from its previous transaction".to_string(),
        ),
        _ => Ok(output),
    }
}

pub(super) fn sign_psbt(
    psbt: &mut Psbt,
    input_keys: &[&Secret<WExtendedPrivKey>],
    secp: &Secp256k1<All>,
) -> anyhow::Result<usize> {
    anyhow::ensure!(!input_keys.is_empty(), "No keys given for sign psbt");
    ensure_sighash_all(psbt)?;
    verified_fee(psbt)?;
    let keys = input_keys
        .iter()
        .map(|k| k.expose_secret().0.to_owned())
        .collect::<Vec<_>>();
    let provider = SignerProvider { keys };
    let result = psbt.sign_partial(&provider, secp);
    // FIXME: do we want the number of outputs signed or the number of keys used?
    let inputs_signed = result
        .into_values()
        .map(|public_keys| match public_keys {
            SigningKeys::Ecdsa(v) => v.len(),
            SigningKeys::Schnorr(v) => v.len(),
        })
        .sum();

    Ok(inputs_signed)
}

struct SignerProvider {
    keys: Vec<bitcoin::bip32::Xpriv>,
}

impl GetKey for SignerProvider {
    type Error = GetKeyError;

    fn get_key<C: bitcoin::secp256k1::Signing>(
        &self,
        key_request: KeyRequest,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error> {
        match key_request {
            KeyRequest::Pubkey(_) => Err(GetKeyError::NotSupported),
            KeyRequest::Bip32((fingerprint, path)) => {
                for xpriv in self.keys.iter() {
                    let xpriv_fingerprint = xpriv.fingerprint(secp);
                    debug!("Checking {xpriv_fingerprint} against {fingerprint} {path}");
                    if xpriv_fingerprint == fingerprint {
                        let k = xpriv.derive_priv(secp, &path)?;
                        return Ok(Some(k.to_priv()));
                    }
                }
                Ok(None)
            }
            other => {
                warn!("Unsupported key request: {other:?}");
                Err(GetKeyError::NotSupported)
            }
        }
    }
}

// Private: it signs without the checks in `sign_psbt`
trait PsbtExt {
    fn sign_partial<C, K>(
        &mut self,
        k: &K,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> SigningKeysMap
    where
        C: bitcoin::secp256k1::Signing,
        K: GetKey;
    fn output_type(&self, input_index: usize) -> Result<OutputType, SignError>;
    fn signing_algorithm(&self, input_index: usize) -> Result<SigningAlgorithm, SignError>;
    fn check_index_is_within_bounds(&self, input_index: usize)
    -> Result<(), IndexOutOfBoundsError>;
    fn checked_input(&self, input_index: usize) -> Result<&Input, IndexOutOfBoundsError>;
    fn bip32_sign_ecdsa<C, K, T>(
        &mut self,
        k: &K,
        input_index: usize,
        cache: &mut SighashCache<T>,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Result<Vec<PublicKey>, SignError>
    where
        C: bitcoin::secp256k1::Signing,
        T: Borrow<Transaction>,
        K: GetKey;
}

impl PsbtExt for Psbt {
    /// Attempts to create all signatures required by this PSBT's `bip32_derivation` field, adding
    /// them to `partial_sigs`.
    ///
    /// # Returns
    ///
    /// - Ok: A list of the public keys used in signing.
    /// - Err: Error encountered trying to calculate the sighash AND we had the signing key.
    fn bip32_sign_ecdsa<C, K, T>(
        &mut self,
        k: &K,
        input_index: usize,
        cache: &mut SighashCache<T>,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Result<Vec<PublicKey>, SignError>
    where
        C: bitcoin::secp256k1::Signing,
        T: Borrow<Transaction>,
        K: GetKey,
    {
        let msg_sighash_ty_res = self.sighash_ecdsa(input_index, cache);

        let input = &mut self.inputs[input_index]; // Index checked in call to `sighash_ecdsa`.

        let mut used = vec![]; // List of pubkeys used to sign the input.

        for (pk, key_source) in input.bip32_derivation.iter() {
            let sk = if let Ok(Some(sk)) = k.get_key(KeyRequest::Bip32(key_source.clone()), secp) {
                sk
            } else if let Ok(Some(sk)) = k.get_key(KeyRequest::Pubkey(PublicKey::new(*pk)), secp) {
                sk
            } else {
                continue;
            };

            // Only return the error if we have a secret key to sign this input.
            let (msg, sighash_ty) = match msg_sighash_ty_res {
                Err(e) => return Err(e),
                Ok((msg, sighash_ty)) => (msg, sighash_ty),
            };

            let sig = ecdsa::Signature {
                signature: secp.sign_ecdsa(&msg, &sk.inner),
                sighash_type: sighash_ty,
            };

            let pk = sk.public_key(secp);

            debug!("Signed input {input_index} with pubkey {pk}");
            input.partial_sigs.insert(pk, sig);
            used.push(pk);
        }

        debug!("Signed input {input_index} with {} keys", used.len());
        Ok(used)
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

    // like sign, but won't generate an error if some input can't be signed
    fn sign_partial<C, K>(
        &mut self,
        k: &K,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> SigningKeysMap
    where
        C: bitcoin::secp256k1::Signing,
        K: GetKey,
    {
        let tx = self.unsigned_tx.clone(); // clone because we need to mutably borrow when signing.
        let mut cache = SighashCache::new(&tx);

        let mut used = SigningKeysMap::new();

        for i in 0..self.inputs.len() {
            match self.signing_algorithm(i) {
                Ok(SigningAlgorithm::Ecdsa) => {
                    match self.bip32_sign_ecdsa(k, i, &mut cache, secp) {
                        Ok(v) if !v.is_empty() => {
                            debug!("Signed input {i}");
                            used.insert(i, SigningKeys::Ecdsa(v));
                        }
                        Ok(_) => {
                            debug!("Can't sign input {i}: no key found");
                        }
                        Err(e) => {
                            debug!("Can't sign input {i}: {e}");
                        }
                    }
                }
                Ok(SigningAlgorithm::Schnorr) => {
                    warn!("Can't sign input {i}: Schnorr signing is not supported yet");
                }
                Err(other) => {
                    warn!("Can't sign input {i}: {other}");
                }
            };
        }
        used
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::bip32::Xpriv;

    use super::*;
    use crate::{custom_logger, random_generation_utils::get_secp, slip132::FromSlip132};

    // A testnet P2WPKH spend with one input (sighash type ALL) and two outputs
    const TEST_PSBT_HEX: &str = "70736274ff010071020000000187ca9152f3540a73cfd51115277667e91a548fcf0544276f05fba9628c27fc5c0000000000fdffffff022a6203000000000016001487b78396f6f85213bce62e3374661bc578ae39d610560d00000000001600145c217d465b15f3c3041f9eac8ae88133485d4f6ae6340b00000100710200000001aa20bc793370fb83dba9a87753969fd3b9d7fd361be40a55d302f0d6fa1ddc410000000000feffffff02a8b81000000000001600149ef71340cba5b463069cfa4d781390cc9eefadb234de14d4010000001600140f4a26ef5174291b5c02b258a605d33944081b9f27cd240001011fa8b81000000000001600149ef71340cba5b463069cfa4d781390cc9eefadb2010304010000002206037a0f324d4c7baccc4da3bb2594cee6ee9f3b0771231fa7ce89b14ae191232bab0ccee87ee50000000001000000002202029402da79dd8b0d4f4d8eb625aaa79908088d0b1e10fbf70ab70fd5c84fbabbeb0ccee87ee501000000000000000000";
    // The key that signs the input of TEST_PSBT_HEX
    const TEST_SPRIV: &str = "vprv9Ks2HJ9nwsjejp3mbQnSKEEZfN9jNNAEvrBvZP6N3P473Q2u6Noskm5nSu7wyoyNZB6T4e9U5FWYPjcQFsFKFoATH6hWYkrr2GShCuAwfYs";

    fn test_xpriv() -> anyhow::Result<Secret<WExtendedPrivKey>> {
        Ok(Secret::from(Box::new(WExtendedPrivKey(
            Xpriv::from_slip132_str(TEST_SPRIV)?,
        ))))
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
        let n = sign_psbt(&mut p, &[&xpriv], &secp)?;
        assert_eq!(n, 1);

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
        // An absent sighash type means SIGHASH_ALL
        p.inputs[0].sighash_type = None;
        let xpriv = test_xpriv()?;
        assert_eq!(sign_psbt(&mut p, &[&xpriv], &secp)?, 1);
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
            let error = sign_psbt(&mut p, &[&xpriv], &secp)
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
