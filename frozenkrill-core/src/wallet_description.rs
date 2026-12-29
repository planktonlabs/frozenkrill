use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{BufReader, BufWriter, Read, Write},
    mem::size_of,
    path::Path,
    str::FromStr,
    sync::Arc,
};

use anyhow::{Context, bail, ensure};
use bip39::Mnemonic;
use bitcoin::secp256k1::{All, PublicKey, Secp256k1};
use bitcoin::{
    Address, Network, NetworkKind, ScriptBuf, TapLeafHash, TxOut,
    bip32::{ChildNumber, DerivationPath, Fingerprint, KeySource, Xpub},
    key::XOnlyPublicKey,
    psbt::{Input, Psbt},
};
use itertools::Itertools;
use miniscript::{Descriptor, DescriptorPublicKey, descriptor::Wildcard};
use rand_core::{CryptoRng, RngCore};
use regex::Regex;
use secrecy::{CloneableSecret, ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
type Secret<T> = SecretBox<T>;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    MultisigInputs,
    compression::{SecretWriter, uncompress},
    encoding::VarInt,
    encryption::{MAC_LENGTH, default_decrypt},
    ms_ddpk_to_dpks, ms_dpks_to_ddpk,
    output_descriptor::OutputDescriptor,
    psbt::{
        Coin, ErasedKeypair, Preview, musig2,
        sealed::{Mode, Sealed},
        sign_psbt_inputs,
    },
    utils,
};
use once_cell::sync::Lazy;

/// The maximum number of words in a mnemonic.
const MAX_NB_WORDS: usize = 24;

pub type WalletVersionType = u32;

pub const ZERO_MULTISIG_WALLET_VERSION: WalletVersionType = 0;
pub const ZERO_SINGLESIG_WALLET_VERSION: WalletVersionType = 0;
pub const STANDARD_ENCRYPTED_WALLET_VERSION: HeaderVersionType = 0;
pub const COMPACT_ENCRYPTED_MAINNET_WALLET_VERSION: HeaderVersionType = 1;
pub const COMPACT_ENCRYPTED_TESTNET_WALLET_VERSION: HeaderVersionType = 2;
pub const COMPACT_ENCRYPTED_MAINNET_TAPROOT_WALLET_VERSION: HeaderVersionType = 3;
pub const COMPACT_ENCRYPTED_TESTNET_TAPROOT_WALLET_VERSION: HeaderVersionType = 4;
pub const COMPACT_ENCRYPTED_MAINNET_TAPROOT_MUSIG2_WALLET_VERSION: HeaderVersionType = 5;
pub const COMPACT_ENCRYPTED_TESTNET_TAPROOT_MUSIG2_WALLET_VERSION: HeaderVersionType = 6;

pub const MAX_TOTAL_SIGS_MULTISIG: u32 = 15;

/// How many addresses of a branch are checked against a PSBT's inputs or outputs without needing a
/// key origin.
pub const CHANGE_SCAN_QUANTITY: u32 = 100;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct MultisigType {
    // M-of-N
    pub required: u32, // M
    pub total: u32,    // N
}

impl MultisigType {
    pub fn new(required: u32, total: u32) -> anyhow::Result<Self> {
        anyhow::ensure!(
            required > 0,
            "Required signatures must be greater than zero"
        );
        anyhow::ensure!(
            required <= total,
            "Required ({required}) must be less than or equal to total ({total})"
        );
        anyhow::ensure!(
            total <= MAX_TOTAL_SIGS_MULTISIG,
            "Total {total} is greater than {MAX_TOTAL_SIGS_MULTISIG}"
        );
        Ok(Self { required, total })
    }

    /// MuSig2 is for several signers. If fewer than all are required, they sign with a script.
    pub fn ensure_fits(&self, script_type: ScriptType) -> anyhow::Result<()> {
        ensure!(
            script_type != ScriptType::TaprootMusig2
                || (self.total > 1 && (1..=self.total).contains(&self.required)),
            "A MuSig2 multisig needs at least two signers, like 2-of-2 or 2-of-3, not {self}"
        );
        Ok(())
    }
}

impl FromStr for MultisigType {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        static MULTISIGTYPE_RE: Lazy<Regex> =
            Lazy::new(|| Regex::new("^([0-9]+)[ -]?of[ -]?([0-9]+)$").unwrap());
        let s = s.trim().to_lowercase();
        let mut captures = MULTISIGTYPE_RE.captures_iter(s.as_str());
        let capture = captures.next().with_context(|| {
            format!("Invalid format ({s}), use a something like \"2-of-3\" or \"3-of-5\" (M-of-N)")
        })?;
        let required = capture
            .get(1)
            .context("Missing required value (M)")?
            .as_str()
            .parse()
            .map_err(|e| anyhow::anyhow!("Error parsing required (M) value: {e}"))?;
        let total = capture
            .get(2)
            .context("Missing total value (N)")?
            .as_str()
            .parse()
            .map_err(|e| anyhow::anyhow!("Error parsing total (N) value: {e}"))?;
        Self::new(required, total)
    }
}

impl std::fmt::Display for MultisigType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let m = self.required;
        let n = self.total;
        f.write_fmt(format_args!("{m}-of-{n}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigType {
    Singlesig,
    Multisig(MultisigType),
}

impl std::fmt::Display for SigType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SigType::Singlesig => f.write_str("singlesig"),
            SigType::Multisig(v) => f.write_str(&v.to_string()),
        }
    }
}

impl FromStr for SigType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "singlesig" => Ok(Self::Singlesig),
            multi if multi.contains("of") => Ok(Self::Multisig(MultisigType::from_str(multi)?)),
            // Never quoted, because it can be from a file that was picked by mistake
            _ => bail!("Invalid sigtype"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptType {
    SegwitNative,
    /// The key path for a singlesig, and a script for a multisig
    Taproot,
    /// Only for a multisig, whose signers are [`ScriptType::Taproot`] wallets. All of them sign by the
    /// key path. If fewer are required, those can sign by a script.
    TaprootMusig2,
}

impl ScriptType {
    /// The script type of the singlesig wallets that sign for a multisig of this type
    pub fn of_signers(self) -> Self {
        match self {
            Self::SegwitNative => Self::SegwitNative,
            Self::Taproot | Self::TaprootMusig2 => Self::Taproot,
        }
    }

    pub fn ensure_singlesig(self) -> anyhow::Result<()> {
        ensure!(
            self == self.of_signers(),
            "The script type {self} is only for multisigs. Its signers are {} wallets",
            self.of_signers()
        );
        Ok(())
    }
}

impl FromStr for ScriptType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "segwit-native" => Ok(Self::SegwitNative),
            "taproot" => Ok(Self::Taproot),
            "taproot-musig2" => Ok(Self::TaprootMusig2),
            // Not quoted either. For an option, clap names it with its value
            _ => bail!(
                "Got unknown script type, expected 'segwit-native', 'taproot' or 'taproot-musig2'"
            ),
        }
    }
}

impl std::fmt::Display for ScriptType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScriptType::SegwitNative => f.write_str("segwit-native"),
            ScriptType::Taproot => f.write_str("taproot"),
            ScriptType::TaprootMusig2 => f.write_str("taproot-musig2"),
        }
    }
}

#[derive(Debug)]
pub struct EncryptedWalletDescription {
    nonce: [u8; NONCE_SIZE],
    pub salt: [u8; SALT_SIZE],
    encrypted_header: [u8; ENCRYPTED_HEADER_LENGTH],
    ciphertext: Vec<u8>,
}

impl EncryptedWalletDescription {
    pub fn new(
        nonce: [u8; NONCE_SIZE],
        salt: [u8; SALT_SIZE],
        encrypted_header: [u8; ENCRYPTED_HEADER_LENGTH],
        ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            nonce,
            salt,
            encrypted_header,
            ciphertext,
        }
    }

    pub fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let mut writer = BufWriter::new(Vec::new());
        writer.write_all(&self.nonce)?;
        writer.write_all(&self.salt)?;
        writer.write_all(&self.encrypted_header)?;
        writer.write_all(&self.ciphertext)?;
        Ok(writer.into_inner()?)
    }

    /// Reads up to [`utils::MAX_WALLET_FILE_LENGTH`] bytes, because the padding can be endless
    pub fn deserialize(reader: BufReader<impl Read>) -> anyhow::Result<Self> {
        let mut reader = reader.take(utils::MAX_WALLET_FILE_LENGTH as u64);
        let mut nonce = [0u8; NONCE_SIZE];
        reader
            .read_exact(&mut nonce)
            .context("failure reading nonce")?;
        let mut salt = [0u8; SALT_SIZE];
        reader
            .read_exact(&mut salt)
            .context("failure reading salt")?;
        let mut encrypted_header = [0u8; ENCRYPTED_HEADER_LENGTH];
        reader
            .read_exact(&mut encrypted_header)
            .context("failure reading encrypted header")?;
        let mut ciphertext = Vec::new();
        reader
            .read_to_end(&mut ciphertext)
            .context("failure reading ciphertext")?;
        Ok(Self {
            nonce,
            salt,
            encrypted_header,
            ciphertext,
        })
    }

    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let encrypted_wallet = utils::buf_open_file(path)
            .with_context(|| format!("failure opening output file {path:?}"))?;
        Self::deserialize(encrypted_wallet)
            .with_context(|| format!("failure decoding output file {path:?}"))
    }

    pub fn decrypt_singlesig(
        &self,
        key: &SecretBox<[u8; KEY_SIZE]>,
        seed_password: &Option<Arc<SecretString>>,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Secret<SinglesigJsonWalletDescriptionV0>> {
        decrypt_wallet_singlesig(&self.nonce, &self.encrypted_header, &self.ciphertext, key, seed_password,secp)
            .context("failed to decrypt the wallet, check if you have used the correct password, keyfiles and difficulty parameter")
    }

    pub fn decrypt_multisig(
        &self,
        key: &SecretBox<[u8; KEY_SIZE]>,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Secret<MultisigJsonWalletDescriptionV0>> {
        decrypt_wallet_multisig(&self.nonce, &self.encrypted_header, &self.ciphertext, key, secp)
            .context("failed to decrypt the wallet, check if you have used the correct password, keyfiles and difficulty parameter")
    }
}

pub(super) fn get_singlesig_v0_derivation_path(
    script_type: &ScriptType,
    network: &Network,
) -> DerivationPath {
    let s = match (script_type, network) {
        (ScriptType::SegwitNative, Network::Bitcoin) => "84'/0'/0'",
        (ScriptType::SegwitNative, _) => "84'/1'/0'",
        (ScriptType::Taproot | ScriptType::TaprootMusig2, Network::Bitcoin) => "86'/0'/0'",
        (ScriptType::Taproot | ScriptType::TaprootMusig2, _) => "86'/1'/0'",
    };
    DerivationPath::from_str(s).expect("code to be correct")
}

pub(super) fn get_multisig_v0_derivation_path(
    script_type: &ScriptType,
    network: &Network,
) -> DerivationPath {
    let s = match (script_type, network) {
        (ScriptType::SegwitNative, Network::Bitcoin) => "48'/0'/0'/2'",
        (ScriptType::SegwitNative, _) => "48'/1'/0'/2'",
        (ScriptType::Taproot | ScriptType::TaprootMusig2, Network::Bitcoin) => "48'/0'/0'/3'",
        (ScriptType::Taproot | ScriptType::TaprootMusig2, _) => "48'/1'/0'/3'",
    };
    DerivationPath::from_str(s).expect("code to be correct")
}

#[derive(Debug, thiserror::Error)]
pub enum SingleSigValidationError {
    #[error("Seed phrases are different")]
    SeedMismatch,
    #[error("Private keys are different")]
    PrivateKeyMismatch,
    #[error("Public keys are different")]
    PublicKeyMismatch,
    #[error("Derivation paths are different")]
    DerivationPathMismatch,
    #[error("First address is different")]
    FirstAddressMismatch,
    #[error("Versions don't match")]
    VersionMismatch,
    #[error("Signature types don't match")]
    SigTypeMismatch,
    #[error("Script types don't match")]
    ScriptTypeMismatch,
    #[error("Fingerprints don't match")]
    MasterFingerprintMismatch,
}

#[derive(Debug, thiserror::Error)]
pub enum MultiSigValidationError {
    #[error("Output descriptors are different")]
    OutputDescriptorMismatch,
    #[error("Configuration mismatch")]
    ConfigurationMismatch,
    #[error("First address is different")]
    FirstAddressMismatch,
    #[error("Script types don't match")]
    ScriptTypeMismatch,
    #[error("Versions don't match")]
    VersionMismatch,
    #[error("Networks don't match")]
    NetworkMismatch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DerivedAddress {
    pub address: Address,
    pub derivation_path: DerivationPath,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AddressInfo {
    pub address: Address,
    pub index: u32,
}

fn address_range_end(start: u32, quantity: u32) -> anyhow::Result<u32> {
    start
        .checked_add(quantity)
        .with_context(|| format!("Can't derive {quantity} addresses starting at index {start}"))
}

#[derive(Clone)]
pub struct SingleSigWalletDescriptionV0 {
    pub mnemonic: Arc<Secret<bip39::Mnemonic>>,
    pub master_fingerprint: Fingerprint,
    root_key: Secret<WExtendedPrivKey>,
    singlesig_xpriv: Secret<WExtendedPrivKey>,
    singlesig_xpub: bitcoin::bip32::Xpub,
    pub singlesig_derivation_path: bitcoin::bip32::DerivationPath,
    multisig_xpriv: Secret<WExtendedPrivKey>,
    multisig_xpub: bitcoin::bip32::Xpub,
    pub multisig_derivation_path: bitcoin::bip32::DerivationPath,
    pub network: Network,
    pub script_type: ScriptType,
}

impl SingleSigWalletDescriptionV0 {
    pub fn generate(
        mnemonic: Arc<Secret<bip39::Mnemonic>>,
        seed_password: &Option<Arc<SecretString>>,
        network: bitcoin::Network,
        script_type: ScriptType,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Self> {
        script_type.ensure_singlesig()?;
        let empty_password = Arc::new(SecretString::new("".into()));
        let seed_password = seed_password.as_ref().unwrap_or(&empty_password);
        let root_key = get_root_key(&mnemonic, seed_password, network)?;
        let singlesig_derivation_path = get_singlesig_v0_derivation_path(&script_type, &network);
        let singlesig_xpriv = Secret::from(Box::new(WExtendedPrivKey(
            root_key
                .expose_secret()
                .0
                .derive_priv(secp, &singlesig_derivation_path)?,
        )));
        let singlesig_xpub =
            bitcoin::bip32::Xpub::from_priv(secp, &singlesig_xpriv.expose_secret().0);
        let multisig_derivation_path = get_multisig_v0_derivation_path(&script_type, &network);
        let multisig_xpriv = Secret::from(Box::new(WExtendedPrivKey(
            root_key
                .expose_secret()
                .0
                .derive_priv(secp, &multisig_derivation_path)?,
        )));
        let multisig_xpub =
            bitcoin::bip32::Xpub::from_priv(secp, &multisig_xpriv.expose_secret().0);
        let master_fingerprint = root_key.expose_secret().0.fingerprint(secp);
        Ok(Self {
            mnemonic,
            root_key,
            singlesig_xpriv,
            singlesig_xpub,
            singlesig_derivation_path,
            multisig_xpriv,
            multisig_xpub,
            multisig_derivation_path,
            master_fingerprint,
            network,
            script_type,
        })
    }

    /// Refuses a signer of a multisig with another script type, whose keys come from another path.
    pub fn ensure_script_type(&self, multisig: ScriptType) -> anyhow::Result<()> {
        ensure!(
            self.script_type == multisig.of_signers(),
            "Signer {} is a {} wallet, but the multisig is {multisig}",
            self.master_fingerprint,
            self.script_type
        );
        Ok(())
    }

    pub fn change_seed_password(
        &self,
        seed_password: &Option<Arc<SecretString>>,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Self> {
        Self::generate(
            Arc::clone(&self.mnemonic),
            seed_password,
            self.network,
            self.script_type,
            secp,
        )
    }

    fn derive_addresses(
        &self,
        start: u32,
        quantity: u32,
        child_number: bitcoin::bip32::ChildNumber,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<DerivedAddress>> {
        use rayon::prelude::*;
        (start..address_range_end(start, quantity)?)
            .into_par_iter()
            .map(|i| {
                let i = bitcoin::bip32::ChildNumber::from_normal_idx(i)?;
                let public_key = self
                    .singlesig_xpub
                    .derive_pub(secp, &[child_number, i])?
                    .public_key;
                let address = match self.script_type {
                    ScriptType::SegwitNative => bitcoin::Address::p2wpkh(
                        &bitcoin::PublicKey::new(public_key).try_into()?,
                        self.network,
                    ),
                    ScriptType::Taproot | ScriptType::TaprootMusig2 => bitcoin::Address::p2tr(
                        secp,
                        public_key.x_only_public_key().0,
                        None,
                        self.network,
                    ),
                };
                let full_path = self
                    .singlesig_derivation_path
                    .child(child_number)
                    .into_child(i);
                Ok(DerivedAddress {
                    derivation_path: full_path,
                    address,
                })
            })
            .collect()
    }

    pub fn derive_receiving_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<DerivedAddress>> {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                let zero = bitcoin::bip32::ChildNumber::from_normal_idx(0)?;
                self.derive_addresses(start, quantity, zero, secp)
            }
        }
    }

    pub fn derive_change_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<DerivedAddress>> {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                let one = bitcoin::bip32::ChildNumber::from_normal_idx(1)?;
                self.derive_addresses(start, quantity, one, secp)
            }
        }
    }

    pub fn derive_receiving_address(
        &self,
        index: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Address> {
        let mut addresses = self.derive_receiving_addresses(index, 1, secp)?;
        let derived_address = addresses
            .pop()
            .ok_or_else(|| anyhow::anyhow!("Unexpected empty list"))?;
        Ok(derived_address.address)
    }

    pub fn first_receiving_address(&self, secp: &Secp256k1<All>) -> anyhow::Result<Address> {
        Ok(self
            .derive_receiving_addresses(0, 1, secp)?
            .into_iter()
            .next()
            .expect("code to be correct")
            .address)
    }

    fn encoded_singlesig_xpriv(&self) -> SecretString {
        match self.script_type {
            ScriptType::SegwitNative => {
                SecretString::new(m84_slip132_encode_priv(&self.singlesig_xpriv).into())
            }
            ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                bip32_encode_priv(&self.singlesig_xpriv)
            }
        }
    }

    pub fn encoded_singlesig_xpub(&self) -> String {
        match self.script_type {
            ScriptType::SegwitNative => m84_slip132_encode_pub(&self.singlesig_xpub),
            ScriptType::Taproot | ScriptType::TaprootMusig2 => self.singlesig_xpub.to_string(),
        }
    }

    fn encoded_multisig_xpriv(&self) -> SecretString {
        match self.script_type {
            ScriptType::SegwitNative => {
                SecretString::new(m48_slip132_encode_priv(&self.multisig_xpriv).into())
            }
            ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                bip32_encode_priv(&self.multisig_xpriv)
            }
        }
    }

    pub fn encoded_multisig_xpub(&self) -> String {
        match self.script_type {
            ScriptType::SegwitNative => m48_slip132_encode_pub(&self.multisig_xpub),
            ScriptType::Taproot | ScriptType::TaprootMusig2 => self.multisig_xpub.to_string(),
        }
    }

    pub fn get_singlesig_pub_fingerprint(&self) -> Fingerprint {
        self.singlesig_xpub.fingerprint()
    }

    pub fn get_multisig_pub_fingerprint(&self) -> Fingerprint {
        self.multisig_xpub.fingerprint()
    }

    fn singlesig_public_descriptor(&self, child: ChildNumber) -> DescriptorPublicKey {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                DescriptorPublicKey::XPub(miniscript::descriptor::DescriptorXKey {
                    origin: Some((
                        self.master_fingerprint,
                        self.singlesig_derivation_path.to_owned(),
                    )),
                    xkey: self.singlesig_xpub,
                    derivation_path: vec![child].into(),
                    wildcard: miniscript::descriptor::Wildcard::Unhardened,
                })
            }
        }
    }

    fn receiving_singlesig_public_descriptor(&self) -> DescriptorPublicKey {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                self.singlesig_public_descriptor(ChildNumber::Normal { index: 0 })
            }
        }
    }

    fn change_singlesig_public_descriptor(&self) -> DescriptorPublicKey {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                self.singlesig_public_descriptor(ChildNumber::Normal { index: 1 })
            }
        }
    }

    pub fn receiving_singlesig_output_descriptor(
        &self,
    ) -> anyhow::Result<Descriptor<DescriptorPublicKey>> {
        match self.script_type {
            ScriptType::SegwitNative => Ok(Descriptor::new_wpkh(
                self.receiving_singlesig_public_descriptor(),
            )?),
            ScriptType::Taproot | ScriptType::TaprootMusig2 => Ok(Descriptor::new_tr(
                self.receiving_singlesig_public_descriptor(),
                None,
            )?),
        }
    }

    pub fn change_singlesig_output_descriptor(
        &self,
    ) -> anyhow::Result<Descriptor<DescriptorPublicKey>> {
        match self.script_type {
            ScriptType::SegwitNative => Ok(Descriptor::new_wpkh(
                self.change_singlesig_public_descriptor(),
            )?),
            ScriptType::Taproot | ScriptType::TaprootMusig2 => Ok(Descriptor::new_tr(
                self.change_singlesig_public_descriptor(),
                None,
            )?),
        }
    }

    fn multisig_public_descriptor(&self, child: ChildNumber) -> DescriptorPublicKey {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                DescriptorPublicKey::XPub(miniscript::descriptor::DescriptorXKey {
                    origin: Some((
                        self.master_fingerprint,
                        self.multisig_derivation_path.to_owned(),
                    )),
                    xkey: self.multisig_xpub,
                    derivation_path: vec![child].into(),
                    wildcard: miniscript::descriptor::Wildcard::Unhardened,
                })
            }
        }
    }

    /// Whether an input spends one of the wallet's own addresses. The origins just suggest which.
    fn owns_input(
        &self,
        input: &Input,
        spent: &TxOut,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<bool> {
        for index in suggested_indexes(&input.bip32_derivation, &input.tap_key_origins) {
            let receiving = self.derive_receiving_addresses(index, 1, secp)?;
            let change = self.derive_change_addresses(index, 1, secp)?;
            let mut addresses = receiving.iter().chain(&change);
            if addresses.any(|a| a.address.script_pubkey() == spent.script_pubkey) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The public key of the multisig account, which takes part in MuSig2
    pub(crate) fn multisig_public_key(&self) -> bitcoin::secp256k1::PublicKey {
        self.multisig_xpub.public_key
    }

    /// The key pair at a path below the multisig account. That of the account itself signs with MuSig2.
    pub(crate) fn multisig_keypair(
        &self,
        path: &[ChildNumber],
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<ErasedKeypair> {
        let key = &self.multisig_xpriv.expose_secret().0;
        let key = Zeroizing::new(WExtendedPrivKey(key.derive_priv(secp, &path)?));
        Ok(ErasedKeypair(key.0.to_keypair(secp)))
    }

    pub fn receiving_multisig_public_descriptor(&self) -> DescriptorPublicKey {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                self.multisig_public_descriptor(ChildNumber::Normal { index: 0 })
            }
        }
    }

    pub fn change_multisig_public_descriptor(&self) -> DescriptorPublicKey {
        match self.script_type {
            ScriptType::SegwitNative | ScriptType::Taproot | ScriptType::TaprootMusig2 => {
                self.multisig_public_descriptor(ChildNumber::Normal { index: 1 })
            }
        }
    }
}

impl Sealed for SingleSigWalletDescriptionV0 {
    fn sign_inputs(
        &self,
        psbt: &mut Psbt,
        mode: Mode,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Preview> {
        let singlesig = [&self.root_key, &self.singlesig_xpriv];
        let multisig = [&self.root_key, &self.multisig_xpriv];
        sign_psbt_inputs(
            psbt,
            &[&singlesig, &multisig],
            secp,
            mode,
            |input, spent| match self.owns_input(input, spent, secp)? {
                true => Ok(Coin::Ours),
                false => Ok(Coin::Elsewhere),
            },
        )
    }
}

impl PsbtWallet for SingleSigWalletDescriptionV0 {
    fn sign_psbt(&self, psbt: &mut Psbt, secp: &Secp256k1<All>) -> anyhow::Result<usize> {
        Ok(self.sign_inputs(psbt, Mode::Sign, secp)?.added)
    }

    fn get_pub_fingerprints(&self) -> Vec<Fingerprint> {
        vec![
            self.get_singlesig_pub_fingerprint(),
            self.get_multisig_pub_fingerprint(),
        ]
    }

    fn derive_change_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<Address>> {
        Ok(self
            .derive_change_addresses(start, quantity, secp)?
            .into_iter()
            .map(|a| a.address)
            .collect())
    }
}

#[derive(Default, Zeroize, ZeroizeOnDrop, Serialize, Deserialize, PartialEq, Eq)]
pub struct SinglesigJsonWalletDescriptionV0 {
    pub version: WalletVersionType,
    pub sigtype: String,
    pub seed_phrase: String,
    pub master_fingerprint: String,
    singlesig_xpriv: String,
    pub singlesig_xpub: String,
    pub singlesig_derivation_path: String,
    multisig_xpriv: String,
    pub multisig_xpub: String,
    pub multisig_derivation_path: String,
    pub singlesig_first_address: String,
    pub singlesig_receiving_output_descriptor: String,
    pub singlesig_change_output_descriptor: String,
    pub network: String,
    pub script_type: String,
}

fn same_descriptor(a: &str, b: &str) -> bool {
    a == b
        || matches!(
            (OutputDescriptor::from_str(a), OutputDescriptor::from_str(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

fn same_path(a: &str, b: &str) -> bool {
    let a = a.strip_prefix("m/").unwrap_or(a);
    let b = b.strip_prefix("m/").unwrap_or(b);
    a == b
        || matches!(
            (DerivationPath::from_str(a), DerivationPath::from_str(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

impl SinglesigJsonWalletDescriptionV0 {
    pub fn from_wallet_description(
        w: &SingleSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Secret<Self>> {
        Ok(Secret::from(Box::new(Self {
            version: ZERO_SINGLESIG_WALLET_VERSION,
            sigtype: SigType::Singlesig.to_string(),
            seed_phrase: w.mnemonic.expose_secret().to_string(),
            master_fingerprint: w.master_fingerprint.to_string(),
            singlesig_xpriv: w.encoded_singlesig_xpriv().expose_secret().to_owned(),
            singlesig_xpub: w.encoded_singlesig_xpub(),
            singlesig_derivation_path: w.singlesig_derivation_path.to_string(),
            multisig_xpriv: w.encoded_multisig_xpriv().expose_secret().to_owned(),
            multisig_xpub: w.encoded_multisig_xpub(),
            multisig_derivation_path: w.multisig_derivation_path.to_string(),
            singlesig_first_address: w.first_receiving_address(secp)?.to_string(),
            singlesig_receiving_output_descriptor: w
                .receiving_singlesig_output_descriptor()?
                .to_string(),
            singlesig_change_output_descriptor: w.change_singlesig_output_descriptor()?.to_string(),
            network: w.network.to_string(),
            script_type: w.script_type.to_string(),
        })))
    }

    pub fn to(
        &self,
        seed_password: &Option<Arc<SecretString>>,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<SingleSigWalletDescriptionV0> {
        let mnemonic = Secret::from(Box::new(bip39::Mnemonic::from_str(&self.seed_phrase)?));
        let network = MultisigJsonWalletDescriptionV0::network_from_str(&self.network)?;
        let script_type = ScriptType::from_str(&self.script_type)?;
        SingleSigWalletDescriptionV0::generate(
            Arc::new(mnemonic),
            seed_password,
            network,
            script_type,
            secp,
        )
    }

    pub fn validate_same(
        source: &Secret<SinglesigJsonWalletDescriptionV0>,
        w: &SingleSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Result<(), SingleSigValidationError>> {
        use SingleSigValidationError::*;
        let source = source.expose_secret();
        let w = Self::from_wallet_description(w, secp)?;
        let generated = w.expose_secret();
        // Destructured so a new field can't be left unchecked
        let SinglesigJsonWalletDescriptionV0 {
            version,
            sigtype,
            seed_phrase,
            master_fingerprint,
            singlesig_xpriv,
            singlesig_xpub,
            singlesig_derivation_path,
            multisig_xpriv,
            multisig_xpub,
            multisig_derivation_path,
            singlesig_first_address,
            singlesig_receiving_output_descriptor,
            singlesig_change_output_descriptor,
            network,
            script_type,
        } = generated;
        let checks = [
            (*seed_phrase == source.seed_phrase, SeedMismatch),
            (
                *singlesig_xpriv == source.singlesig_xpriv,
                PrivateKeyMismatch,
            ),
            (*multisig_xpriv == source.multisig_xpriv, PrivateKeyMismatch),
            (*singlesig_xpub == source.singlesig_xpub, PublicKeyMismatch),
            (*multisig_xpub == source.multisig_xpub, PublicKeyMismatch),
            (
                *master_fingerprint == source.master_fingerprint,
                MasterFingerprintMismatch,
            ),
            (
                *singlesig_first_address == source.singlesig_first_address,
                FirstAddressMismatch,
            ),
            (*version == source.version, VersionMismatch),
            (*sigtype == source.sigtype, SigTypeMismatch),
            (*script_type == source.script_type, ScriptTypeMismatch),
            (
                same_path(singlesig_derivation_path, &source.singlesig_derivation_path),
                DerivationPathMismatch,
            ),
            (
                same_path(multisig_derivation_path, &source.multisig_derivation_path),
                DerivationPathMismatch,
            ),
        ];
        if let Some((_, error)) = checks.into_iter().find(|(same, _)| !same) {
            return Ok(Err(error));
        }
        ensure!(*network == source.network, "Networks don't match");
        ensure!(
            same_descriptor(
                singlesig_receiving_output_descriptor,
                &source.singlesig_receiving_output_descriptor
            ),
            "Receiving output descriptors don't match"
        );
        ensure!(
            same_descriptor(
                singlesig_change_output_descriptor,
                &source.singlesig_change_output_descriptor
            ),
            "Change output descriptors don't match"
        );
        Ok(Ok(()))
    }

    pub fn deserialize(data: BufReader<impl Read>) -> anyhow::Result<Secret<Self>> {
        let w: Self = utils::parse_json(data).context("failure parsing wallet json")?;
        anyhow::ensure!(
            w.version == ZERO_SINGLESIG_WALLET_VERSION,
            "Version {} isn't {ZERO_SINGLESIG_WALLET_VERSION}",
            w.version
        );
        Ok(Secret::from(Box::new(w)))
    }

    pub fn to_vec(&self) -> anyhow::Result<SecretBox<Vec<u8>>> {
        let mut writer = SecretWriter::new(usize::MAX);
        serde_json::to_writer(&mut writer, self).context("failure serializing json")?;
        Ok(writer.into_secret())
    }

    pub fn to_vec_pretty(&self) -> anyhow::Result<SecretBox<Vec<u8>>> {
        let mut writer = SecretWriter::new(usize::MAX);
        serde_json::to_writer_pretty(&mut writer, self).context("failure serializing json")?;
        Ok(writer.into_secret())
    }

    pub fn to_string_pretty(&self) -> anyhow::Result<SecretString> {
        let json = self.to_vec_pretty()?;
        Ok(SecretString::from(std::str::from_utf8(
            json.expose_secret(),
        )?))
    }
}

#[derive(Clone)]
pub struct SingleSigCompactWalletDescriptionV0 {
    mnemonic: Arc<Secret<bip39::Mnemonic>>,
}

impl SingleSigCompactWalletDescriptionV0 {
    pub fn new(mnemonic: Arc<Secret<bip39::Mnemonic>>) -> anyhow::Result<Self> {
        Ok(Self { mnemonic })
    }

    pub fn serialize(&self) -> SecretBox<Vec<u8>> {
        let entropy = self.mnemonic.expose_secret().to_entropy();
        SecretBox::from(Box::new(entropy))
    }

    pub fn deserialize(data: BufReader<impl Read>) -> anyhow::Result<Self> {
        let mut entropy = Zeroizing::new(Vec::with_capacity(MAX_SEED_ENTROPY_BYTES + 2));
        data.take((MAX_SEED_ENTROPY_BYTES + 1) as u64)
            .read_to_end(&mut entropy)?;
        Self::from_entropy(&entropy)
    }

    fn from_entropy(entropy: &[u8]) -> anyhow::Result<Self> {
        let mnemonic = Mnemonic::from_entropy(entropy)?;
        Ok(Self {
            mnemonic: Arc::new(Secret::from(Box::new(mnemonic))),
        })
    }

    pub fn to_description(
        self,
        seed_password: &Option<Arc<SecretString>>,
        network: bitcoin::Network,
        script_type: ScriptType,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<SingleSigWalletDescriptionV0> {
        SingleSigWalletDescriptionV0::generate(
            self.mnemonic,
            seed_password,
            network,
            script_type,
            secp,
        )
    }
}

/// Checks the origin that a key claims against what the key itself says. A signer looks for its
/// private key at the path of the origin, so with a wrong one it couldn't sign.
///
/// An extended key has as many steps below the master key as its origin and its own child number is
/// the last of them. The coin type of a BIP 48 path is 0' on mainnet and 1' on the other networks. A
/// key without an origin claims nothing.
pub fn ensure_origin_matches(
    key: &DescriptorPublicKey,
    network: NetworkKind,
) -> anyhow::Result<()> {
    use ChildNumber::Hardened;
    let (origin, xkey) = match key {
        DescriptorPublicKey::Single(key) => (&key.origin, None),
        DescriptorPublicKey::XPub(key) => (&key.origin, Some(key.xkey)),
        DescriptorPublicKey::MultiXPub(key) => (&key.origin, Some(key.xkey)),
    };
    let Some((_, path)) = origin else {
        return Ok(());
    };
    if let Some(xkey) = xkey {
        ensure!(
            usize::from(xkey.depth) == path.len(),
            "The origin of the key {key} has {} steps, but the key is at depth {}",
            path.len(),
            xkey.depth
        );
        if let Some(last) = path.as_ref().last() {
            ensure!(
                xkey.child_number == *last,
                "The origin of the key {key} ends with {last}, but the key is the child {}",
                xkey.child_number
            );
        }
    }
    if let [Hardened { index: 48 }, coin_type, ..] = path.as_ref() {
        let expected = Hardened {
            index: u32::from(!network.is_mainnet()),
        };
        ensure!(
            *coin_type == expected,
            "The origin of the key {key} has the coin type {coin_type}, but its network uses {expected}"
        );
    }
    Ok(())
}

type CosignerAccount<'a> = (&'a Option<KeySource>, Xpub, &'a [ChildNumber], Wildcard);

/// The accounts behind the keys of one branch of a multisig: each key without the last step of its
/// path, which has to be the branch. Refuses raw keys, whose account can't be known.
fn cosigner_accounts(
    keys: &HashSet<DescriptorPublicKey>,
    branch: u32,
) -> anyhow::Result<HashSet<CosignerAccount<'_>>> {
    keys.iter()
        .map(|key| {
            let DescriptorPublicKey::XPub(xpub) = key else {
                bail!("The key {key} isn't an extended public key that ends with /0/* or /1/*");
            };
            match xpub.derivation_path.as_ref().split_last() {
                Some((ChildNumber::Normal { index }, account)) if *index == branch => {
                    Ok((&xpub.origin, xpub.xkey, account, xpub.wildcard))
                }
                _ => bail!("The key {key} doesn't end with /{branch}/*"),
            }
        })
        .collect()
}

/// Checks that the receiving and change addresses of a multisig belong to the same accounts of the
/// same signers, each with a key of its own for either. Without all the signers loaded, nothing else
/// tells whose keys the change goes to, or that its signer can find them.
fn ensure_same_cosigners(
    receiving: &HashSet<DescriptorPublicKey>,
    change: &HashSet<DescriptorPublicKey>,
) -> anyhow::Result<()> {
    if let Some(key) = receiving.intersection(change).next() {
        bail!(
            "The key {key} is the same for receiving and change addresses. It should end with /<0;1>/*"
        );
    }
    ensure!(
        !have_different_signers(receiving, change),
        "The receiving and change descriptors don't have the same signers"
    );
    ensure!(
        cosigner_accounts(receiving, 0)? == cosigner_accounts(change, 1)?,
        "The keys for receiving and change addresses differ in more than the last step of their paths"
    );
    Ok(())
}

/// Whether the change surely needs other signers than the receiving addresses. The same keys with
/// other paths and raw keys, which earlier versions accepted for new multisigs, don't show that.
fn have_different_signers(
    receiving: &HashSet<DescriptorPublicKey>,
    change: &HashSet<DescriptorPublicKey>,
) -> bool {
    let [receiving, change] = [receiving, change].map(|keys| {
        let extended = keys.iter().filter_map(|key| match key {
            DescriptorPublicKey::XPub(xpub) => Some((&xpub.origin, xpub.xkey)),
            _ => None,
        });
        // A key can have several accounts
        extended.counts()
    });
    receiving != change
}

/// Checks that a key is for the network and matches its origin.
fn ensure_key_matches(key: &DescriptorPublicKey, network: Network) -> anyhow::Result<()> {
    ensure!(
        key.xkey_network().is_none_or(|kind| kind == network.into()),
        "The key {key} isn't for the {network} network"
    );
    ensure_origin_matches(key, network.into())
}

/// Checks that an extended key ends with the path of its branch, where wallets look for its coins.
fn ensure_ends_with(key: &DescriptorPublicKey, branch: u32) -> anyhow::Result<()> {
    if let DescriptorPublicKey::XPub(xpub) = key {
        ensure!(
            xpub.derivation_path.as_ref() == [ChildNumber::Normal { index: branch }],
            "The key {key} doesn't end with /{branch}/*"
        );
    }
    Ok(())
}

/// What is wrong with the keys of a multisig that must still open.
#[derive(Default)]
struct KeyProblems {
    cosigners: Option<String>,
    different_signers: bool,
    paths: Option<String>,
}

/// Whether a key of a MuSig2 descriptor is the one of a loaded signer. The descriptor may leave out
/// the origin, which isn't needed to sign with MuSig2. If it has one, it must be the signer's.
fn is_musig2_key_of(key: &DescriptorPublicKey, signer: &DescriptorPublicKey) -> bool {
    match (key, signer) {
        (DescriptorPublicKey::XPub(key), DescriptorPublicKey::XPub(signer)) => {
            (key.xkey, &key.derivation_path, key.wildcard)
                == (signer.xkey, &signer.derivation_path, signer.wildcard)
                && (key.origin.is_none() || key.origin == signer.origin)
        }
        _ => false,
    }
}

pub struct MultiSigWalletDescriptionV0 {
    pub inputs: MultisigInputs,
    pub receiving_descriptor: OutputDescriptor,
    pub change_descriptor: OutputDescriptor,
    pub configuration: MultisigType,
    pub network: Network,
    pub script_type: ScriptType,
    problems: KeyProblems,
}

impl MultiSigWalletDescriptionV0 {
    pub fn generate_from_dpks(
        inputs: MultisigInputs,
        configuration: MultisigType,
        network: bitcoin::Network,
        script_type: ScriptType,
    ) -> anyhow::Result<Self> {
        Self::reopen_from_dpks(inputs, configuration, network, script_type)?.refuse_problems()
    }

    /// Like [`Self::generate_from_dpks`], but for the keys of an existing file, which may have a
    /// [`Self::cosigner_problem`] or a [`Self::path_problem`].
    pub fn reopen_from_dpks(
        inputs: MultisigInputs,
        configuration: MultisigType,
        network: bitcoin::Network,
        script_type: ScriptType,
    ) -> anyhow::Result<Self> {
        let receiving_descriptor = ms_dpks_to_ddpk(
            inputs.receiving_descriptors.clone(),
            &configuration,
            script_type,
        )?;
        let change_descriptor = ms_dpks_to_ddpk(
            inputs.change_descriptors.clone(),
            &configuration,
            script_type,
        )?;
        let problems = Self::validate_descriptors(
            &receiving_descriptor,
            &change_descriptor,
            &configuration,
            &inputs.signers,
            network,
            &script_type,
        )?;
        Ok(Self {
            inputs,
            receiving_descriptor,
            change_descriptor,
            configuration,
            network,
            script_type,
            problems,
        })
    }

    pub fn generate_from_ddpks(
        signers: Vec<SingleSigWalletDescriptionV0>,
        receiving_descriptor: OutputDescriptor,
        change_descriptor: OutputDescriptor,
        configuration: MultisigType,
        network: bitcoin::Network,
        script_type: ScriptType,
    ) -> anyhow::Result<Self> {
        Self::reopen_from_ddpks(
            signers,
            receiving_descriptor,
            change_descriptor,
            configuration,
            network,
            script_type,
        )?
        .refuse_problems()
    }

    /// Like [`Self::generate_from_ddpks`], but for the descriptors of an existing file, which may
    /// have a [`Self::cosigner_problem`] or a [`Self::path_problem`].
    pub fn reopen_from_ddpks(
        signers: Vec<SingleSigWalletDescriptionV0>,
        receiving_descriptor: OutputDescriptor,
        change_descriptor: OutputDescriptor,
        configuration: MultisigType,
        network: bitcoin::Network,
        script_type: ScriptType,
    ) -> anyhow::Result<Self> {
        let receiving_descriptors =
            ms_ddpk_to_dpks(&receiving_descriptor, &configuration, &script_type)?;
        let change_descriptors = ms_ddpk_to_dpks(&change_descriptor, &configuration, &script_type)?;
        let problems = Self::validate_descriptors(
            &receiving_descriptor,
            &change_descriptor,
            &configuration,
            &signers,
            network,
            &script_type,
        )?;
        Ok(Self {
            inputs: MultisigInputs {
                receiving_descriptors,
                change_descriptors,
                signers,
            },
            receiving_descriptor,
            change_descriptor,
            configuration,
            network,
            script_type,
            problems,
        })
    }

    /// Why the change of this wallet may belong to someone else, or be where its signers don't look
    /// for it, if it may. Its outputs are then never reported as change. Only the file of an earlier
    /// version, or one written by something else, can have this problem.
    pub fn cosigner_problem(&self) -> Option<&str> {
        self.problems.cosigners.as_deref()
    }

    /// Whether the [`Self::cosigner_problem`] is that the change needs other signers. No version
    /// created such a multisig from the keys of its signers.
    pub fn has_different_signers(&self) -> bool {
        self.problems.different_signers
    }

    /// Why the signers or other wallets may not find the coins of this wallet, if they may not. All
    /// its keys still belong to the signers. Only the file of an earlier version, or one written by
    /// something else, can have this problem.
    pub fn path_problem(&self) -> Option<&str> {
        self.problems.paths.as_deref()
    }

    fn refuse_problems(self) -> anyhow::Result<Self> {
        match self.cosigner_problem().or(self.path_problem()) {
            Some(problem) => bail!("{problem}"),
            None => Ok(self),
        }
    }

    fn derive_addresses(
        &self,
        start: u32,
        quantity: u32,
        descriptor: &OutputDescriptor,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<AddressInfo>> {
        use rayon::prelude::*;
        (start..address_range_end(start, quantity)?)
            .into_par_iter()
            .map(|i| {
                let address = descriptor.derive_address(i, self.network, secp)?;
                Ok(AddressInfo { address, index: i })
            })
            .collect()
    }

    pub fn derive_receiving_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<AddressInfo>> {
        self.derive_addresses(start, quantity, &self.receiving_descriptor, secp)
    }

    pub fn derive_change_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<AddressInfo>> {
        self.derive_addresses(start, quantity, &self.change_descriptor, secp)
    }

    pub fn derive_receiving_address(
        &self,
        index: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Address> {
        let mut addresses = self.derive_receiving_addresses(index, 1, secp)?;
        let derived_address = addresses
            .pop()
            .ok_or_else(|| anyhow::anyhow!("Unexpected empty list"))?;
        Ok(derived_address.address)
    }

    pub fn first_receiving_address(&self, secp: &Secp256k1<All>) -> anyhow::Result<AddressInfo> {
        Ok(self
            .derive_receiving_addresses(0, 1, secp)?
            .into_iter()
            .next()
            .expect("code to be correct"))
    }

    /// Checks that the first address of each branch can be derived. Keys that differ as text can still
    /// be the same public key or have no public children, and a compact file with them could be
    /// written but not opened.
    pub fn ensure_derivable(&self, secp: &Secp256k1<All>) -> anyhow::Result<()> {
        self.derive_receiving_addresses(0, 1, secp)
            .and_then(|_| self.derive_change_addresses(0, 1, secp))
            .context("Can't derive the addresses of this multisig")?;
        Ok(())
    }

    /// Whether an input with key origins spends an address that this wallet derives itself, on either
    /// branch.
    ///
    /// The root keys of the signers can also sign for their own accounts and other multisigs, where
    /// one signature may be enough to spend. The PSBT chooses the key paths, so only the script of
    /// the spent output tells whose coin it is. The origins just suggest where to look for it. If they
    /// don't help, the first [`CHANGE_SCAN_QUANTITY`] addresses are compared, which `scanned` keeps
    /// for the next input. Without origins there is no key to sign with.
    fn owns_input(
        &self,
        input: &Input,
        spent: &TxOut,
        scanned: &mut Option<HashMap<ScriptBuf, (u32, u32)>>,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<bool> {
        if input.bip32_derivation.is_empty() && input.tap_key_origins.is_empty() {
            return Ok(false);
        }
        Ok(self.locate(input, spent, scanned, secp)?.is_some())
    }

    /// The branch (0 for receiving and 1 for change) and the index of the address of this wallet
    /// that an input spends.
    pub(crate) fn locate(
        &self,
        input: &Input,
        spent: &TxOut,
        scanned: &mut Option<HashMap<ScriptBuf, (u32, u32)>>,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Option<(u32, u32)>> {
        let scripts = |start, quantity| -> anyhow::Result<HashMap<ScriptBuf, (u32, u32)>> {
            let receiving = self.derive_receiving_addresses(start, quantity, secp)?;
            let change = self.derive_change_addresses(start, quantity, secp)?;
            let receiving = receiving.iter().map(|a| (0, a));
            let addresses = receiving.chain(change.iter().map(|a| (1, a)));
            Ok(addresses
                .map(|(branch, a)| (a.address.script_pubkey(), (branch, a.index)))
                .collect())
        };
        for index in suggested_indexes(&input.bip32_derivation, &input.tap_key_origins) {
            if let Some(found) = scripts(index, 1)?.get(&spent.script_pubkey) {
                return Ok(Some(*found));
            }
        }
        let scanned = match scanned {
            Some(scanned) => scanned,
            None => scanned.insert(scripts(0, CHANGE_SCAN_QUANTITY)?),
        };
        Ok(scanned.get(&spent.script_pubkey).copied())
    }

    pub fn has_signers(&self) -> bool {
        !self.inputs.signers.is_empty()
    }

    fn validate_descriptors(
        receiving: &OutputDescriptor,
        change: &OutputDescriptor,
        configuration: &MultisigType,
        signers: &[SingleSigWalletDescriptionV0],
        network: Network,
        script_type: &ScriptType,
    ) -> anyhow::Result<KeyProblems> {
        anyhow::ensure!(
            signers.len() <= configuration.total.try_into()?,
            "Got {} signers but there are only {} signatures",
            signers.len(),
            configuration.total
        );
        if let (OutputDescriptor::MusigTr(receiving), OutputDescriptor::MusigTr(change)) =
            (receiving, change)
        {
            ensure!(
                (receiving.branch(), change.branch()) == (0, 1),
                "The receiving addresses of a MuSig2 multisig are in /0/* and the change in /1/*, not in /{}/* and /{}/*",
                receiving.branch(),
                change.branch()
            );
        }
        let receiving = ms_ddpk_to_dpks(receiving, configuration, script_type)?;
        let change = ms_ddpk_to_dpks(change, configuration, script_type)?;
        let mut problems = KeyProblems::default();
        // SegWit files that break these rules can exist, and must still open
        for (key, branch) in (receiving.iter().map(|key| (key, 0)))
            .chain(change.iter().map(|key| (key, 1)))
            .sorted()
        {
            let found = match ensure_key_matches(key, network) {
                Err(e) if *script_type != ScriptType::SegwitNative => return Err(e),
                matches => matches.and_then(|()| ensure_ends_with(key, branch)),
            };
            if let Err(e) = found {
                problems.paths.get_or_insert(e.to_string());
            }
        }
        if let Err(e) = ensure_same_cosigners(&receiving, &change) {
            problems.different_signers = have_different_signers(&receiving, &change);
            let mut keys = receiving.iter().chain(&change);
            let extended = keys.all(|key| matches!(key, DescriptorPublicKey::XPub(_)));
            // Only the paths are wrong if the signers are the same
            ensure!(
                *script_type == ScriptType::SegwitNative
                    || (extended && !problems.different_signers),
                e
            );
            problems.cosigners = Some(e.to_string());
        }
        for signer in signers {
            signer.ensure_script_type(*script_type)?;
            for (branch, keys, key) in [
                (
                    "receiving",
                    &receiving,
                    signer.receiving_multisig_public_descriptor(),
                ),
                (
                    "change",
                    &change,
                    signer.change_multisig_public_descriptor(),
                ),
            ] {
                let found = match script_type {
                    ScriptType::TaprootMusig2 => keys.iter().any(|k| is_musig2_key_of(k, &key)),
                    ScriptType::SegwitNative | ScriptType::Taproot => keys.contains(&key),
                };
                ensure!(
                    found,
                    "Wrong signer added: descriptor public key {key} not found on the {branch} list {}",
                    keys.iter().join(", ")
                );
            }
        }
        Ok(problems)
    }
}

impl Sealed for MultiSigWalletDescriptionV0 {
    fn sign_inputs(
        &self,
        psbt: &mut Psbt,
        mode: Mode,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Preview> {
        if self.script_type == ScriptType::TaprootMusig2 {
            ensure!(mode == Mode::Sign, "MuSig2 has its own check");
            let counts = musig2::sign_with_all(psbt, self, secp)?;
            return Ok(Preview {
                signed: counts.signed,
                added: counts.added,
                // `check_musig2` gave them before
                coins: Vec::new(),
                notes: Vec::new(),
            });
        }
        let keys = self
            .inputs
            .signers
            .iter()
            .flat_map(|s| [&s.root_key, &s.multisig_xpriv])
            .collect_vec();
        let mut scanned = None;
        sign_psbt_inputs(psbt, &[&keys], secp, mode, |input, spent| {
            match self.owns_input(input, spent, &mut scanned, secp)? {
                true => Ok(Coin::Ours),
                false => Ok(Coin::NotOurs),
            }
        })
    }
}

impl PsbtWallet for MultiSigWalletDescriptionV0 {
    fn sign_psbt(&self, psbt: &mut Psbt, secp: &Secp256k1<All>) -> anyhow::Result<usize> {
        Ok(self.sign_inputs(psbt, Mode::Sign, secp)?.added)
    }

    fn get_pub_fingerprints(&self) -> Vec<Fingerprint> {
        self.inputs
            .signers
            .iter()
            .map(|s| s.get_multisig_pub_fingerprint())
            .collect()
    }

    fn knows_its_change(&self) -> bool {
        self.problems.cosigners.is_none()
    }

    fn derive_change_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<Address>> {
        Ok(self
            .derive_change_addresses(start, quantity, secp)?
            .into_iter()
            .map(|i| i.address)
            .collect())
    }
}

#[derive(Clone)]
pub struct MultiSigCompactWalletDescriptionV0 {
    configuration: MultisigType,
    receiving_descriptors: HashSet<DescriptorPublicKey>,
    change_descriptors: HashSet<DescriptorPublicKey>,
}

impl MultiSigCompactWalletDescriptionV0 {
    pub fn new(
        configuration: MultisigType,
        receiving_descriptor: HashSet<DescriptorPublicKey>,
        change_descriptor: HashSet<DescriptorPublicKey>,
    ) -> anyhow::Result<Self> {
        let configuration = MultisigType::new(configuration.required, configuration.total)?;
        let total = usize::try_from(configuration.total)?;
        ensure!(
            receiving_descriptor.len() == total && change_descriptor.len() == total,
            "Expected {total} distinct keys in each descriptor"
        );
        Ok(Self {
            configuration,
            receiving_descriptors: receiving_descriptor,
            change_descriptors: change_descriptor,
        })
    }

    pub fn serialize(&self) -> anyhow::Result<Vec<u8>> {
        let mut w = BufWriter::new(Vec::new());
        VarInt::from(self.configuration.required).serialize(&mut w)?;
        VarInt::from(self.configuration.total).serialize(&mut w)?;
        VarInt(2).serialize(&mut w)?; // two descriptors coming
        for descriptor_set in [&self.receiving_descriptors, &self.change_descriptors] {
            for d in descriptor_set {
                crate::encoding::wallet::serialize_descriptor_pk(d, &mut w)?;
            }
        }
        Ok(w.into_inner()?)
    }

    pub fn deserialize(mut data: BufReader<impl Read>) -> anyhow::Result<Self> {
        fn get_u32(data: &mut BufReader<impl Read>) -> anyhow::Result<u32> {
            Ok(VarInt::deserialize(data)?.0.try_into()?)
        }
        let required = get_u32(&mut data)
            .context("error decoding 'required' field from multisig configuration")?;
        let total = get_u32(&mut data)
            .context("error decoding 'total' field from multisig configuration")?;
        // Validated before total sizes the sets below
        let configuration = MultisigType::new(required, total)?;
        fn get_descriptors(
            n: u32,
            data: &mut BufReader<impl Read>,
        ) -> anyhow::Result<HashSet<DescriptorPublicKey>> {
            let mut descriptors = HashSet::with_capacity(n.try_into()?);
            for _ in 0..n {
                descriptors.insert(crate::encoding::wallet::deserialize_descriptor_pk(data)?);
            }
            Ok(descriptors)
        }
        let descriptors_len = VarInt::deserialize(&mut data)?;
        ensure!(
            descriptors_len == VarInt(2),
            "Found unexpected number of descriptors: {descriptors_len:?}"
        );
        let receiving_descriptors = get_descriptors(total, &mut data)
            .context("error decoding receiving descriptor from multisig")?;
        let change_descriptors = get_descriptors(total, &mut data)
            .context("error decoding change descriptor from multisig")?;
        Self::new(configuration, receiving_descriptors, change_descriptors)
    }

    pub fn to_description(
        self,
        signers: Vec<SingleSigWalletDescriptionV0>,
        network: bitcoin::Network,
        script_type: ScriptType,
    ) -> anyhow::Result<MultiSigWalletDescriptionV0> {
        MultiSigWalletDescriptionV0::reopen_from_dpks(
            MultisigInputs {
                receiving_descriptors: self.receiving_descriptors,
                change_descriptors: self.change_descriptors,
                signers,
            },
            self.configuration,
            network,
            script_type,
        )
    }
}

#[derive(Default, Zeroize, ZeroizeOnDrop, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultisigJsonWalletDescriptionV0 {
    pub version: WalletVersionType,
    pub sigtype: String,
    pub receiving_output_descriptor: String,
    pub change_output_descriptor: String,
    pub first_address: String,
    pub network: String,
    pub script_type: String,
}

impl MultisigJsonWalletDescriptionV0 {
    pub fn from_wallet_description(
        w: &MultiSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Secret<Self>> {
        Ok(Secret::from(Box::new(Self {
            version: ZERO_MULTISIG_WALLET_VERSION,
            sigtype: SigType::Multisig(w.configuration).to_string(),
            receiving_output_descriptor: w.receiving_descriptor.to_string(),
            change_output_descriptor: w.change_descriptor.to_string(),
            first_address: w.first_receiving_address(secp)?.address.to_string(),
            network: w.network.to_string(),
            script_type: w.script_type.to_string(),
        })))
    }

    pub fn network_from_str(s: &str) -> anyhow::Result<Network> {
        // The error of the library quotes it
        Network::from_str(s).ok().context("Got unknown network")
    }

    pub fn network(&self) -> anyhow::Result<Network> {
        Self::network_from_str(&self.network)
    }

    pub fn script_type_from_str(s: &str) -> anyhow::Result<ScriptType> {
        ScriptType::from_str(s)
    }

    pub fn script_type(&self) -> anyhow::Result<ScriptType> {
        Self::script_type_from_str(&self.script_type)
    }

    pub fn descriptor_from_str(s: &str) -> anyhow::Result<OutputDescriptor> {
        OutputDescriptor::from_str(s)
    }

    pub fn receiving_output_descriptor(&self) -> anyhow::Result<OutputDescriptor> {
        Self::descriptor_from_str(&self.receiving_output_descriptor)
    }

    pub fn change_output_descriptor(&self) -> anyhow::Result<OutputDescriptor> {
        Self::descriptor_from_str(&self.change_output_descriptor)
    }

    pub fn configuration_from_str(s: &str) -> anyhow::Result<MultisigType> {
        // The error of an option quotes it
        MultisigType::from_str(s).ok().context("Invalid sigtype")
    }

    pub fn configuration(&self) -> anyhow::Result<MultisigType> {
        Self::configuration_from_str(&self.sigtype)
    }

    pub fn validate_same(
        source: &Secret<MultisigJsonWalletDescriptionV0>,
        w: &MultiSigWalletDescriptionV0,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Result<(), MultiSigValidationError>> {
        let source = source.expose_secret();
        let w = Self::from_wallet_description(w, secp)?;
        let generated = w.expose_secret();
        if !same_descriptor(
            &generated.receiving_output_descriptor,
            &source.receiving_output_descriptor,
        ) || !same_descriptor(
            &generated.change_output_descriptor,
            &source.change_output_descriptor,
        ) {
            Ok(Err(MultiSigValidationError::OutputDescriptorMismatch))
        } else if generated.version != source.version {
            Ok(Err(MultiSigValidationError::VersionMismatch))
        } else if generated.network != source.network {
            Ok(Err(MultiSigValidationError::NetworkMismatch))
        } else if generated.sigtype != source.sigtype {
            Ok(Err(MultiSigValidationError::ConfigurationMismatch))
        } else if generated.script_type != source.script_type {
            Ok(Err(MultiSigValidationError::ScriptTypeMismatch))
        } else if generated.first_address != source.first_address {
            Ok(Err(MultiSigValidationError::FirstAddressMismatch))
        } else {
            Ok(Ok(()))
        }
    }

    pub fn deserialize<R: Read>(data: R) -> anyhow::Result<Secret<Self>> {
        let w: Self = utils::parse_json(data).context("failure parsing wallet json")?;
        anyhow::ensure!(
            w.version == ZERO_MULTISIG_WALLET_VERSION,
            "Version {} isn't {ZERO_MULTISIG_WALLET_VERSION}",
            w.version
        );
        Ok(Secret::from(Box::new(w)))
    }

    pub fn to_vec(&self) -> anyhow::Result<SecretBox<Vec<u8>>> {
        Ok(SecretBox::from(Box::new(
            serde_json::to_vec(self).context("failure serializing json")?,
        )))
    }

    pub fn to_vec_pretty(&self) -> anyhow::Result<SecretBox<Vec<u8>>> {
        Ok(SecretBox::from(Box::new(
            serde_json::to_vec_pretty(self).context("failure serializing json")?,
        )))
    }

    pub fn to_string_pretty(&self) -> anyhow::Result<SecretString> {
        Ok(SecretString::new(
            serde_json::to_string_pretty(self)
                .context("failure serializing json")?
                .into(),
        ))
    }
}

/// The address indexes in the key origins of a PSBT input or output, lowest first: up to
/// [`MAX_TOTAL_SIGS_MULTISIG`] distinct non-hardened ones. A real one has an origin per key, so more
/// only cost time.
fn suggested_indexes(
    bip32_derivation: &BTreeMap<PublicKey, KeySource>,
    tap_key_origins: &BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
) -> impl Iterator<Item = u32> {
    let taproot = tap_key_origins.values().map(|(_, origin)| origin);
    let indexes: BTreeSet<u32> = bip32_derivation
        .values()
        .chain(taproot)
        .filter_map(|(_, path)| match path.as_ref().last() {
            Some(ChildNumber::Normal { index }) => Some(*index),
            _ => None,
        })
        .collect();
    indexes.into_iter().take(MAX_TOTAL_SIGS_MULTISIG as usize)
}

pub trait PsbtWallet {
    /// Returns the number of new signatures: (input, public key) pairs added to partial signatures,
    /// inputs that gained a Taproot key-path signature, and (input, public key, script) triples
    /// added to Taproot script-path signatures.
    fn sign_psbt(&self, psbt: &mut Psbt, secp: &Secp256k1<All>) -> anyhow::Result<usize>;

    fn get_pub_fingerprints(&self) -> Vec<Fingerprint>;

    /// Whether the addresses on the wallet's change branch are surely its own
    fn knows_its_change(&self) -> bool {
        true
    }

    fn derive_change_addresses(
        &self,
        start: u32,
        quantity: u32,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<Address>>;

    /// For each output of the transaction, the index on the wallet's change branch at which the
    /// wallet itself derives the same script, or `None` if that can't be shown.
    ///
    /// If the first [`CHANGE_SCAN_QUANTITY`] indexes yield no match, up to
    /// [`MAX_TOTAL_SIGS_MULTISIG`] distinct non-hardened indexes from the output's BIP32 and
    /// Taproot key origins are tried, lowest first. Anyone can write a key origin, so it is never
    /// proof by itself. Without a script match the output is `None`, even if it is real change. So
    /// are all of them if the wallet doesn't [know its change](Self::knows_its_change).
    fn find_change_indexes(
        &self,
        psbt: &Psbt,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<Vec<Option<u32>>> {
        if !self.knows_its_change() {
            return Ok(vec![None; psbt.unsigned_tx.output.len()]);
        }
        let scanned = self.derive_change_addresses(0, CHANGE_SCAN_QUANTITY, secp)?;
        let mut indexes = Vec::with_capacity(psbt.unsigned_tx.output.len());
        for (position, output) in psbt.unsigned_tx.output.iter().enumerate() {
            let is_ours = |address: &Address| address.script_pubkey() == output.script_pubkey;
            let mut found = (0..)
                .zip(&scanned)
                .find(|(_, a)| is_ours(a))
                .map(|(i, _)| i);
            if found.is_none() {
                let suggested = psbt
                    .outputs
                    .get(position)
                    .map(|o| suggested_indexes(&o.bip32_derivation, &o.tap_key_origins));
                for index in suggested.into_iter().flatten() {
                    if self
                        .derive_change_addresses(index, 1, secp)?
                        .iter()
                        .any(is_ours)
                    {
                        found = Some(index);
                        break;
                    }
                }
            }
            indexes.push(found);
        }
        Ok(indexes)
    }
}

#[derive(Clone)]
pub struct WExtendedPrivKey(pub bitcoin::bip32::Xpriv);

impl Zeroize for WExtendedPrivKey {
    fn zeroize(&mut self) {
        // SecretKey can't hold zeros (not a valid key), so this overwrites it with ones
        // instead, using a volatile write just like zeroize does
        self.0.private_key.non_secure_erase();
        let chain_code: &mut [u8] = self.0.chain_code.as_mut();
        chain_code.zeroize();
    }
}

impl CloneableSecret for WExtendedPrivKey {}

#[derive(Copy, Clone)]
pub enum WordCount {
    W12,
    W24,
}

impl WordCount {
    pub fn to_integer(&self) -> u8 {
        match self {
            WordCount::W12 => 12,
            WordCount::W24 => 24,
        }
    }
}

const MAX_SEED_ENTROPY_BYTES: usize = (MAX_NB_WORDS / 3) * 4;

pub fn generate_entropy_for_seeds<Rng: CryptoRng + RngCore>(
    entropy_bytes: usize,
    rng: &mut Rng,
) -> anyhow::Result<[u8; MAX_SEED_ENTROPY_BYTES]> {
    let mut entropy = [0; MAX_SEED_ENTROPY_BYTES];
    fill_seed_entropy(entropy_bytes, rng, &mut entropy)?;
    Ok(entropy)
}

/// Fills the caller's entropy buffer in place. Use a zeroizing buffer for seed material.
pub fn fill_seed_entropy(
    entropy_bytes: usize,
    rng: &mut impl CryptoRng,
    entropy: &mut [u8; MAX_SEED_ENTROPY_BYTES],
) -> anyhow::Result<()> {
    let bytes = entropy
        .get_mut(..entropy_bytes)
        .context("Invalid seed entropy length")?;
    rng.fill_bytes(bytes);
    entropy[entropy_bytes..].fill(0);
    Ok(())
}

pub fn calculate_seed_entropy_bytes(word_count: WordCount) -> usize {
    let word_count: usize = word_count.to_integer().into();
    (word_count / 3) * 4
}

pub fn generate_seeds_from_entropy(
    entropy_bytes: usize,
    entropy: &[u8; (MAX_NB_WORDS / 3) * 4],
    language: bip39::Language,
) -> anyhow::Result<Secret<bip39::Mnemonic>> {
    let bytes = entropy
        .get(..entropy_bytes)
        .context("Invalid seed entropy length")?;
    let mnemonic = bip39::Mnemonic::from_entropy_in(language, bytes)?;
    Ok(Secret::from(Box::new(mnemonic)))
}

pub fn generate_seeds<Rng: CryptoRng + RngCore>(
    rng: &mut Rng,
    word_count: WordCount,
    language: bip39::Language,
) -> anyhow::Result<Secret<bip39::Mnemonic>> {
    let entropy_bytes = calculate_seed_entropy_bytes(word_count);
    let mut entropy = Zeroizing::new([0; MAX_SEED_ENTROPY_BYTES]);
    fill_seed_entropy(entropy_bytes, rng, &mut entropy)?;
    generate_seeds_from_entropy(entropy_bytes, &entropy, language)
}

fn get_root_key(
    mnemonic: &Secret<bip39::Mnemonic>,
    passphrase: &SecretString,
    network: bitcoin::Network,
) -> anyhow::Result<Secret<WExtendedPrivKey>> {
    let seed = Secret::from(Box::new(
        mnemonic.expose_secret().to_seed(passphrase.expose_secret()),
    ));
    let root = Secret::from(Box::new(WExtendedPrivKey(
        bitcoin::bip32::Xpriv::new_master(network, seed.expose_secret())?,
    )));
    Ok(root)
}

// SLIP-132 defines no prefixes for Taproot, so BIP-86 keys keep the BIP-32 ones
fn bip32_encode_priv(key: &Secret<WExtendedPrivKey>) -> SecretString {
    SecretString::new(key.expose_secret().0.to_string().into())
}

// See https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki and https://github.com/satoshilabs/slips/blob/master/slip-0132.md
fn m84_slip132_encode_priv(key: &Secret<WExtendedPrivKey>) -> String {
    crate::slip132::ToSlip132::to_slip132_string(
        &key.expose_secret().0,
        crate::slip132::KeyApplication::SegWit,
        key.expose_secret().0.network,
    )
}

fn m84_slip132_encode_pub(key: &bitcoin::bip32::Xpub) -> String {
    crate::slip132::ToSlip132::to_slip132_string(
        key,
        crate::slip132::KeyApplication::SegWit,
        key.network,
    )
}

// See https://github.com/bitcoin/bips/blob/master/bip-0048.mediawiki
fn m48_slip132_encode_priv(key: &Secret<WExtendedPrivKey>) -> String {
    crate::slip132::ToSlip132::to_slip132_string(
        &key.expose_secret().0,
        crate::slip132::KeyApplication::SegWitMultisig,
        key.expose_secret().0.network,
    )
}

fn m48_slip132_encode_pub(key: &bitcoin::bip32::Xpub) -> String {
    crate::slip132::ToSlip132::to_slip132_string(
        key,
        crate::slip132::KeyApplication::SegWitMultisig,
        key.network,
    )
}

pub(crate) fn slip132_decode_pub(key: &str) -> anyhow::Result<bitcoin::bip32::Xpub> {
    crate::slip132::FromSlip132::from_slip132_str(key)
}

pub fn read_decode_wallet(output_file_path: &Path) -> anyhow::Result<EncryptedWalletDescription> {
    EncryptedWalletDescription::from_path(output_file_path)
        .context("the given file is invalid or the wallet has been corrupted, try another file")
}

pub const NONCE_SIZE: usize = 24;
pub const KEY_SIZE: usize = 32;
pub const SALT_SIZE: usize = 16;

pub enum DecryptedWallet {
    SingleSig(Secret<SinglesigJsonWalletDescriptionV0>),
    MultiSig(Secret<MultisigJsonWalletDescriptionV0>),
}

impl DecryptedWallet {
    pub fn singlesig(self) -> Option<Secret<SinglesigJsonWalletDescriptionV0>> {
        match self {
            Self::SingleSig(v) => Some(v),
            Self::MultiSig(_) => None,
        }
    }

    pub fn multisig(self) -> Option<Secret<MultisigJsonWalletDescriptionV0>> {
        match self {
            Self::MultiSig(v) => Some(v),
            Self::SingleSig(_) => None,
        }
    }
}

fn decrypt_header<'a>(
    nonce: &[u8; NONCE_SIZE],
    encrypted_header: &[u8; ENCRYPTED_HEADER_LENGTH],
    ciphertext: &'a [u8],
    key: &SecretBox<[u8; KEY_SIZE]>,
) -> anyhow::Result<(DecodedHeaderV0, &'a [u8])> {
    let header =
        default_decrypt(key, nonce, encrypted_header).context("failure decrypting header")?;
    let header = DecodedHeaderV0::deserialize(header.expose_secret())?;
    let ciphertext_length: usize = header.length.try_into()?;
    anyhow::ensure!(
        ciphertext_length <= ciphertext.len(),
        "ciphertext is too small: only {} instead of at least {} bytes",
        ciphertext.len(),
        header.length
    );
    let ciphertext = &ciphertext[0..ciphertext_length];
    Ok((header, ciphertext))
}

fn get_uncompressed_wallet(
    header: &DecodedHeaderV0,
    ciphertext: &[u8],
) -> anyhow::Result<SecretBox<Vec<u8>>> {
    let compressed = default_decrypt(&header.key, &header.nonce, ciphertext)
        .context("failure decrypting data")?;
    let uncompressed = SecretBox::from(Box::new(
        uncompress(compressed.expose_secret()).context("failure uncompressing decrypted data")?,
    ));
    Ok(uncompressed)
}

fn from_compact_wallet(
    header: &DecodedHeaderV0,
    ciphertext: &[u8],
) -> anyhow::Result<SingleSigCompactWalletDescriptionV0> {
    ensure!(
        ciphertext.len() <= MAX_SEED_ENTROPY_BYTES + MAC_LENGTH,
        "Compact singlesig wallet contains too much entropy"
    );
    let entropy = default_decrypt(&header.key, &header.nonce, ciphertext)
        .context("failure decrypting data")?;
    SingleSigCompactWalletDescriptionV0::from_entropy(entropy.expose_secret())
}

// TODO: perhaps the best would be to return the wallet description here
fn decrypt_wallet_singlesig(
    nonce: &[u8; NONCE_SIZE],
    encrypted_header: &[u8; ENCRYPTED_HEADER_LENGTH],
    ciphertext: &[u8],
    key: &SecretBox<[u8; KEY_SIZE]>,
    seed_password: &Option<Arc<SecretString>>,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Secret<SinglesigJsonWalletDescriptionV0>> {
    let (decrypted_header, ciphertext) = decrypt_header(nonce, encrypted_header, ciphertext, key)?;
    match decrypted_header.version.compact_params() {
        None => {
            let uncompressed = get_uncompressed_wallet(&decrypted_header, ciphertext)?;
            SinglesigJsonWalletDescriptionV0::deserialize(BufReader::new(
                uncompressed.expose_secret().as_slice(),
            ))
        }
        Some((network, script_type)) => {
            let compact = from_compact_wallet(&decrypted_header, ciphertext)?;
            // TODO: this intermediate wallet description is a bit unnecessary, try to optimize this whole process
            let wallet = compact.to_description(seed_password, network, script_type, secp)?;
            SinglesigJsonWalletDescriptionV0::from_wallet_description(&wallet, secp)
        }
    }
}

fn decrypt_wallet_multisig(
    nonce: &[u8; NONCE_SIZE],
    encrypted_header: &[u8; ENCRYPTED_HEADER_LENGTH],
    ciphertext: &[u8],
    key: &SecretBox<[u8; KEY_SIZE]>,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Secret<MultisigJsonWalletDescriptionV0>> {
    let (header, ciphertext) = decrypt_header(nonce, encrypted_header, ciphertext, key)?;
    match header.version.compact_params() {
        None => {
            let uncompressed = get_uncompressed_wallet(&header, ciphertext)?;
            MultisigJsonWalletDescriptionV0::deserialize(BufReader::new(
                uncompressed.expose_secret().as_slice(),
            ))
        }
        Some((network, script_type)) => {
            let uncompressed = get_uncompressed_wallet(&header, ciphertext)?;
            let reader = BufReader::new(uncompressed.expose_secret().as_slice());
            let compact = MultiSigCompactWalletDescriptionV0::deserialize(reader)?;
            // TODO: this intermediate wallet description is a bit unnecessary, try to optimize this whole process
            let wallet = compact.to_description(vec![], network, script_type)?;
            MultisigJsonWalletDescriptionV0::from_wallet_description(&wallet, secp)
        }
    }
}

type HeaderVersionType = u32;
type HeaderLengthType = u32;

const HEADER_VERSION_SIZE: usize = size_of::<HeaderVersionType>();
const HEADER_LENGTH_SIZE: usize = size_of::<HeaderLengthType>();
const HEADER_LENGTH: usize = KEY_SIZE + NONCE_SIZE + HEADER_VERSION_SIZE + HEADER_LENGTH_SIZE;
pub(crate) const ENCRYPTED_HEADER_LENGTH: usize = HEADER_LENGTH + MAC_LENGTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptedWalletVersion {
    V0Standard,
    V0CompactMainnet,
    V0CompactTestnet,
    V0CompactMainnetTaproot,
    V0CompactTestnetTaproot,
    V0CompactMainnetTaprootMusig2,
    V0CompactTestnetTaprootMusig2,
}

impl EncryptedWalletVersion {
    /// The network and script type that a compact version stands for. The standard version stores
    /// both inside the wallet instead.
    pub(crate) fn compact_params(self) -> Option<(Network, ScriptType)> {
        match self {
            Self::V0Standard => None,
            Self::V0CompactMainnet => Some((Network::Bitcoin, ScriptType::SegwitNative)),
            Self::V0CompactTestnet => Some((Network::Testnet, ScriptType::SegwitNative)),
            Self::V0CompactMainnetTaproot => Some((Network::Bitcoin, ScriptType::Taproot)),
            Self::V0CompactTestnetTaproot => Some((Network::Testnet, ScriptType::Taproot)),
            Self::V0CompactMainnetTaprootMusig2 => {
                Some((Network::Bitcoin, ScriptType::TaprootMusig2))
            }
            Self::V0CompactTestnetTaprootMusig2 => {
                Some((Network::Testnet, ScriptType::TaprootMusig2))
            }
        }
    }

    /// Refuses a compact version that would bring the wallet back with another script type or on
    /// another network
    pub(crate) fn ensure_matches(
        self,
        network: Network,
        script_type: ScriptType,
    ) -> anyhow::Result<()> {
        if let Some((implied_network, implied_script)) = self.compact_params() {
            ensure!(
                implied_script == script_type,
                "The compact version {self:?} is for {implied_script} wallets, not {script_type}"
            );
            ensure!(
                implied_network == network,
                "The compact version {self:?} is for {implied_network} wallets, not {network}"
            );
        }
        Ok(())
    }

    fn from_bytes(bytes: [u8; HEADER_VERSION_SIZE]) -> anyhow::Result<Self> {
        let version = HeaderVersionType::from_le_bytes(bytes);
        match version {
            STANDARD_ENCRYPTED_WALLET_VERSION => Ok(Self::V0Standard),
            COMPACT_ENCRYPTED_MAINNET_WALLET_VERSION => Ok(Self::V0CompactMainnet),
            COMPACT_ENCRYPTED_TESTNET_WALLET_VERSION => Ok(Self::V0CompactTestnet),
            COMPACT_ENCRYPTED_MAINNET_TAPROOT_WALLET_VERSION => Ok(Self::V0CompactMainnetTaproot),
            COMPACT_ENCRYPTED_TESTNET_TAPROOT_WALLET_VERSION => Ok(Self::V0CompactTestnetTaproot),
            COMPACT_ENCRYPTED_MAINNET_TAPROOT_MUSIG2_WALLET_VERSION => {
                Ok(Self::V0CompactMainnetTaprootMusig2)
            }
            COMPACT_ENCRYPTED_TESTNET_TAPROOT_MUSIG2_WALLET_VERSION => {
                Ok(Self::V0CompactTestnetTaprootMusig2)
            }
            other => bail!("Got header version {other}, which isn't supported"),
        }
    }

    fn to_bytes(self) -> [u8; HEADER_VERSION_SIZE] {
        let version: HeaderVersionType = match self {
            EncryptedWalletVersion::V0Standard => STANDARD_ENCRYPTED_WALLET_VERSION,
            EncryptedWalletVersion::V0CompactMainnet => COMPACT_ENCRYPTED_MAINNET_WALLET_VERSION,
            EncryptedWalletVersion::V0CompactTestnet => COMPACT_ENCRYPTED_TESTNET_WALLET_VERSION,
            EncryptedWalletVersion::V0CompactMainnetTaproot => {
                COMPACT_ENCRYPTED_MAINNET_TAPROOT_WALLET_VERSION
            }
            EncryptedWalletVersion::V0CompactTestnetTaproot => {
                COMPACT_ENCRYPTED_TESTNET_TAPROOT_WALLET_VERSION
            }
            EncryptedWalletVersion::V0CompactMainnetTaprootMusig2 => {
                COMPACT_ENCRYPTED_MAINNET_TAPROOT_MUSIG2_WALLET_VERSION
            }
            EncryptedWalletVersion::V0CompactTestnetTaprootMusig2 => {
                COMPACT_ENCRYPTED_TESTNET_TAPROOT_MUSIG2_WALLET_VERSION
            }
        };
        version.to_le_bytes()
    }
}

pub(crate) struct DecodedHeaderV0 {
    key: SecretBox<[u8; KEY_SIZE]>,
    nonce: [u8; NONCE_SIZE],
    version: EncryptedWalletVersion,
    length: HeaderLengthType,
}

impl DecodedHeaderV0 {
    pub(crate) fn new(
        key: SecretBox<[u8; KEY_SIZE]>,
        nonce: [u8; NONCE_SIZE],
        version: EncryptedWalletVersion,
        length: u32,
    ) -> Self {
        Self {
            key,
            nonce,
            version,
            length,
        }
    }

    // Takes a slice instead of a generic reader so the key can't end up in an
    // intermediate buffer (e.g. BufReader's) that is freed without being wiped
    fn deserialize(mut reader: &[u8]) -> anyhow::Result<Self> {
        let mut key = Secret::from(Box::new([0u8; KEY_SIZE]));
        reader
            .read_exact(key.expose_secret_mut())
            .context("failure reading key")?;
        let mut nonce = [0u8; NONCE_SIZE];
        reader
            .read_exact(&mut nonce)
            .context("failure reading nonce")?;
        let mut version = [0u8; HEADER_VERSION_SIZE];
        reader
            .read_exact(&mut version)
            .context("failure reading version")?;
        let version =
            EncryptedWalletVersion::from_bytes(version).context("failure decoding version")?;
        let mut length = [0u8; HEADER_LENGTH_SIZE];
        reader
            .read_exact(&mut length)
            .context("failure reading length")?;
        let length = HeaderLengthType::from_le_bytes(length);
        anyhow::ensure!(length > 0, "Got zero on header length");
        Ok(Self {
            nonce,
            key,
            version,
            length,
        })
    }

    pub(crate) fn serialize(&self) -> anyhow::Result<Secret<Vec<u8>>> {
        // Write straight into the secret: everything fits in its capacity, so the vector never
        // reallocates and leaves no unwiped copy of the key on the heap
        let mut secret = Secret::from(Box::new(Vec::with_capacity(HEADER_LENGTH)));
        let writer = secret.expose_secret_mut();
        writer.write_all(self.key.expose_secret())?;
        writer.write_all(&self.nonce)?;
        writer.write_all(&self.version.to_bytes())?;
        writer.write_all(&self.length.to_le_bytes())?;
        assert_eq!(writer.len(), HEADER_LENGTH);
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random_generation_utils::{get_random_key, get_random_nonce, get_secp};

    #[test]
    fn test_signing_with_shared_account_fingerprint() -> anyhow::Result<()> {
        use bitcoin::bip32::Xpriv;

        let secp = get_secp(&mut rand::rng());
        let mnemonic = Mnemonic::from_entropy(&[0; 16])?;
        let mut wallet = SingleSigWalletDescriptionV0::generate(
            Arc::new(Secret::from(Box::new(mnemonic))),
            &None,
            Network::Bitcoin,
            ScriptType::SegwitNative,
            &secp,
        )?;
        // Same fingerprint, distinct extended keys and child keys.
        let single = Xpriv::new_master(Network::Bitcoin, &[1; 32])?;
        let mut multi = Xpriv::new_master(Network::Bitcoin, &[2; 32])?;
        multi.private_key = single.private_key;
        wallet.singlesig_xpriv = Secret::from(Box::new(WExtendedPrivKey(single)));
        wallet.multisig_xpriv = Secret::from(Box::new(WExtendedPrivKey(multi)));

        let path: DerivationPath = "m/0/1".parse()?;
        let mut psbt = Psbt::deserialize(include_bytes!("../../docs/examples/unsigned.psbt"))?;
        let origin = (single.fingerprint(&secp), path.clone());
        let single_child = single
            .derive_priv(&secp, &path)?
            .to_priv()
            .public_key(&secp);
        let multi_child = multi.derive_priv(&secp, &path)?.to_priv().public_key(&secp);
        psbt.inputs[0].bip32_derivation = [(multi_child.inner, origin)].into();
        // Only the key that the input names gets a signature
        assert_eq!(wallet.sign_psbt(&mut psbt, &secp)?, 1);
        let sigs = &psbt.inputs[0].partial_sigs;
        assert!(!sigs.contains_key(&single_child) && sigs.contains_key(&multi_child));
        Ok(())
    }

    #[test]
    fn test_validate_same_checks_every_field() -> anyhow::Result<()> {
        type Json = SinglesigJsonWalletDescriptionV0;
        let secp = get_secp(&mut rand::rng());
        let mnemonic = Mnemonic::from_entropy(&[0; 16])?;
        let w = SingleSigWalletDescriptionV0::generate(
            Arc::new(Secret::from(Box::new(mnemonic))),
            &None,
            Network::Bitcoin,
            ScriptType::SegwitNative,
            &secp,
        )?;
        let check = |change: fn(&mut Json)| -> anyhow::Result<bool> {
            let mut json = Json::from_wallet_description(&w, &secp)?;
            change(json.expose_secret_mut());
            Ok(matches!(Json::validate_same(&json, &w, &secp), Ok(Ok(()))))
        };
        // Accepted: the m/ prefix of older files and another hardened notation
        assert!(check(|j| {
            j.singlesig_derivation_path.insert_str(0, "m/");
            j.multisig_derivation_path =
                format!("m/{}", j.multisig_derivation_path.replace('\'', "h"));
            let d = &j.singlesig_change_output_descriptor;
            j.singlesig_change_output_descriptor = d.split('#').next().unwrap().replace('\'', "h");
        })?);
        let changes: [fn(&mut Json); 7] = [
            |j| j.multisig_xpriv.push('x'),
            |j| j.multisig_xpub.push('x'),
            |j| j.multisig_derivation_path.push_str("/0"),
            |j| j.singlesig_receiving_output_descriptor.push('x'),
            |j| j.singlesig_change_output_descriptor.push('x'),
            |j| j.network = "testnet".into(),
            |j| {
                // The m/ prefix must not hide another mismatch
                j.singlesig_derivation_path.insert_str(0, "m/");
                j.multisig_derivation_path.push_str("/0");
            },
        ];
        for change in changes {
            assert!(!check(change)?);
        }

        let inputs = MultisigInputs {
            receiving_descriptors: [w.receiving_multisig_public_descriptor()].into(),
            change_descriptors: [w.change_multisig_public_descriptor()].into(),
            signers: vec![],
        };
        let configuration = MultisigType::new(1, 1)?;
        let m = MultiSigWalletDescriptionV0::generate_from_dpks(
            inputs,
            configuration,
            Network::Bitcoin,
            ScriptType::SegwitNative,
        )?;
        let mut json = MultisigJsonWalletDescriptionV0::from_wallet_description(&m, &secp)?;
        assert!(MultisigJsonWalletDescriptionV0::validate_same(&json, &m, &secp)?.is_ok());
        let json_mut = json.expose_secret_mut();
        json_mut.change_output_descriptor = json_mut.receiving_output_descriptor.clone();
        assert!(matches!(
            MultisigJsonWalletDescriptionV0::validate_same(&json, &m, &secp)?,
            Err(MultiSigValidationError::OutputDescriptorMismatch)
        ));
        Ok(())
    }

    #[test]
    fn test_untrusted_sizes_are_rejected() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let mnemonic = Mnemonic::from_entropy(&[0; 16])?;
        let w = SingleSigWalletDescriptionV0::generate(
            Arc::new(Secret::from(Box::new(mnemonic))),
            &None,
            Network::Bitcoin,
            ScriptType::SegwitNative,
            &secp,
        )?;
        assert!(w.derive_receiving_addresses(u32::MAX, 2, &secp).is_err());
        let descriptor = w.receiving_multisig_public_descriptor();
        assert!(
            MultiSigCompactWalletDescriptionV0::new(
                MultisigType::new(1, 2)?,
                [descriptor.clone()].into(),
                [descriptor.clone()].into()
            )
            .is_err()
        );
        let m = MultiSigCompactWalletDescriptionV0::new(
            MultisigType::new(1, 1)?,
            [descriptor.clone()].into(),
            [descriptor].into(),
        )?
        .to_description(vec![], Network::Bitcoin, ScriptType::SegwitNative)?;
        assert!(m.derive_receiving_addresses(u32::MAX, 2, &secp).is_err());
        // required 1, total u32::MAX, then two descriptor sets that never come
        let data = [1, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 2];
        assert!(
            MultiSigCompactWalletDescriptionV0::deserialize(BufReader::new(&data[..])).is_err()
        );
        Ok(())
    }

    #[test]
    fn compact_multisig_reads_long_origins() -> anyhow::Result<()> {
        use miniscript::descriptor::{DescriptorXKey, Wildcard};
        let secp = get_secp(&mut rand::rng());
        let network = Network::Testnet;
        let path: DerivationPath = vec![ChildNumber::from_hardened_idx(123_456)?; 1025].into();
        let mut receiving = HashSet::new();
        let mut change = HashSet::new();
        for i in 0..15 {
            let key = bitcoin::bip32::Xpriv::new_master(network, &[i; 32])?;
            let xkey = bitcoin::bip32::Xpub::from_priv(&secp, &key);
            let descriptor = |branch| {
                Ok::<_, anyhow::Error>(DescriptorPublicKey::XPub(DescriptorXKey {
                    origin: Some((xkey.fingerprint(), path.clone())),
                    xkey,
                    derivation_path: vec![ChildNumber::from_normal_idx(branch)?].into(),
                    wildcard: Wildcard::Unhardened,
                }))
            };
            receiving.insert(descriptor(0)?);
            change.insert(descriptor(1)?);
        }
        let configuration = MultisigType::new(15, 15)?;
        let compact = MultiSigCompactWalletDescriptionV0::new(configuration, receiving, change)?;
        let encoded = compact.serialize()?;
        let compressed = crate::compression::compress(&encoded)?;
        let decoded = uncompress(compressed.expose_secret())?;
        let decoded =
            MultiSigCompactWalletDescriptionV0::deserialize(BufReader::new(&decoded[..]))?;
        let wallet = decoded
            .clone()
            .to_description(vec![], network, ScriptType::SegwitNative)?;
        let expected = compact.to_description(vec![], network, ScriptType::SegwitNative)?;
        assert_eq!(
            wallet.first_receiving_address(&secp)?.address,
            expected.first_receiving_address(&secp)?.address
        );
        assert_eq!(wallet.change_descriptor, expected.change_descriptor);
        Ok(())
    }

    #[test]
    fn test_seed_address_generation() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;
        // BIP 84 test vectors
        let seed_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Secret::from(Box::new(bip39::Mnemonic::from_str(seed_phrase)?));
        let mut rng = rand::rng();
        let secp = get_secp(&mut rng);
        let w = SingleSigWalletDescriptionV0::generate(
            Arc::new(mnemonic),
            &None,
            Network::Bitcoin,
            ScriptType::SegwitNative,
            &secp,
        )?;
        assert_eq!(
            w.first_receiving_address(&secp)?.to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        let second_address = w.derive_receiving_address(1, &secp)?;
        assert_eq!(
            second_address.to_string(),
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"
        );
        let jsonw = SinglesigJsonWalletDescriptionV0::from_wallet_description(&w, &secp)?;
        assert_eq!(
            jsonw.expose_secret().singlesig_xpriv,
            "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE"
        );
        assert_eq!(
            jsonw.expose_secret().singlesig_xpub,
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
        );

        Ok(())
    }

    #[test]
    fn taproot_wallet_matches_bip86_vectors() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;
        // https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki#test-vectors
        let seed_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic = Arc::new(Secret::from(Box::new(Mnemonic::from_str(seed_phrase)?)));
        let secp = get_secp(&mut rand::rng());
        let generate = |network| {
            let mnemonic = Arc::clone(&mnemonic);
            SingleSigWalletDescriptionV0::generate(
                mnemonic,
                &None,
                network,
                ScriptType::Taproot,
                &secp,
            )
        };
        let w = generate(Network::Bitcoin)?;
        let json = SinglesigJsonWalletDescriptionV0::from_wallet_description(&w, &secp)?;
        let json = json.expose_secret();
        let xpub = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
        assert_eq!(
            json.singlesig_xpriv,
            "xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk"
        );
        assert_eq!(json.singlesig_xpub, xpub);
        assert_eq!(json.singlesig_derivation_path, "86'/0'/0'");
        assert_eq!(json.multisig_derivation_path, "48'/0'/0'/3'");
        assert!(json.multisig_xpub.starts_with("xpub"));
        assert_eq!(json.script_type, "taproot");
        assert_eq!(
            json.singlesig_first_address,
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
        assert_eq!(
            w.derive_receiving_address(1, &secp)?.to_string(),
            "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh"
        );
        assert_eq!(
            w.derive_change_addresses(0, 1, &secp)?[0]
                .address
                .to_string(),
            "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"
        );
        // The exported descriptors lead other wallets to the same addresses.
        for (descriptor, branch, address) in [
            (
                w.receiving_singlesig_output_descriptor()?,
                0,
                w.derive_receiving_address(7, &secp)?,
            ),
            (
                w.change_singlesig_output_descriptor()?,
                1,
                w.derive_change_addresses(7, 1, &secp)?.remove(0).address,
            ),
        ] {
            let text = descriptor.to_string();
            assert!(text.starts_with(&format!("tr([73c5da0a/86'/0'/0']{xpub}/{branch}/*)")));
            let index_7 = descriptor.at_derivation_index(7)?;
            assert_eq!(index_7.address(Network::Bitcoin)?, address);
        }

        let testnet = generate(Network::Testnet)?;
        let json = SinglesigJsonWalletDescriptionV0::from_wallet_description(&testnet, &secp)?;
        let json = json.expose_secret();
        assert_eq!(json.singlesig_derivation_path, "86'/1'/0'");
        assert_eq!(json.multisig_derivation_path, "48'/1'/0'/3'");
        assert!(json.singlesig_xpriv.starts_with("tprv"));
        assert!(json.multisig_xpub.starts_with("tpub"));
        assert!(json.singlesig_first_address.starts_with("tb1p"));
        Ok(())
    }

    fn signer(
        seed: u8,
        network: Network,
        script_type: ScriptType,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<SingleSigWalletDescriptionV0> {
        let mnemonic = Arc::new(Secret::from(Box::new(Mnemonic::from_entropy(&[seed; 16])?)));
        SingleSigWalletDescriptionV0::generate(mnemonic, &None, network, script_type, secp)
    }

    fn inputs_of(signers: Vec<SingleSigWalletDescriptionV0>) -> MultisigInputs {
        let receiving = signers
            .iter()
            .map(|s| s.receiving_multisig_public_descriptor());
        let change = signers
            .iter()
            .map(|s| s.change_multisig_public_descriptor());
        MultisigInputs {
            receiving_descriptors: receiving.collect(),
            change_descriptors: change.collect(),
            signers,
        }
    }

    fn encrypt_multisig(
        inputs: MultisigInputs,
        configuration: MultisigType,
        network: Network,
        script_type: ScriptType,
        version: EncryptedWalletVersion,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<EncryptedWalletDescription> {
        let bytes = crate::generate_encrypted_encoded_multisig_wallet(
            configuration,
            inputs,
            &Secret::from(Box::new([1; KEY_SIZE])),
            Secret::from(Box::new([2; KEY_SIZE])),
            [3; SALT_SIZE],
            [4; NONCE_SIZE],
            [5; NONCE_SIZE],
            crate::get_padder(&mut rand::rng(), &crate::PaddingParams::default())?,
            script_type,
            network,
            version,
            secp,
        )?;
        EncryptedWalletDescription::deserialize(BufReader::new(&bytes[..]))
    }

    #[test]
    fn multisig_refuses_signers_of_another_script_type() -> anyhow::Result<()> {
        use EncryptedWalletVersion::*;
        let secp = get_secp(&mut rand::rng());
        let configuration = MultisigType::new(2, 2)?;
        for (multisig, other, compact) in [
            (
                ScriptType::Taproot,
                ScriptType::SegwitNative,
                V0CompactMainnetTaproot,
            ),
            (
                ScriptType::SegwitNative,
                ScriptType::Taproot,
                V0CompactMainnet,
            ),
            (
                ScriptType::TaprootMusig2,
                ScriptType::SegwitNative,
                V0CompactMainnetTaprootMusig2,
            ),
        ] {
            let says = format!("is a {other} wallet, but the multisig is {multisig}");
            let signer = |seed| signer(seed, Network::Bitcoin, other, &secp);
            let inputs = inputs_of(vec![signer(0)?, signer(1)?]);
            for version in [V0Standard, compact] {
                let error = encrypt_multisig(
                    inputs.clone(),
                    configuration,
                    Network::Bitcoin,
                    multisig,
                    version,
                    &secp,
                )
                .err()
                .context("signer accepted in a file")?;
                assert!(format!("{error:#}").contains(&says), "{error:#}");
            }
        }
        Ok(())
    }

    #[test]
    fn standard_multisigs_of_15_keys_are_saved() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let network = Network::Testnet;
        let configuration = MultisigType::new(8, 15)?;
        for script_type in [
            ScriptType::SegwitNative,
            ScriptType::Taproot,
            ScriptType::TaprootMusig2,
        ] {
            let signers = (0..15)
                .map(|seed| signer(seed, network, script_type.of_signers(), &secp))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let inputs = inputs_of(signers);
            let wallet = MultiSigWalletDescriptionV0::generate_from_dpks(
                inputs.clone(),
                configuration,
                network,
                script_type,
            )?;
            let key = Secret::from(Box::new([1; KEY_SIZE]));
            let save = |padding: Option<u32>| {
                let params = crate::PaddingParams::new(padding.is_none(), padding, padding)?;
                crate::generate_encrypted_encoded_multisig_wallet(
                    configuration,
                    inputs.clone(),
                    &key,
                    Secret::from(Box::new([2; KEY_SIZE])),
                    [3; SALT_SIZE],
                    [4; NONCE_SIZE],
                    [5; NONCE_SIZE],
                    crate::get_padder(&mut rand::rng(), &params)?,
                    script_type,
                    network,
                    EncryptedWalletVersion::V0Standard,
                    &secp,
                )
            };
            let file = save(Some(7))?;
            // Only the random padding is added to one that is already large
            assert_eq!(file.len(), save(None)?.len() + 7);
            let file = EncryptedWalletDescription::deserialize(BufReader::new(&file[..]))?;
            assert!(file.ciphertext.len() > crate::MINIMUM_CIPHERTEXT_SIZE_BYTES + 7);
            let json = file.decrypt_multisig(&key, &secp)?;
            assert!(MultisigJsonWalletDescriptionV0::validate_same(&json, &wallet, &secp)?.is_ok());
        }
        Ok(())
    }

    #[test]
    fn taproot_multisig_round_trips() -> anyhow::Result<()> {
        use EncryptedWalletVersion::*;
        let secp = get_secp(&mut rand::rng());
        let (script, musig) = (ScriptType::Taproot, ScriptType::TaprootMusig2);
        for (network, script_type, required, compact) in [
            (Network::Bitcoin, script, 2, V0CompactMainnetTaproot),
            (Network::Testnet, script, 2, V0CompactTestnetTaproot),
            (Network::Bitcoin, musig, 3, V0CompactMainnetTaprootMusig2),
            (Network::Testnet, musig, 3, V0CompactTestnetTaprootMusig2),
            (Network::Bitcoin, musig, 2, V0CompactMainnetTaprootMusig2),
            (Network::Testnet, musig, 1, V0CompactTestnetTaprootMusig2),
        ] {
            let (path, prefix) = match network {
                Network::Bitcoin => ("/48'/0'/0'/3']xpub", "bc1p"),
                _ => ("/48'/1'/0'/3']tpub", "tb1p"),
            };
            // A hybrid names the keys again in its script
            let (form, named) = match (script_type, required) {
                (ScriptType::TaprootMusig2, 3) => ("tr(musig([", 3),
                (ScriptType::TaprootMusig2, _) => ("tr(musig([", 6),
                _ => (
                    "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0,sortedmulti_a(2,[",
                    3,
                ),
            };
            let configuration = MultisigType::new(required, 3)?;
            let signers = (0..3)
                .map(|seed| signer(seed, network, ScriptType::Taproot, &secp))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let inputs = inputs_of(signers.clone());
            let wallet = MultiSigWalletDescriptionV0::generate_from_dpks(
                inputs.clone(),
                configuration,
                network,
                script_type,
            )?;
            for version in [V0Standard, compact] {
                let file = encrypt_multisig(
                    inputs.clone(),
                    configuration,
                    network,
                    script_type,
                    version,
                    &secp,
                )?;
                let json = file.decrypt_multisig(&Secret::from(Box::new([1; KEY_SIZE])), &secp)?;
                assert!(
                    MultisigJsonWalletDescriptionV0::validate_same(&json, &wallet, &secp)?.is_ok()
                );
                let json = json.expose_secret();
                assert_eq!(json.script_type, script_type.to_string());
                assert!(json.first_address.starts_with(prefix));
                let text = &json.receiving_output_descriptor;
                assert!(text.starts_with(form), "{text}");
                assert_eq!(text.matches(path).count(), named);
                let open = |script_type| {
                    MultiSigWalletDescriptionV0::generate_from_ddpks(
                        signers.clone(),
                        json.receiving_output_descriptor()?,
                        json.change_output_descriptor()?,
                        json.configuration()?,
                        json.network()?,
                        script_type,
                    )
                };
                let opened = open(json.script_type()?)?;
                assert_eq!(opened.receiving_descriptor, wallet.receiving_descriptor);
                assert_eq!(opened.change_descriptor, wallet.change_descriptor);
                assert!(open(ScriptType::SegwitNative).is_err());
            }
            // No file is written for another network or script type
            for on in [Network::Bitcoin, Network::Testnet] {
                for version in [
                    V0Standard,
                    V0CompactMainnet,
                    V0CompactTestnet,
                    V0CompactMainnetTaproot,
                    V0CompactTestnetTaproot,
                    V0CompactMainnetTaprootMusig2,
                    V0CompactTestnetTaprootMusig2,
                ] {
                    let file = encrypt_multisig(
                        inputs.clone(),
                        configuration,
                        on,
                        script_type,
                        version,
                        &secp,
                    );
                    let fits = on == network && [V0Standard, compact].contains(&version);
                    assert_eq!(file.is_ok(), fits, "{version:?}, {network} keys on {on}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn taproot_multisig_keys_and_signers_are_validated() -> anyhow::Result<()> {
        use Network::{Bitcoin, Testnet};
        use ScriptType::{SegwitNative, Taproot};
        let secp = get_secp(&mut rand::rng());
        let configuration = MultisigType::new(2, 3)?;
        let signers = (0..3)
            .map(|seed| signer(seed, Bitcoin, Taproot, &secp))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let wallet = MultiSigWalletDescriptionV0::generate_from_dpks(
            inputs_of(signers.clone()),
            configuration,
            Bitcoin,
            Taproot,
        )?;
        let (receiving, change) = (&wallet.receiving_descriptor, &wallet.change_descriptor);
        let stranger = [signer(9, Bitcoin, Taproot, &secp)?];
        let owner = signers[0].receiving_multisig_public_descriptor();
        let spendable = receiving.to_string().replace(
            "tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
            &format!("tr({owner}"),
        );
        let spendable = OutputDescriptor::from_str(spendable.split('#').next().unwrap())?;
        let error = |[receiving, change]: [&OutputDescriptor; 2],
                     signers: &[SingleSigWalletDescriptionV0],
                     network,
                     script_type| {
            MultiSigWalletDescriptionV0::generate_from_ddpks(
                signers.to_vec(),
                receiving.clone(),
                change.clone(),
                configuration,
                network,
                script_type,
            )
            .map_or_else(|e| e.to_string(), |_| "accepted".into())
        };
        let ours = [receiving, change];
        // The same keys with one origin changed
        let edited = |from: &str, to: &str| {
            let text = receiving.to_string().replacen(from, to, 1);
            OutputDescriptor::from_str(text.split('#').next().unwrap())
        };
        let testnet_path = edited("/48'/0'/0'/3']", "/48'/1'/0'/3']")?;
        let short_path = edited("/48'/0'/0'/3']", "/48'/0'/0']")?;
        // The SegWit account of the same signer, with the path of the Taproot one
        let segwit = signer(0, Bitcoin, SegwitNative, &secp)?;
        let segwit = segwit.receiving_multisig_public_descriptor().to_string();
        let relabeled = edited(&owner.to_string(), &segwit.replace("/2']", "/3']"))?;
        for (error, says) in [
            (error(ours, &signers, Bitcoin, Taproot), "accepted"),
            (error(ours, &stranger, Bitcoin, Taproot), "Wrong signer"),
            (error(ours, &[], Bitcoin, SegwitNative), "Expected Wsh"),
            (error(ours, &[], Testnet, Taproot), "isn't for the testnet"),
            (
                error([&testnet_path, change], &[], Bitcoin, Taproot),
                "has the coin type 1', but its network uses 0'",
            ),
            (
                error([&short_path, change], &[], Bitcoin, Taproot),
                "has 3 steps, but the key is at depth 4",
            ),
            (
                error([&relabeled, change], &[], Bitcoin, Taproot),
                "ends with 3', but the key is the child 2'",
            ),
            // As with keys that have no branch
            (error([receiving; 2], &[], Bitcoin, Taproot), "is the same"),
            (
                error([&spendable, change], &[], Bitcoin, Taproot),
                "isn't the unspendable",
            ),
            (
                error([receiving, &spendable], &[], Bitcoin, Taproot),
                "isn't the unspendable",
            ),
        ] {
            assert!(error.contains(says), "{says}: {error}");
        }
        Ok(())
    }

    #[test]
    fn musig2_signers_are_counted_once_by_their_public_keys() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let network = Network::Bitcoin;
        let mut signers = (0..3)
            .map(|seed| signer(seed, network, ScriptType::Taproot, &secp))
            .collect::<anyhow::Result<Vec<_>>>()?;
        // Before the user confirms anything, no private key may be read. These aren't of the wallet
        for signer in &mut signers {
            let other = bitcoin::bip32::Xpriv::new_master(network, &[7; 32])?;
            signer.multisig_xpriv = Secret::from(Box::new(WExtendedPrivKey(other)));
        }
        for required in [2, 3] {
            let mut wallet = MultiSigWalletDescriptionV0::generate_from_dpks(
                inputs_of(signers.clone()),
                MultisigType::new(required, 3)?,
                network,
                ScriptType::TaprootMusig2,
            )?;
            for (loaded, all) in [
                (&[][..], false),
                (&[0, 1], false),
                (&[0, 0, 0], false),
                (&[2, 1, 2], false),
                (&[2, 0, 1], true),
                (&[0, 1, 1, 2], true),
            ] {
                wallet.inputs.signers = loaded.iter().map(|i| signers[*i].clone()).collect();
                assert_eq!(wallet.has_all_musig2_signers()?, all, "{loaded:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn musig2_multisig_keys_and_signers_are_validated() -> anyhow::Result<()> {
        use Network::{Bitcoin, Testnet};
        use ScriptType::{SegwitNative, Taproot, TaprootMusig2};
        let secp = get_secp(&mut rand::rng());
        let all = MultisigType::new(3, 3)?;
        let signers = (0..3)
            .map(|seed| signer(seed, Bitcoin, Taproot, &secp))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let inputs = inputs_of(signers.clone());
        let wallet = |configuration| {
            let inputs = inputs.clone();
            MultiSigWalletDescriptionV0::generate_from_dpks(
                inputs,
                configuration,
                Bitcoin,
                TaprootMusig2,
            )
        };
        let error = wallet(MultisigType::new(1, 1)?).err().unwrap();
        assert!(error.to_string().contains("at least two signers"));
        for required in [1, 2] {
            let error = wallet(MultisigType::new(required, 2)?).err().unwrap();
            assert!(error.to_string().contains("expected 2 keys but got 3"));
        }
        // Both descriptors must need the signatures that the configuration says
        let wallets = [1, 2, 3].map(|k| (k, wallet(MultisigType::new(k, 3).unwrap()).unwrap()));
        for ((a, receiving), (b, change)) in wallets.iter().cartesian_product(&wallets) {
            for required in 1..=3 {
                let opened = MultiSigWalletDescriptionV0::generate_from_ddpks(
                    signers.clone(),
                    receiving.receiving_descriptor.clone(),
                    change.change_descriptor.clone(),
                    MultisigType::new(required, 3)?,
                    Bitcoin,
                    TaprootMusig2,
                );
                let error = opened.err().map(|e| e.to_string());
                match error {
                    None => assert_eq!([*a, *b], [required; 2]),
                    Some(error) => {
                        assert_ne!([*a, *b], [required; 2], "{error}");
                        assert!(error.contains("doesn't have the descriptor"), "{error}");
                    }
                }
            }
        }
        let error = signer(0, Bitcoin, TaprootMusig2, &secp).err().unwrap();
        assert!(error.to_string().contains("only for multisigs"), "{error}");

        let ours = wallet(all)?;
        let (receiving, change) = (&ours.receiving_descriptor, &ours.change_descriptor);
        // The same descriptor with some text changed
        let edited = |descriptor: &OutputDescriptor, from: &str, to: &str| {
            let text = descriptor.to_string().replacen(from, to, 1);
            OutputDescriptor::from_str(text.split('#').next().unwrap()).unwrap()
        };
        let account = |signer: &SingleSigWalletDescriptionV0| {
            let key = signer.receiving_multisig_public_descriptor().to_string();
            key.strip_suffix("/0/*").unwrap().to_string()
        };
        let ours_0 = account(&signers[0]);
        let stranger = signer(9, Bitcoin, Taproot, &secp)?;
        let segwit = signer(0, Bitcoin, SegwitNative, &secp)?;
        let relabeled = account(&segwit).replace("/2']", "/3']");
        let other_origin = format!("[00000001{}", &ours_0[9..]);
        let open = |receiving: &OutputDescriptor, change: &OutputDescriptor, signers: &[_], on| {
            MultiSigWalletDescriptionV0::generate_from_ddpks(
                signers.to_vec(),
                receiving.clone(),
                change.clone(),
                all,
                on,
                TaprootMusig2,
            )
            .map_or_else(|e| e.to_string(), |_| "accepted".into())
        };
        for (error, says) in [
            (open(receiving, change, &signers, Bitcoin), "accepted"),
            (
                open(receiving, change, &[segwit], Bitcoin),
                "is a segwit-native wallet, but the multisig is taproot-musig2",
            ),
            (
                open(receiving, change, std::slice::from_ref(&stranger), Bitcoin),
                "Wrong signer",
            ),
            (
                open(receiving, change, &[], Testnet),
                "isn't for the testnet",
            ),
            (
                open(
                    &edited(receiving, "/48'/0'/0'/3']", "/48'/1'/0'/3']"),
                    change,
                    &[],
                    Bitcoin,
                ),
                "has the coin type 1', but its network uses 0'",
            ),
            (
                open(
                    &edited(receiving, "/48'/0'/0'/3']", "/48'/0'/0']"),
                    change,
                    &[],
                    Bitcoin,
                ),
                "has 3 steps, but the key is at depth 4",
            ),
            (
                open(
                    &edited(receiving, &ours_0, &relabeled),
                    change,
                    &[],
                    Bitcoin,
                ),
                "ends with 3', but the key is the child 2'",
            ),
            (
                open(
                    receiving,
                    &edited(change, &ours_0, &account(&stranger)),
                    &[],
                    Bitcoin,
                ),
                "don't have the same signers",
            ),
            (
                open(
                    receiving,
                    &edited(change, &ours_0, &other_origin),
                    &[],
                    Bitcoin,
                ),
                "don't have the same signers",
            ),
            (
                open(receiving, receiving, &[], Bitcoin),
                "not in /0/* and /0/*",
            ),
            (
                open(receiving, &edited(change, ")/1/*", ")/2/*"), &[], Bitcoin),
                "not in /0/* and /2/*",
            ),
        ] {
            assert!(error.contains(says), "{says}: {error}");
        }
        Ok(())
    }

    #[test]
    fn no_file_is_written_for_keys_without_addresses() -> anyhow::Result<()> {
        use EncryptedWalletVersion::*;
        let secp = get_secp(&mut rand::rng());
        for (network, script_type, compact) in [
            (
                Network::Bitcoin,
                ScriptType::Taproot,
                V0CompactMainnetTaproot,
            ),
            (
                Network::Testnet,
                ScriptType::Taproot,
                V0CompactTestnetTaproot,
            ),
            (
                Network::Bitcoin,
                ScriptType::TaprootMusig2,
                V0CompactMainnetTaprootMusig2,
            ),
            (Network::Bitcoin, ScriptType::SegwitNative, V0CompactMainnet),
        ] {
            let of = |seed| -> anyhow::Result<[String; 2]> {
                let signer = signer(seed, network, script_type.of_signers(), &secp)?;
                Ok([
                    signer.receiving_multisig_public_descriptor().to_string(),
                    signer.change_multisig_public_descriptor().to_string(),
                ])
            };
            let ([a, a_change], [b, b_change]) = (of(0)?, of(1)?);
            let renamed = |key: &str| format!("[00000001{}", &key[9..]);
            let bare = |key: &str| key.split_once(']').unwrap().1.to_string();
            let hardened = |key: &str| format!("{key}h");
            // The same x-only public keys, of G and 2G
            let [g, g2] = [
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            ];
            let parity = |key: &str| [format!("02{key}"), format!("03{key}")];
            let musig = script_type == ScriptType::TaprootMusig2;
            // A MuSig2 descriptor can't even be made with these keys
            let refused = |by_musig| {
                Some(if musig {
                    by_musig
                } else {
                    "Can't derive the addresses"
                })
            };
            let underivable = refused("The same public key appears twice");
            let no_branch = "Expected an extended key that ends with";
            for (name, receiving, change, says) in [
                (
                    "different keys",
                    [a.clone(), b.clone()],
                    [a_change.clone(), b_change.clone()],
                    None,
                ),
                (
                    "another origin",
                    [a.clone(), renamed(&a)],
                    [a_change.clone(), renamed(&a_change)],
                    underivable,
                ),
                (
                    "no origin",
                    [a.clone(), bare(&a)],
                    [a_change.clone(), bare(&a_change)],
                    underivable,
                ),
                (
                    "only the change",
                    [a.clone(), b.clone()],
                    [a_change.clone(), bare(&a_change)],
                    if musig {
                        underivable
                    } else {
                        Some("don't have the same signers")
                    },
                ),
                (
                    "hardened children",
                    [a.clone(), hardened(&b)],
                    [a_change.clone(), hardened(&b_change)],
                    refused(no_branch),
                ),
                (
                    "both parities",
                    parity(g),
                    parity(g2),
                    match script_type {
                        ScriptType::TaprootMusig2 => Some(no_branch),
                        _ => Some("isn't an extended public key"),
                    },
                ),
            ] {
                let keys = |keys: [String; 2]| {
                    let keys = keys.iter().map(|key| DescriptorPublicKey::from_str(key));
                    keys.collect::<Result<HashSet<_>, _>>()
                };
                let inputs = MultisigInputs {
                    receiving_descriptors: keys(receiving)?,
                    change_descriptors: keys(change)?,
                    signers: vec![],
                };
                for version in [V0Standard, compact] {
                    let file = encrypt_multisig(
                        inputs.clone(),
                        MultisigType::new(2, 2)?,
                        network,
                        script_type,
                        version,
                        &secp,
                    );
                    let label = format!("{name}, {version:?} for {network}");
                    let error = file.err().map(|error| format!("{error:#}"));
                    match (&error, says) {
                        (None, None) => {}
                        (Some(error), Some(says)) if error.contains(says) => {}
                        _ => panic!("{label}: expected {says:?}, got {error:?}"),
                    }
                }
            }
        }
        Ok(())
    }

    /// The change of a multisig opened with some of its signers must go to all of them.
    #[test]
    fn taproot_multisig_branches_have_the_same_signers() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let [a, b, c, d] = [0, 1, 2, 3].map(|seed| {
            let signer = signer(seed, Network::Bitcoin, ScriptType::Taproot, &secp);
            signer.expect("a valid signer")
        });
        let error = |receiving: [String; 3], change: [String; 3]| {
            let [receiving, change] = [receiving, change].map(|keys| {
                let keys = keys.map(|key| DescriptorPublicKey::from_str(&key).unwrap());
                OutputDescriptor::taproot_multisig(2, keys.to_vec()).unwrap()
            });
            MultiSigWalletDescriptionV0::generate_from_ddpks(
                vec![a.clone()],
                receiving,
                change,
                MultisigType::new(2, 3).unwrap(),
                Network::Bitcoin,
                ScriptType::Taproot,
            )
            .map_or_else(|e| e.to_string(), |_| "accepted".into())
        };
        let [ours, other] = [[&a, &b, &c], [&a, &b, &d]];
        let receiving = |signers: [&SingleSigWalletDescriptionV0; 3]| {
            signers.map(|s| s.receiving_multisig_public_descriptor().to_string())
        };
        let change = |signers: [&SingleSigWalletDescriptionV0; 3]| {
            signers.map(|s| s.change_multisig_public_descriptor().to_string())
        };
        // Another branch of the second signer in the place of the third
        let twice = |[a, b, _]: [String; 3]| {
            let (key, _) = b.rsplit_once("/*").unwrap();
            [a, format!("{key}/7/*"), b]
        };
        let renamed = |[a, b, c]: [String; 3]| [a, b, format!("[00000001{}", &c[9..])];
        let different = "don't have the same signers";
        for (receiving, change, says) in [
            (receiving(ours), change(ours), "accepted"),
            (receiving(ours), change(other), different),
            (receiving(other), change(ours), different),
            // The same key, but with the origin of another signer
            (receiving(ours), renamed(change(ours)), different),
            (
                twice(receiving(ours)),
                twice(change(ours)),
                "doesn't end with",
            ),
        ] {
            let error = error(receiving, change);
            assert!(error.contains(says), "{says}: {error}");
        }
        Ok(())
    }

    #[test]
    fn signers_need_their_own_keys_in_each_branch() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let configuration = MultisigType::new(2, 2)?;
        for script_type in [
            ScriptType::SegwitNative,
            ScriptType::Taproot,
            ScriptType::TaprootMusig2,
        ] {
            let [a, b, c] = [0, 1, 2].map(|seed| {
                signer(seed, Network::Bitcoin, script_type.of_signers(), &secp)
                    .expect("a valid signer")
            });
            let (receiving, change) = (
                SingleSigWalletDescriptionV0::receiving_multisig_public_descriptor,
                SingleSigWalletDescriptionV0::change_multisig_public_descriptor,
            );
            let (ours, other) = ([receiving(&a), receiving(&b)], [change(&a), change(&b)]);
            // The signer in only one of the descriptors
            let ours_without_a = [receiving(&c), receiving(&b)];
            let other_without_a = [change(&c), change(&b)];
            // Taproot refuses descriptors with different signers before it looks at the loaded ones
            let other_signers = |says| match script_type {
                ScriptType::SegwitNative => Some(says),
                _ => Some("don't have the same signers"),
            };
            let swapped = |says| match script_type {
                ScriptType::TaprootMusig2 => Some("not in /1/* and /0/*"),
                _ => Some(says),
            };
            let [no_receiving, no_change] =
                ["not found on the receiving", "not found on the change"];
            for (receiving, change, says) in [
                (&ours, &other, None),
                (&other, &ours, swapped(no_receiving)),
                (&ours, &other_without_a, other_signers(no_change)),
                (&ours_without_a, &other, other_signers(no_receiving)),
            ] {
                let inputs = MultisigInputs {
                    receiving_descriptors: receiving.iter().cloned().collect(),
                    change_descriptors: change.iter().cloned().collect(),
                    signers: vec![a.clone()],
                };
                let wallet = MultiSigWalletDescriptionV0::generate_from_dpks(
                    inputs,
                    configuration,
                    Network::Bitcoin,
                    script_type,
                );
                let error = wallet.err().map(|e| e.to_string());
                match (&error, says) {
                    (None, None) => {}
                    (Some(error), Some(says)) if error.contains(says) => {}
                    _ => panic!("{script_type}: expected {says:?}, got {error:?}"),
                }
            }
        }
        Ok(())
    }

    // #[test]
    // fn test_multi() -> anyhow::Result<()> {
    //     let seed_phrase =
    //         "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    //     let mnemonic = Secret::new(bip39::Mnemonic::from_str(seed_phrase)?);
    //     let root_key = get_root_key(&mnemonic, &SecretString::new("".into()), Network::Bitcoin)?;
    //     let mut rng = rand::rng();
    //     let secp = get_secp(&mut rng);
    //     let derivation_path = DerivationPath::from_str("48'/0'/0'/2'")?;
    //     let xpriv = Secret::new(WExtendedPrivKey(
    //         root_key
    //             .expose_secret()
    //             .0
    //             .derive_priv(&secp, &derivation_path)?,
    //     ));
    //     let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &xpriv.expose_secret().0);
    //     println!("{xpub}");
    //     println!(
    //         "master fp {}",
    //         root_key.expose_secret().0.fingerprint(&secp)
    //     );
    //     println!(
    //         "slip {}",
    //         slip132::ToSlip132::to_slip132_string(
    //             &xpub,
    //             slip132::KeyApplication::SegWitMultisig,
    //             Network::Bitcoin,
    //         )
    //     );
    //     let zero = bitcoin::bip32::ChildNumber::from_normal_idx(0)?;
    //     let public_key = xpub.derive_pub(&secp, &vec![zero, zero])?.public_key;
    //     let w = miniscript::descriptor::Wsh::new_sortedmulti(1, vec![public_key])?;
    //     println!("{}", w.to_string());
    //     let first = w.address(Network::Bitcoin);
    //     let key = miniscript::DescriptorPublicKey::from_str("[d34db33f/44'/0'/0']xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL/*")?;
    //     // key.at_derivation_index(0)
    //     let w = miniscript::descriptor::Wsh::new_sortedmulti(1, vec![key])?;
    //     println!("{}", w.to_string());
    //     use bitcoin::bip32;
    //     miniscript::DescriptorPublicKey::XPub(miniscript::descriptor::DescriptorXKey {
    //         origin: Some((
    //             bip32::Fingerprint::from(&[0x78, 0x41, 0x2e, 0x3a][..]),
    //             (&[
    //                 bip32::ChildNumber::from_hardened_idx(44).unwrap(),
    //                 bip32::ChildNumber::from_hardened_idx(0).unwrap(),
    //                 bip32::ChildNumber::from_hardened_idx(0).unwrap(),
    //             ][..])
    //             .into(),
    //         )),
    //         xkey: bip32::ExtendedPubKey::from_str("xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL").unwrap(),
    //         derivation_path: (&[bip32::ChildNumber::from_normal_idx(1).unwrap()][..]).into(),
    //         wildcard: miniscript::descriptor::Wildcard::Unhardened,
    //     });
    //     Ok(())
    // }

    #[test]
    fn test_zeroize_extended_priv_key() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;

        let original = bitcoin::bip32::Xpriv::new_master(Network::Bitcoin, &[42u8; 64])?;
        let mut key = Secret::from(Box::new(WExtendedPrivKey(original)));
        let untouched = key.clone();

        // this is what SecretBox calls on drop
        key.zeroize();

        let erased = &key.expose_secret().0;
        assert_eq!(erased.private_key.secret_bytes(), [1u8; 32]);
        assert_eq!(erased.chain_code.to_bytes(), [0u8; 32]);
        // clones own their memory and must stay usable
        assert!(untouched.expose_secret().0 == original);
        Ok(())
    }

    #[test]
    fn test_header_encoding_decoding() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;

        println!("header length: {ENCRYPTED_HEADER_LENGTH}");
        let mut rng = rand::rng();

        let key = get_random_key(&mut rng);
        let nonce = get_random_nonce(&mut rng)?;

        let original =
            DecodedHeaderV0::new(key, nonce, EncryptedWalletVersion::V0CompactMainnet, 123);
        let decoded = DecodedHeaderV0::deserialize(original.serialize()?.expose_secret())?;
        assert_eq!(original.key.expose_secret(), decoded.key.expose_secret());
        assert_eq!(original.nonce, decoded.nonce);
        assert_eq!(original.version, decoded.version);
        assert_eq!(original.length, decoded.length);
        Ok(())
    }

    #[test]
    fn test_header_wire_format() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;

        let key: [u8; KEY_SIZE] = std::array::from_fn(|i| i as u8);
        let nonce: [u8; NONCE_SIZE] = std::array::from_fn(|i| 0x80 + i as u8);
        let mut expected = Vec::new();
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&nonce);
        expected.extend_from_slice(&[2, 0, 0, 0]); // version, little endian
        expected.extend_from_slice(&[4, 3, 2, 1]); // length, little endian

        let header = DecodedHeaderV0::new(
            Secret::from(Box::new(key)),
            nonce,
            EncryptedWalletVersion::V0CompactTestnet,
            0x01020304,
        );
        assert_eq!(header.serialize()?.expose_secret(), &expected);

        let decoded = DecodedHeaderV0::deserialize(&expected)?;
        assert_eq!(decoded.key.expose_secret(), &key);
        assert_eq!(decoded.nonce, nonce);
        assert_eq!(decoded.version, EncryptedWalletVersion::V0CompactTestnet);
        assert_eq!(decoded.length, 0x01020304);
        assert_eq!(decoded.serialize()?.expose_secret(), &expected);
        Ok(())
    }

    #[test]
    fn test_truncated_header_is_rejected() -> anyhow::Result<()> {
        let header = DecodedHeaderV0::new(
            Secret::from(Box::new([7u8; KEY_SIZE])),
            [9u8; NONCE_SIZE],
            EncryptedWalletVersion::V0Standard,
            123,
        );
        let serialized = header.serialize()?;
        for length in 0..HEADER_LENGTH {
            assert!(
                DecodedHeaderV0::deserialize(&serialized.expose_secret()[..length]).is_err(),
                "header truncated to {length} bytes was accepted"
            );
        }
        Ok(())
    }

    #[test]
    fn test_parse_sigtype() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;
        assert_eq!(SigType::from_str("singlesig")?, SigType::Singlesig);
        assert!(SigType::from_str("multisig").is_err());
        assert!(SigType::from_str("0-of-0").is_err());
        assert!(SigType::from_str("0-of-1").is_err());
        assert_eq!(
            SigType::from_str("1-of-1")?,
            SigType::Multisig(MultisigType {
                required: 1,
                total: 1
            })
        );
        assert_eq!(
            SigType::from_str("1-of-2")?,
            SigType::Multisig(MultisigType {
                required: 1,
                total: 2
            })
        );
        assert!(SigType::from_str("2-of-1").is_err());
        assert!(SigType::from_str("2-of-3-of-5").is_err());
        assert_eq!(
            SigType::from_str("2-of-2")?,
            SigType::Multisig(MultisigType {
                required: 2,
                total: 2
            })
        );
        assert_eq!(
            SigType::from_str("2-of-3")?,
            SigType::Multisig(MultisigType {
                required: 2,
                total: 3
            })
        );
        assert_eq!(
            SigType::from_str("3 OF 5")?,
            SigType::Multisig(MultisigType {
                required: 3,
                total: 5
            })
        );
        assert_eq!(
            SigType::from_str("10 Of15")?,
            SigType::Multisig(MultisigType {
                required: 10,
                total: 15
            })
        );
        assert!(SigType::from_str("3of16").is_err());
        assert!(SigType::from_str("m-of-n").is_err());
        Ok(())
    }
}
