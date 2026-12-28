use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, bail, ensure};
use bip39::Mnemonic;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{
    Network,
    bip32::{DerivationPath, Fingerprint},
};
use compression::compress;
use encryption::default_encrypt;
use itertools::Itertools;
use log::debug;
use miniscript::{Descriptor, DescriptorPublicKey};
use output_descriptor::OutputDescriptor;
use rand_core::CryptoRng;
use secrecy::{ExposeSecret, SecretBox, SecretString};
type Secret<T> = SecretBox<T>;
// type SecretVec<T> = SecretBox<Vec<T>>;  // Currently unused
use wallet_description::{
    EncryptedWalletDescription, EncryptedWalletVersion, KEY_SIZE,
    MultiSigCompactWalletDescriptionV0, MultisigType, NONCE_SIZE, SALT_SIZE, ScriptType,
    SingleSigCompactWalletDescriptionV0, SingleSigWalletDescriptionV0,
    SinglesigJsonWalletDescriptionV0,
};

use crate::wallet_description::{
    DecodedHeaderV0, ENCRYPTED_HEADER_LENGTH, MultiSigWalletDescriptionV0,
    MultisigJsonWalletDescriptionV0,
};

pub mod compression;
pub mod custom_logger;
pub mod encoding;
pub mod encryption;
pub mod key_derivation;
pub mod mnemonic_utils;
pub mod musig2;
pub mod output_descriptor;
pub mod psbt;
pub mod random_generation_utils;
pub mod slip132;
pub mod utils;
pub mod wallet_description;
pub mod wallet_export;

pub use {
    anyhow, bip39, bitcoin, blake3, env_logger, hex, itertools, log, miniscript, rand, rand_core,
    rayon, secrecy, serde, serde_json, zeroize,
};

pub struct PaddingParams {
    disable_all_padding: bool,
    min: u32,
    max: u32,
}

impl Default for PaddingParams {
    fn default() -> Self {
        Self::new(false, None, None).expect("default to be consistent")
    }
}

impl PaddingParams {
    pub fn new(
        disable_all_padding: bool,
        min: Option<u32>,
        max: Option<u32>,
    ) -> anyhow::Result<Self> {
        let min = min.unwrap_or(DEFAULT_MIN_ADDITIONAL_PADDING);
        let max = max.unwrap_or_else(|| Ord::max(min, DEFAULT_MAX_ADDITIONAL_PADDING));
        anyhow::ensure!(
            min <= max,
            "Minimum padding {min} is greater than max padding {max}"
        );
        anyhow::ensure!(
            max <= MAX_ADDITIONAL_PADDING,
            "Given max padding bytes {max} is greater than limit {MAX_ADDITIONAL_PADDING}"
        );
        Ok(Self {
            disable_all_padding,
            min,
            max,
        })
    }
}

#[derive(Clone)]
pub struct CiphertextPadder {
    base_padding_bytes: Option<[u8; MAX_BASE_PADDING_BYTES]>,
    additional_padding_bytes: Option<Vec<u8>>,
}

impl CiphertextPadder {
    pub fn pad(self, ciphertext: &mut Vec<u8>) -> anyhow::Result<()> {
        if let Some(base_padding_bytes) = self.base_padding_bytes {
            anyhow::ensure!(
                ciphertext.len() <= MINIMUM_CIPHERTEXT_SIZE_BYTES,
                "Pre padded ciphertext size {} is already greater than {MINIMUM_CIPHERTEXT_SIZE_BYTES}",
                ciphertext.len()
            );
            ciphertext.extend_from_slice(&base_padding_bytes);
            anyhow::ensure!(
                ciphertext.len() >= MINIMUM_CIPHERTEXT_SIZE_BYTES,
                "Not enough padding bytes to bring ciphertext size from {} to at least {MINIMUM_CIPHERTEXT_SIZE_BYTES}",
                ciphertext.len()
            );
            ciphertext.truncate(MINIMUM_CIPHERTEXT_SIZE_BYTES);
        }
        if let Some(mut additional_padding_bytes) = self.additional_padding_bytes {
            ciphertext.append(&mut additional_padding_bytes);
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn generate_encrypted_encoded_singlesig_wallet(
    key: &SecretBox<[u8; KEY_SIZE]>,
    header_key: SecretBox<[u8; KEY_SIZE]>,
    mnemonic: Arc<Secret<Mnemonic>>,
    seed_password: &Option<Arc<SecretString>>,
    salt: [u8; SALT_SIZE],
    nonce: [u8; NONCE_SIZE],
    header_nonce: [u8; NONCE_SIZE],
    padder: CiphertextPadder,
    script_type: ScriptType,
    network: Network,
    encrypted_version: EncryptedWalletVersion,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<u8>> {
    script_type.ensure_singlesig()?;
    encrypted_version.ensure_matches(network, script_type)?;
    match encrypted_version.compact_params() {
        None => generate_encrypted_encoded_singlesig_wallet_standard(
            key,
            header_key,
            mnemonic,
            seed_password,
            salt,
            nonce,
            header_nonce,
            padder,
            script_type,
            network,
            secp,
        ),
        Some(_) => generate_encrypted_encoded_singlesig_wallet_compact(
            key,
            header_key,
            mnemonic,
            salt,
            nonce,
            header_nonce,
            encrypted_version,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn generate_encrypted_encoded_singlesig_wallet_standard(
    key: &SecretBox<[u8; KEY_SIZE]>,
    header_key: SecretBox<[u8; KEY_SIZE]>,
    mnemonic: Arc<Secret<Mnemonic>>,
    seed_password: &Option<Arc<SecretString>>,
    salt: [u8; SALT_SIZE],
    nonce: [u8; NONCE_SIZE],
    header_nonce: [u8; NONCE_SIZE],
    padder: CiphertextPadder,
    script_type: ScriptType,
    network: Network,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<u8>> {
    let compressed: SecretBox<Vec<u8>> = {
        let json: SecretBox<Vec<u8>> = {
            let wallet_description = SingleSigWalletDescriptionV0::generate(
                mnemonic,
                seed_password,
                network,
                script_type,
                secp,
            )
            .context("failure generating wallet")?;
            let json_wallet_description =
                SinglesigJsonWalletDescriptionV0::from_wallet_description(
                    &wallet_description,
                    secp,
                )?;
            json_wallet_description.expose_secret().to_vec()?
        };
        compress(json.expose_secret()).context("failure compressing json")?
    };
    let mut ciphertext = default_encrypt(&header_key, &header_nonce, &compressed)
        .context("failure encrypting compressed json")?;
    let header = DecodedHeaderV0::new(
        header_key,
        header_nonce,
        EncryptedWalletVersion::V0Standard,
        ciphertext.len().try_into().with_context(|| {
            format!(
                "resulting ciphertext is too big: {} bytes",
                ciphertext.len()
            )
        })?,
    );
    let mut encrypted_header = [0u8; ENCRYPTED_HEADER_LENGTH];
    encrypted_header.copy_from_slice(
        &default_encrypt(
            key,
            &nonce,
            &header.serialize().context("failure encoding header")?,
        )
        .context("failure encrypting header")?,
    );
    padder.pad(&mut ciphertext)?;
    EncryptedWalletDescription::new(nonce, salt, encrypted_header, ciphertext)
        .serialize()
        .context("failure encoding encrypted wallet")
}

#[allow(clippy::too_many_arguments)]
pub fn generate_encrypted_encoded_singlesig_wallet_compact(
    key: &SecretBox<[u8; KEY_SIZE]>,
    header_key: SecretBox<[u8; KEY_SIZE]>,
    mnemonic: Arc<Secret<Mnemonic>>,
    salt: [u8; SALT_SIZE],
    nonce: [u8; NONCE_SIZE],
    header_nonce: [u8; NONCE_SIZE],
    header_version: EncryptedWalletVersion,
) -> anyhow::Result<Vec<u8>> {
    let Some((_, script_type)) = header_version.compact_params() else {
        bail!("{header_version:?} isn't a compact version, so the wallet couldn't be read back");
    };
    script_type.ensure_singlesig()?;
    let wallet_description =
        SingleSigCompactWalletDescriptionV0::new(mnemonic).context("failure generating wallet")?;
    let ciphertext = default_encrypt(&header_key, &header_nonce, &wallet_description.serialize())
        .context("failure encrypting wallet")?;
    let header = DecodedHeaderV0::new(
        header_key,
        header_nonce,
        header_version,
        ciphertext.len().try_into().with_context(|| {
            format!(
                "resulting ciphertext is too big: {} bytes",
                ciphertext.len()
            )
        })?,
    );
    let mut encrypted_header = [0u8; ENCRYPTED_HEADER_LENGTH];
    encrypted_header.copy_from_slice(
        &default_encrypt(
            key,
            &nonce,
            &header.serialize().context("failure encoding header")?,
        )
        .context("failure encrypting header")?,
    );
    EncryptedWalletDescription::new(nonce, salt, encrypted_header, ciphertext)
        .serialize()
        .context("failure encoding encrypted wallet")
}

pub fn ms_dpks_to_ddpk(
    descriptors: HashSet<DescriptorPublicKey>,
    configuration: &MultisigType,
    script_type: ScriptType,
) -> anyhow::Result<OutputDescriptor> {
    let required = configuration.required.try_into()?;
    let keys = descriptors.into_iter().sorted_by(Ord::cmp).collect();
    match script_type {
        ScriptType::Taproot => OutputDescriptor::taproot_multisig(required, keys),
        ScriptType::TaprootMusig2 => OutputDescriptor::musig2_multisig(configuration, keys),
        ScriptType::SegwitNative => Ok(miniscript::Descriptor::new_wsh_sortedmulti(
            miniscript::Threshold::new(required, keys)?,
        )?
        .into()),
    }
}

pub fn ms_ddpk_to_dpks(
    descriptors: &OutputDescriptor,
    configuration: &MultisigType,
    script_type: &ScriptType,
) -> anyhow::Result<HashSet<DescriptorPublicKey>> {
    match script_type {
        ScriptType::Taproot => descriptors.taproot_multisig_keys(configuration),
        ScriptType::TaprootMusig2 => descriptors.musig2_multisig_keys(configuration),
        ScriptType::SegwitNative => match descriptors {
            OutputDescriptor::Miniscript(Descriptor::Wsh(d)) => match d.as_inner() {
                miniscript::descriptor::WshInner::SortedMulti(dpks) => {
                    let k = dpks.k();
                    let required = usize::try_from(configuration.required)?;
                    ensure!(
                        k == required,
                        "expected required keys to be {required} but got {k}"
                    );
                    let n = dpks.n();
                    let total = usize::try_from(configuration.total)?;
                    ensure!(n == total, "expected total keys to be {total} but got {n}");
                    Ok(dpks.pks().iter().cloned().collect())
                }
                _other => bail!("Expected sorted multi Wsh, got {descriptors:?}"),
            },
            other => bail!("Expected Wsh script type, got {other:?}"),
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub fn generate_encrypted_encoded_multisig_wallet(
    configuration: MultisigType,
    inputs: MultisigInputs,
    key: &SecretBox<[u8; KEY_SIZE]>,
    header_key: SecretBox<[u8; KEY_SIZE]>,
    salt: [u8; SALT_SIZE],
    nonce: [u8; NONCE_SIZE],
    header_nonce: [u8; NONCE_SIZE],
    padder: CiphertextPadder,
    script_type: ScriptType,
    network: Network,
    encrypted_wallet_version: EncryptedWalletVersion,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<u8>> {
    // Compact files drop the signers and network, so check them for both formats
    let wallet_description = MultiSigWalletDescriptionV0::generate_from_dpks(
        inputs,
        configuration,
        network,
        script_type,
    )
    .context("failure generating wallet")?;
    encrypt_encode_multisig_wallet(
        wallet_description,
        key,
        header_key,
        salt,
        nonce,
        header_nonce,
        padder,
        encrypted_wallet_version,
        secp,
    )
}

/// Writes a wallet that is already open, even one with a
/// [cosigner problem](MultiSigWalletDescriptionV0::cosigner_problem).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_encode_multisig_wallet(
    wallet_description: MultiSigWalletDescriptionV0,
    key: &SecretBox<[u8; KEY_SIZE]>,
    header_key: SecretBox<[u8; KEY_SIZE]>,
    salt: [u8; SALT_SIZE],
    nonce: [u8; NONCE_SIZE],
    header_nonce: [u8; NONCE_SIZE],
    padder: CiphertextPadder,
    encrypted_wallet_version: EncryptedWalletVersion,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<u8>> {
    encrypted_wallet_version
        .ensure_matches(wallet_description.network, wallet_description.script_type)?;
    wallet_description.ensure_derivable(secp)?;
    let serialized = match encrypted_wallet_version.compact_params() {
        None => {
            debug!("Creating standard wallet");
            let json: SecretBox<Vec<u8>> = {
                let json_wallet_description =
                    MultisigJsonWalletDescriptionV0::from_wallet_description(
                        &wallet_description,
                        secp,
                    )?;
                json_wallet_description.expose_secret().to_vec()?
            };
            compress(json.expose_secret()).context("failure compressing json")?
        }
        Some(_) => {
            debug!("Creating compact wallet");
            let inputs = wallet_description.inputs;
            let wallet = MultiSigCompactWalletDescriptionV0::new(
                wallet_description.configuration,
                inputs.receiving_descriptors,
                inputs.change_descriptors,
            )?;
            compress(&wallet.serialize()?).context("failure compressing compact wallet")?
        }
    };
    debug!(
        "Serialized wallet with length {}",
        serialized.expose_secret().len()
    );
    let mut ciphertext = default_encrypt(&header_key, &header_nonce, &serialized)
        .context("failure encrypting compressed json")?;
    let header = DecodedHeaderV0::new(
        header_key,
        header_nonce,
        encrypted_wallet_version,
        ciphertext.len().try_into().with_context(|| {
            format!(
                "resulting ciphertext is too big: {} bytes",
                ciphertext.len()
            )
        })?,
    );
    let mut encrypted_header = [0u8; ENCRYPTED_HEADER_LENGTH];
    encrypted_header.copy_from_slice(
        &default_encrypt(
            key,
            &nonce,
            &header.serialize().context("failure encoding header")?,
        )
        .context("failure encrypting header")?,
    );
    match encrypted_wallet_version.compact_params() {
        None => padder.pad(&mut ciphertext)?,
        Some(_) => debug!("Ignoring padder as we are are generating a compact wallet"),
    };
    EncryptedWalletDescription::new(nonce, salt, encrypted_header, ciphertext)
        .serialize()
        .context("failure encoding encrypted wallet")
}

fn expand_keyfiles(keyfiles: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for keyfile in keyfiles {
        for k in walkdir::WalkDir::new(keyfile).follow_links(true) {
            let k = k?;
            log::debug!("Keyfile expansion walk: {k:?}");
            if k.file_type().is_file() {
                result.push(k.path().to_owned())
            }
        }
    }
    Ok(result)
}

pub fn parse_keyfiles_paths(keyfiles: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    if keyfiles.is_empty() {
        Ok(Vec::new())
    } else {
        let keyfiles = expand_keyfiles(keyfiles).context("failure checking keyfiles paths")?;
        anyhow::ensure!(
            !keyfiles.is_empty(),
            "The expansion of the keyfiles yielded no files (probably an empty directory was given)"
        );
        Ok(keyfiles)
    }
}

/// Refuses to create a file inside a directory of keyfiles, because it would be taken for another
/// keyfile the next time and the wallet wouldn't open.
pub fn ensure_outside_keyfiles(keyfiles: &[String], output: &Path) -> anyhow::Result<()> {
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    // Without its directory the file can't be created anyway
    let Ok(parent) = parent.canonicalize() else {
        return Ok(());
    };
    for keyfile in keyfiles {
        for entry in walkdir::WalkDir::new(keyfile).follow_links(true) {
            // A drive with keyfiles may be gone since the wallet was opened. That can't stop a save
            let Ok(entry) = entry else { continue };
            ensure!(
                !entry.file_type().is_dir()
                    || entry.path().canonicalize().ok().as_ref() != Some(&parent),
                "{output:?} is inside the keyfile directory {keyfile:?}, so it would become a keyfile and the wallet wouldn't open anymore. Save it to another directory"
            );
        }
    }
    Ok(())
}

pub const MAX_BASE_PADDING_BYTES: usize = 2000;
pub const MINIMUM_CIPHERTEXT_SIZE_BYTES: usize = 1200;

pub const DEFAULT_MIN_ADDITIONAL_PADDING: u32 = 0;
pub const DEFAULT_MAX_ADDITIONAL_PADDING: u32 = 1000;
pub const MAX_ADDITIONAL_PADDING: u32 = 1_000_000_000;

pub fn get_padder(
    rng: &mut impl CryptoRng,
    params: &PaddingParams,
) -> anyhow::Result<CiphertextPadder> {
    if params.disable_all_padding {
        Ok(CiphertextPadder {
            base_padding_bytes: None,
            additional_padding_bytes: None,
        })
    } else {
        Ok(CiphertextPadder {
            base_padding_bytes: Some(
                crate::random_generation_utils::get_base_random_padding_bytes(rng)?,
            ),
            additional_padding_bytes: Some(
                crate::random_generation_utils::get_additional_random_padding_bytes(rng, params)?,
            ),
        })
    }
}

#[derive(Default, Clone)]
pub struct MultisigInputs {
    pub receiving_descriptors: HashSet<DescriptorPublicKey>,
    pub change_descriptors: HashSet<DescriptorPublicKey>,
    pub signers: Vec<SingleSigWalletDescriptionV0>,
}

impl MultisigInputs {
    pub fn validate(&self, configuration: &MultisigType) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.receiving_descriptors.len() == self.change_descriptors.len(),
            "Different number of receiving public key descriptors and change public key descriptors: {} and {}",
            self.receiving_descriptors.len(),
            self.change_descriptors.len()
        );
        let total: usize = configuration.total.try_into()?;
        anyhow::ensure!(
            self.receiving_descriptors.len() == total,
            "Got {} public keys but expected {total}",
            self.receiving_descriptors.len()
        );
        Ok(())
    }

    // return quantity of new descriptors added
    // changes nothing if there are none, or in case of an error
    pub fn merge(&mut self, other: MultisigInputs) -> anyhow::Result<u32> {
        let new = |ours: &HashSet<_>, theirs: &HashSet<_>| theirs.difference(ours).count();
        let receiving_added = new(&self.receiving_descriptors, &other.receiving_descriptors);
        let change_added = new(&self.change_descriptors, &other.change_descriptors);
        anyhow::ensure!(
            change_added == receiving_added,
            "Expected change descriptor added {change_added} to be the same as receiving descriptor added {receiving_added}"
        );
        if receiving_added > 0 {
            self.receiving_descriptors
                .extend(other.receiving_descriptors);
            self.change_descriptors.extend(other.change_descriptors);
            self.signers.extend(other.signers);
        }
        Ok(receiving_added.try_into()?)
    }
}

pub type OptOrigin = Option<(Fingerprint, DerivationPath)>;

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn test_multisig_inputs_merge() -> anyhow::Result<()> {
        let input1 = MultisigInputs { change_descriptors: [DescriptorPublicKey::from_str("[0367a450/48'/0'/0'/2']xpub6DoVLmGBDv79Cf4zbmBejc3iUfGfBEq4hDkvTeLkK2nBCCJ72WpTfDamDziVwaa7YXRSxbJiiR88NMyjchdE7UD9Gj9oGRPE4mQVumkWZD2/1/*")?].into(), receiving_descriptors: [DescriptorPublicKey::from_str("[0367a450/48'/0'/0'/2']xpub6DoVLmGBDv79Cf4zbmBejc3iUfGfBEq4hDkvTeLkK2nBCCJ72WpTfDamDziVwaa7YXRSxbJiiR88NMyjchdE7UD9Gj9oGRPE4mQVumkWZD2/0/*")?].into(), signers: vec![] };
        let input1_ = MultisigInputs { change_descriptors: [DescriptorPublicKey::from_str("[0367a450/48'/0'/0'/2']xpub6DoVLmGBDv79Cf4zbmBejc3iUfGfBEq4hDkvTeLkK2nBCCJ72WpTfDamDziVwaa7YXRSxbJiiR88NMyjchdE7UD9Gj9oGRPE4mQVumkWZD2/1/*")?].into(), receiving_descriptors: [DescriptorPublicKey::from_str("[0367a450/48'/0'/0'/2']xpub6DoVLmGBDv79Cf4zbmBejc3iUfGfBEq4hDkvTeLkK2nBCCJ72WpTfDamDziVwaa7YXRSxbJiiR88NMyjchdE7UD9Gj9oGRPE4mQVumkWZD2/0/*")?].into(), signers: vec![] };
        let mut i = MultisigInputs::default();
        assert_eq!(1, i.merge(input1)?);
        assert_eq!(0, i.merge(input1_.clone())?);
        // Neither a wallet with nothing new nor a refused one leaves anything behind
        let secp = random_generation_utils::get_secp(&mut rand::rng());
        let mnemonic = bip39::Mnemonic::from_entropy(&[0; 16])?;
        let signer = SingleSigWalletDescriptionV0::generate(
            Arc::new(Secret::from(Box::new(mnemonic))),
            &None,
            Network::Bitcoin,
            ScriptType::SegwitNative,
            &secp,
        )?;
        let duplicate = MultisigInputs {
            signers: vec![signer.clone()],
            ..input1_.clone()
        };
        assert_eq!(0, i.merge(duplicate)?);
        let half_new = MultisigInputs {
            receiving_descriptors: [signer.receiving_multisig_public_descriptor()].into(),
            signers: vec![signer],
            ..input1_
        };
        assert!(i.merge(half_new).is_err());
        let sizes = [
            i.receiving_descriptors.len(),
            i.change_descriptors.len(),
            i.signers.len(),
        ];
        assert_eq!(sizes, [1, 1, 0]);
        Ok(())
    }
}
