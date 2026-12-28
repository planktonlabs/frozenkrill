use std::{
    cell::RefCell,
    io::BufReader,
    path::{Path, PathBuf},
};

use base32::Alphabet;
use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    anyhow::{self, Context, bail, ensure},
    bitcoin::secp256k1::{All, Secp256k1},
    blake3, ensure_outside_keyfiles,
    log::{self, debug},
    rand_core::CryptoRng,
    utils::{self, create_private_file},
    wallet_description::{self, EncryptedWalletDescription, KEY_SIZE, SigType},
    wallet_export::{
        GenericOutputExportJson, MultisigJsonWalletPublicExportV0,
        SinglesigJsonWalletPublicExportV0,
    },
};

use frozenkrill_core::secrecy::{ExposeSecret, SecretString};
use frozenkrill_core::wallet_description::SingleSigWalletDescriptionV0;
use frozenkrill_core::zeroize::Zeroizing;

use crate::{ask_password, handle_output_path, ui_derive_key};

pub(crate) mod multisig;
pub(crate) mod singlesig;

pub(crate) const CONTEXT_CORRUPTION_WARNING: &str = "failure decrypting wallet, some data has been corrupted on disk or memory, change the destination disk or check the ram memory";

const PUB_FILE_SUFFIX: &str = "_pub.json";
const PUB_NON_DURESS_FILE_SUFFIX: &str = "_non_duress.json";
const SIGNED_PSBT_FILE_SUFFIX: &str = "_signed.psbt";
const ROUND1_PSBT_FILE_SUFFIX: &str = "_round1.psbt";
const REENCODED_FILE_SUFFIX: &str = "_reencoded";
/// Of PSBTs, public infos and, as some users name them, encrypted wallets
const KNOWN_EXTENSIONS: [&str; 5] = ["psbt", "json", "txt", "fk", "wallet"];

thread_local! {
    /// The keyfiles and directories of the wallets that were opened or, if picked at a prompt, created.
    /// All of them are on this thread
    static PICKED_KEYFILES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn remember_picked_keyfiles(keyfiles: &[String]) {
    PICKED_KEYFILES.with_borrow_mut(|picked| picked.extend_from_slice(keyfiles));
}

/// Refuses an output inside a directory of these keyfiles. They can be picked after the output is
/// known, so it's checked again before anything is saved.
pub(crate) fn ensure_outside_picked_keyfiles(output: &Path) -> anyhow::Result<()> {
    PICKED_KEYFILES.with_borrow(|picked| ensure_outside_keyfiles(picked, output))
}

pub(crate) fn ask_try_open_again_multisig_parse_multisig_input(
    theme: &dyn Theme,
    term: &Term,
    what: &str,
) -> anyhow::Result<bool> {
    Ok(dialoguer::Confirm::with_theme(theme)
        .with_prompt(format!("Got an error, try to open {what}?"))
        .default(true)
        .interact_on_opt(term)?
        .unwrap_or_default())
}

pub(crate) fn keyfiles_elevator_pitch() {
    eprintln!("It's highly recommended to use at least one keyfile");
    eprintln!("If the password is really strong, it's easy to be forgotten");
    eprintln!("If it's weak, it can be brute forced");
    eprintln!("A keyfile provides a complementary strong password that is easy to remember");
    eprintln!("The keyfile can be any file that you are always able to retrieve on demand");
    eprintln!("For instance, it can be a publicly available picture, song or book. Be creative!");
}

/// A file added to a keyfile directory is a wrong keyfile that is hard to notice, so all of them
/// are listed.
pub(crate) fn wrong_key_help(keyfiles: &[PathBuf]) -> String {
    if keyfiles.is_empty() {
        return "failure opening the wallet without keyfiles".into();
    }
    format!(
        "failure opening the wallet with the keyfiles {keyfiles:?}. A file that wasn't in a keyfile directory when the wallet was created has to be moved out of it"
    )
}

/// Saves an encrypted wallet, but only says so once `check` could open it again. Otherwise the file
/// is removed, because it isn't a wallet that anyone can rely on.
pub(crate) fn save_checked<T>(
    encrypted_wallet: &[u8],
    path: &Path,
    check: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    create_private_file(encrypted_wallet, path)
        .with_context(|| format!("failure saving encrypted wallet to {path:?}"))?;
    check_saved(encrypted_wallet, path, check)
}

fn check_saved<T>(
    encrypted_wallet: &[u8],
    path: &Path,
    check: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let checked = ensure_same_bytes(encrypted_wallet, path).and_then(|()| check());
    let checked = checked.inspect_err(|_| remove_unchecked(&[path]));
    let checked = checked.with_context(|| format!("The new wallet {path:?} isn't usable"))?;
    log::info!("Wallet saved to {path:?}");
    Ok(checked)
}

/// Checks that a file has exactly what was written. A wallet with a damaged salt still opens with the
/// key that is in memory, but never again with the password.
pub(crate) fn ensure_same_bytes(written: &[u8], path: &Path) -> anyhow::Result<()> {
    let read = std::fs::read(path).with_context(|| format!("failure reading {path:?} again"))?;
    ensure!(read == written, CONTEXT_CORRUPTION_WARNING);
    Ok(())
}

/// Removes new wallets that couldn't be opened again, or that are part of a failed batch
pub(crate) fn remove_unchecked(paths: &[impl AsRef<Path>]) {
    for path in paths.iter().map(AsRef::as_ref) {
        match std::fs::remove_file(path) {
            Ok(()) => log::warn!("Removed {path:?}, which wasn't saved correctly"),
            Err(e) => log::warn!("Don't use {path:?}, which couldn't be removed: {e}"),
        }
    }
}

pub(crate) struct AddressGenerationParams {
    pub first_index: u32,
    pub quantity: u32,
}

pub(crate) fn generate_random_name(
    prefix: &str,
    suffix: &str,
    rng: &mut impl CryptoRng,
) -> anyhow::Result<String> {
    let mut name_salt = [0u8; KEY_SIZE];
    rng.fill_bytes(&mut name_salt);
    Ok(generate_name(prefix, &name_salt, 0, suffix))
}

pub(crate) fn generate_name(
    prefix: &str,
    name_salt: &[u8; KEY_SIZE],
    index: usize,
    suffix: &str,
) -> String {
    let mut hasher = blake3::Hasher::new_keyed(name_salt);
    hasher.update(prefix.as_bytes());
    hasher.update(&index.to_ne_bytes());
    let mut output = [0; 10];
    let mut output_reader = hasher.finalize_xof();
    output_reader.fill(&mut output);
    let hash = base32::encode(Alphabet::Crockford, &output).to_lowercase();
    format!("{prefix}{hash}{suffix}")
}

pub(crate) fn from_wallet_to_public_info_json_path(
    wallet_output_path: &Path,
) -> anyhow::Result<PathBuf> {
    extend_base_name_with_suffix(wallet_output_path, PUB_FILE_SUFFIX)
}

pub(crate) fn from_input_to_signed_psbt(file: &Path) -> anyhow::Result<PathBuf> {
    extend_base_name_with_suffix(file, SIGNED_PSBT_FILE_SUFFIX)
}

pub(crate) fn from_input_to_round1_psbt(file: &Path) -> anyhow::Result<PathBuf> {
    extend_base_name_with_suffix(file, ROUND1_PSBT_FILE_SUFFIX)
}

pub(crate) fn from_input_to_reencoded(file: &Path) -> anyhow::Result<PathBuf> {
    extend_base_name_with_suffix(file, REENCODED_FILE_SUFFIX)
}

pub(crate) fn from_public_info_json_path_to_non_duress(file: &Path) -> anyhow::Result<PathBuf> {
    extend_base_name_with_suffix(file, PUB_NON_DURESS_FILE_SUFFIX)
}

pub(crate) fn double_check_non_duress_password(
    theme: &dyn Theme,
    term: &Term,
    non_duress_password: &SecretString,
) -> anyhow::Result<()> {
    eprintln!("We will ask again for the non duress password");
    eprintln!("If you forget or misstype it your funds will be lost");
    eprintln!("So let's double check it");
    loop {
        let again = dialoguer::Password::with_theme(theme)
            .with_prompt("Enter the non duress seed password again")
            .interact_on(term)
            .map(Zeroizing::new)
            .context("failure reading password")?;
        if non_duress_password.expose_secret() == again.as_str() {
            return Ok(());
        } else {
            log::error!("Passwords don't match. Type the same password as used before")
        }
    }
}

/// Replaces the extension of a name with the suffix. Only extensions of known files count as such,
/// because wallets have none: `2026.12_a` and `2026.12_b` need different names.
fn extend_base_name_with_suffix(base_name: &Path, suffix: &str) -> anyhow::Result<PathBuf> {
    let name = base_name
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("Output path {base_name:?} isn't a file"))?
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Output path {base_name:?} has a invalid name"))?;
    let stem = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => {
            let extension = extension.to_ascii_lowercase();
            KNOWN_EXTENSIONS
                .contains(&extension.as_str())
                .then_some(stem)
        }
        _ => None,
    };
    Ok(base_name.with_file_name(format!("{}{suffix}", stem.unwrap_or(name))))
}

fn ask_try_decrypt(
    path: &Path,
    encrypted_wallet: &EncryptedWalletDescription,
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
) -> anyhow::Result<SingleSigWalletDescriptionV0> {
    eprintln!("Trying to open singlesig wallet {path:?}");
    let keyfiles = crate::commands::interactive::open::ask_for_keyfiles_open(theme, term)?;
    let difficulty = crate::commands::interactive::get_ask_difficulty(theme, term, None)?;
    let password = ask_password(theme, term)?;
    let non_duress_password =
        if crate::commands::interactive::open::ask_to_open_duress(theme, term)? {
            Some(crate::ask_non_duress_password(theme, term)?)
        } else {
            None
        };
    let key = ui_derive_key(&password, &keyfiles, &encrypted_wallet.salt, &difficulty)?;
    let seed_password = &None;
    let json_wallet = encrypted_wallet
        .decrypt_singlesig(&key, seed_password, secp)
        .with_context(|| wrong_key_help(&keyfiles))?;
    let wallet = crate::ui_get_singlesig_wallet_description(&json_wallet, seed_password, secp)?;
    wallet.change_seed_password(&non_duress_password, secp)
}

pub(crate) fn calculate_non_duress_output(
    enable_duress_wallet: bool,
    non_duress_output_file_json: &Option<PathBuf>,
    public_json_file_path: &Option<PathBuf>,
) -> anyhow::Result<Option<PathBuf>> {
    let non_duress_output_file_json = match (
        enable_duress_wallet,
        non_duress_output_file_json,
        public_json_file_path,
    ) {
        (_, Some(p), _) => Some(handle_output_path(p)?.into_owned()),
        (true, None, Some(public_json_file_path)) => Some(
            handle_output_path(
                from_public_info_json_path_to_non_duress(public_json_file_path)?
                    .display()
                    .to_string()
                    .as_str(),
            )?
            .into_owned(),
        ),
        (true, None, None) => {
            bail!("If duress wallet is enabled a public json must be specified")
        }
        (false, None, _) => None,
    };
    Ok(non_duress_output_file_json)
}

// Not `Debug`, so that no message can quote a file
pub(crate) enum ParsedWalletInputFile {
    Encrypted(EncryptedWalletDescription),
    PublicInfo(PublicInfoInput),
}

impl ParsedWalletInputFile {
    pub(crate) fn into_encrypted(self) -> anyhow::Result<EncryptedWalletDescription> {
        match self {
            Self::Encrypted(wallet) => Ok(wallet),
            Self::PublicInfo(_) => {
                bail!("Expected an encrypted wallet but got the public info of a multisig")
            }
        }
    }
}

pub(crate) enum PublicInfoInput {
    // TODO: add single sig pub support
    // TODO: add plain output descriptors (using something like try_parse_input_as_simple_descriptor)
    MultisigJson(MultisigJsonWalletPublicExportV0),
}

/// Reads a wallet or the public info of a multisig. Opens the file only once, because it can be a
/// pipe.
pub(crate) fn read_wallet_input(file: &Path) -> anyhow::Result<ParsedWalletInputFile> {
    let data = utils::read_wallet_file(file)?;
    match parse_as_json_input(file, &data) {
        Ok(public_info) => Ok(ParsedWalletInputFile::PublicInfo(public_info)),
        Err(json_error) => match EncryptedWalletDescription::deserialize(BufReader::new(&data[..]))
        {
            Ok(wallet) => Ok(ParsedWalletInputFile::Encrypted(wallet)),
            Err(encrypted_error) => bail!(
                "Got {encrypted_error} while opening as encrypted wallet and {json_error} while opening as pub json"
            ),
        },
    }
}

fn parse_as_json_input(file: &Path, data: &[u8]) -> anyhow::Result<PublicInfoInput> {
    match GenericOutputExportJson::deserialize(BufReader::new(data)) {
        Ok(g) => match g.version_sigtype()? {
            (Some(wallet_description::ZERO_SINGLESIG_WALLET_VERSION), Some(SigType::Singlesig)) => {
                let _v = SinglesigJsonWalletPublicExportV0::deserialize(BufReader::new(data))?;
                let message = "Using a singlesig json pub export isn't supported right now";
                debug!("{message}");
                bail!("{message}")
            }
            (
                Some(wallet_description::ZERO_MULTISIG_WALLET_VERSION),
                Some(SigType::Multisig(_)),
            ) => {
                let v = MultisigJsonWalletPublicExportV0::deserialize(BufReader::new(data))?;
                debug!("Will open {file:?} as multisig pub json");
                Ok(PublicInfoInput::MultisigJson(v))
            }
            _ => {
                let message = format!("Unrecognized json file {file:?}");
                debug!("{message}");
                bail!("{message}")
            }
        },
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_keep_everything_but_a_known_extension() -> anyhow::Result<()> {
        let public = |name: &str| from_wallet_to_public_info_json_path(Path::new(name));
        let non_duress = |name: &str| from_public_info_json_path_to_non_duress(Path::new(name));
        let signed = |name: &str| from_input_to_signed_psbt(Path::new(name));
        for (name, expected) in [
            (public("dir/2026.12_a")?, "dir/2026.12_a_pub.json"),
            (public("v0.1.0-wallet")?, "v0.1.0-wallet_pub.json"),
            (public(".hidden")?, ".hidden_pub.json"),
            (non_duress("a.b_pub.json")?, "a.b_pub_non_duress.json"),
            (signed("a.b.PSBT")?, "a.b_signed.psbt"),
        ] {
            assert_eq!(name, Path::new(expected));
        }
        Ok(())
    }

    #[test]
    fn a_wallet_that_cant_be_opened_again_is_removed() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = &dir.path().join("wallet");
        let error = save_checked(b"wallet", path, || -> anyhow::Result<()> {
            assert_eq!(std::fs::read(path)?, b"wallet");
            bail!("unreadable")
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("unreadable"), "{error:#}");
        assert!(!path.exists());
        // One bit of the salt is wrong, which the key in memory doesn't notice
        let (written, mut damaged) = ([7; 200], [7; 200]);
        damaged[30] ^= 1;
        std::fs::write(path, damaged)?;
        assert!(check_saved(&written, path, || Ok(())).is_err());
        assert!(!path.exists());
        Ok(())
    }
}
