use std::{
    collections::HashSet,
    io::BufReader,
    path::{Path, PathBuf},
    str::{FromStr, Utf8Error, from_utf8},
    sync::Arc,
};

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    MultisigInputs,
    anyhow::{self, Context, bail, ensure},
    bitcoin::{
        self,
        bip32::ChildNumber,
        secp256k1::{All, Secp256k1},
    },
    key_derivation::KeyDerivationDifficulty,
    log::{self, debug, info},
    miniscript::DescriptorPublicKey,
    output_descriptor::OutputDescriptor,
    parse_keyfiles_paths,
    secrecy::{ExposeSecret, SecretBox, SecretString},
    utils,
    wallet_description::{
        self, EncryptedWalletDescription, MultiSigWalletDescriptionV0,
        MultisigJsonWalletDescriptionV0, MultisigType, ScriptType, SigType,
        SingleSigWalletDescriptionV0,
    },
    wallet_export::{
        GenericOutputExportJson, MultisigJsonWalletPublicExportV0,
        SinglesigJsonWalletPublicExportV0,
    },
};

use crate::{
    InternetChecker, InternetCheckerImpl, MultisigOpenArgs, ask_password,
    commands::{
        common::{
            ParsedWalletInputFile, PublicInfoInput,
            ask_try_open_again_multisig_parse_multisig_input, read_wallet_input,
            remember_picked_keyfiles, singlesig::singlesig_core_open,
        },
        interactive::{
            get_ask_difficulty,
            open::{ask_for_keyfiles_open, ask_to_open_duress, ask_wallet_input_file},
        },
    },
    handle_input_path, ui_derive_key,
};

use super::{ask_try_decrypt, wrong_key_help};

type Secret<T> = SecretBox<T>;

pub(crate) fn open_multisig_wallet_non_interactive(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    ic: impl InternetChecker,
    args: &MultisigOpenArgs,
) -> anyhow::Result<MultiSigWalletDescriptionV0> {
    let wallet_input_file = &args.common.wallet_input_file;
    log::info!("Trying to open multisig wallet {wallet_input_file:?}",);
    let input_file_path = handle_input_path(wallet_input_file)?;
    // Also with public info, or something could be saved among the keyfiles of another wallet
    remember_picked_keyfiles(&args.common.keyfile);
    let input_wallet = match read_wallet_input(&input_file_path)? {
        ParsedWalletInputFile::PublicInfo(PublicInfoInput::MultisigJson(json)) => {
            // Anyone who can write to the place of an encrypted wallet can put their own keys there
            // instead, so this must never pass for the wallet that the user meant
            ensure!(
                args.public_info,
                "{input_file_path:?} isn't encrypted. If it should be your encrypted wallet, someone may have replaced it: don't use its addresses. To open the public info of a multisig, add --public-info after multisig-open"
            );
            MultisigCoreOpenWalletParam::Json(Secret::from(Box::new(json)))
        }
        ParsedWalletInputFile::Encrypted(input_wallet) => {
            ensure!(
                !args.public_info,
                "{input_file_path:?} is encrypted, so open it without --public-info"
            );
            MultisigCoreOpenWalletParam::Encrypted {
                input_wallet,
                password: args
                    .common
                    .password
                    .clone()
                    .map(|s| SecretString::new(s.into()))
                    .map(Arc::new),
                keyfiles: parse_keyfiles_paths(&args.common.keyfile)?,
                difficulty: args.common.difficulty,
            }
        }
    };
    // An encrypted wallet has yet to tell its script type, and refuses other signers when it opens
    let script_type = match &input_wallet {
        MultisigCoreOpenWalletParam::Json(json) => {
            let script_type = &json.expose_secret().script_type;
            Some(MultisigJsonWalletDescriptionV0::script_type_from_str(
                script_type,
            )?)
        }
        MultisigCoreOpenWalletParam::Encrypted { .. } => None,
    };
    let inputs = parse_multisig_inputs(theme, term, secp, ic, script_type, &args.input_files)?;
    anyhow::ensure!(
        args.input_files.len() == inputs.signers.len(),
        "Given {} files but only {} signers found",
        args.input_files.len(),
        inputs.signers.len()
    );
    multisig_core_open(theme, term, secp, input_wallet, Some(inputs.signers))
}

pub(crate) enum MultisigCoreOpenWalletParam {
    Encrypted {
        input_wallet: EncryptedWalletDescription,
        password: Option<Arc<SecretString>>,
        keyfiles: Vec<PathBuf>,
        difficulty: KeyDerivationDifficulty,
    },
    Json(Secret<MultisigJsonWalletPublicExportV0>),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn multisig_core_open(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    input_wallet: MultisigCoreOpenWalletParam,
    signers: Option<Vec<SingleSigWalletDescriptionV0>>,
) -> anyhow::Result<MultiSigWalletDescriptionV0> {
    match input_wallet {
        MultisigCoreOpenWalletParam::Encrypted {
            input_wallet,
            password,
            keyfiles,
            difficulty,
        } => {
            let password = password
                .map(Result::Ok)
                .unwrap_or_else(|| ask_password(theme, term).map(Arc::new))?;
            let key = ui_derive_key(&password, &keyfiles, &input_wallet.salt, &difficulty)?;
            let json_wallet = input_wallet
                .decrypt_multisig(&key, secp)
                .with_context(|| wrong_key_help(&keyfiles))?;
            let params = GetMultisigWalletDescriptionParams {
                signers,
                receiving_descriptor: json_wallet.expose_secret().receiving_output_descriptor()?,
                change_descriptor: json_wallet.expose_secret().change_output_descriptor()?,
                configuration: json_wallet.expose_secret().configuration()?,
                network: json_wallet.expose_secret().network()?,
                script_type: json_wallet.expose_secret().script_type()?,
            };
            let wallet = ui_get_multisig_wallet_description(theme, term, params, secp)?;
            warn_about_keys(&wallet);
            Ok(wallet)
        }
        MultisigCoreOpenWalletParam::Json(json_wallet) => {
            let params = GetMultisigWalletDescriptionParams {
                signers,
                receiving_descriptor: MultisigJsonWalletDescriptionV0::descriptor_from_str(
                    &json_wallet.expose_secret().receiving_output_descriptor,
                )?,
                change_descriptor: MultisigJsonWalletDescriptionV0::descriptor_from_str(
                    &json_wallet.expose_secret().change_output_descriptor,
                )?,
                configuration: MultisigJsonWalletDescriptionV0::configuration_from_str(
                    &json_wallet.expose_secret().sigtype,
                )?,
                network: MultisigJsonWalletDescriptionV0::network_from_str(
                    &json_wallet.expose_secret().network,
                )?,
                script_type: MultisigJsonWalletDescriptionV0::script_type_from_str(
                    &json_wallet.expose_secret().script_type,
                )?,
            };
            let wallet = ui_get_multisig_wallet_description(theme, term, params, secp)?;
            if wallet.has_different_signers() {
                bail!(
                    "{}. This public file may have been tampered with, open the encrypted wallet instead",
                    wallet.cosigner_problem().unwrap_or_default()
                );
            }
            warn_about_keys(&wallet);
            Ok(wallet)
        }
    }
}

/// Warns about keys that a new multisig can't have anymore
fn warn_about_keys(wallet: &MultiSigWalletDescriptionV0) {
    if let Some(problem) = wallet.cosigner_problem() {
        log::warn!("{problem}");
        log::warn!(
            "So the change of this wallet may belong to someone else or be hard to find, and no output of a PSBT will be shown as Change"
        );
    } else if let Some(problem) = wallet.path_problem() {
        log::warn!("{problem}");
        log::warn!("So its signer or other wallets may not find the coins of this wallet");
    } else {
        return;
    }
    log::warn!(
        "Compare its keys with those of each signer before using it, and consider moving the coins to a new wallet"
    );
}

/// Refuses a key whose origin belongs to another script type, because other wallets would look for
/// the coins of this multisig at another path. A key without an origin can't be checked.
///
/// SegWit refuses the paths of Taproot: a BIP 86 account, or script type 3' after BIP 48. Taproot
/// accepts only the latter. Both need the coin type, depth and child number of the key.
fn ensure_origin_fits(key: &DescriptorPublicKey, script_type: ScriptType) -> anyhow::Result<()> {
    use ChildNumber::Hardened;
    let fits = match script_type {
        ScriptType::SegwitNative => !key.full_derivation_paths().iter().any(|path| {
            matches!(
                path.as_ref(),
                [Hardened { index: 86 }, ..]
                    | [Hardened { index: 48 }, _, _, Hardened { index: 3 }, ..]
            )
        }),
        ScriptType::Taproot | ScriptType::TaprootMusig2 => {
            let origin = match key {
                DescriptorPublicKey::Single(key) => &key.origin,
                DescriptorPublicKey::XPub(key) => &key.origin,
                DescriptorPublicKey::MultiXPub(key) => &key.origin,
            };
            origin.as_ref().is_none_or(|(_, path)| {
                matches!(
                    path.as_ref(),
                    [
                        Hardened { index: 48 },
                        Hardened { .. },
                        Hardened { .. },
                        Hardened { index: 3 }
                    ]
                )
            })
        }
    };
    ensure!(
        fits,
        "The path of the key {key} isn't one for a {script_type} multisig"
    );
    match key.xkey_network() {
        Some(network) => wallet_description::ensure_origin_matches(key, network),
        None => Ok(()),
    }
}

/// Reads the keys of one signer. Unless the script type of the multisig isn't known yet, refuses
/// the keys of another one.
pub(crate) fn parse_multisig_input(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    script_type: Option<ScriptType>,
    i: &Path,
) -> anyhow::Result<MultisigInputs> {
    let mut receiving_descriptors = HashSet::new();
    let mut change_descriptors = HashSet::new();
    let mut signers = Vec::new();
    // Opened only once, because it can be a pipe
    let data = utils::read_wallet_file(i)?;
    match GenericOutputExportJson::deserialize(BufReader::new(&data[..])) {
        Ok(g) => match g.version_sigtype()? {
            (Some(wallet_description::ZERO_SINGLESIG_WALLET_VERSION), Some(SigType::Singlesig)) => {
                let v = SinglesigJsonWalletPublicExportV0::deserialize(BufReader::new(&data[..]))?;
                let signer = v.script_type()?;
                ensure!(
                    script_type.is_none_or(|multisig| multisig.of_signers() == signer),
                    "{i:?} is the public info of a {signer} wallet, which can't join a multisig of another script type"
                );
                receiving_descriptors.insert(v.receiving_multisig_public_descriptor()?);
                change_descriptors.insert(v.change_multisig_public_descriptor()?);
            }
            (Some(_), Some(SigType::Multisig(_))) => {
                bail!("A multisig export isn't a valid input file")
            }
            _ => bail!("Unrecognized json file {i:?}"),
        },
        Err(e) => {
            debug!("Failed to parse {i:?} as public info export json: {e:?}");
            match try_parse_input_as_simple_descriptor(&data) {
                Ok((receiving, change)) => {
                    receiving_descriptors.extend(receiving);
                    change_descriptors.extend(change);
                }
                Err(key_error) => {
                    debug!("Failed to parse {i:?} as a simple multisig descriptor: {key_error:?}");
                    match try_parse_input_as_coldcard_json(&data) {
                        Ok((receiving, change)) => {
                            ensure!(
                                script_type.map(ScriptType::of_signers)
                                    != Some(ScriptType::Taproot),
                                "{i:?} is a Coldcard export with keys for a segwit-native multisig, not for a taproot one"
                            );
                            receiving_descriptors.extend(receiving);
                            change_descriptors.extend(change);
                        }
                        Err(e) => {
                            debug!("Failed to parse {i:?} as a coldcard json export: {e:?}");
                            // An encrypted wallet is random bytes, never text
                            ensure!(
                                key_error.is::<Utf8Error>(),
                                "{i:?} isn't a key ({key_error:#}), a Coldcard export ({e:#}) or a wallet"
                            );
                            let e =
                                EncryptedWalletDescription::deserialize(BufReader::new(&data[..]))?;
                            let v = loop {
                                match ask_try_decrypt(i, &e, theme, term, secp) {
                                    Ok(r) => break r,
                                    Err(e) => {
                                        info!("{e:?}");
                                        if !ask_try_open_again_multisig_parse_multisig_input(
                                            theme,
                                            term,
                                            "this file again",
                                        )? {
                                            bail!(
                                                "Aborting because we couldn't open all desired signers"
                                            )
                                        }
                                    }
                                }
                            };
                            if let Some(script_type) = script_type {
                                v.ensure_script_type(script_type)?;
                            }
                            receiving_descriptors.insert(v.receiving_multisig_public_descriptor());
                            change_descriptors.insert(v.change_multisig_public_descriptor());
                            signers.push(v);
                        }
                    }
                }
            }
        }
    };
    if let Some(script_type) = script_type {
        for key in receiving_descriptors.iter().chain(&change_descriptors) {
            ensure_origin_fits(key, script_type)?;
        }
    }
    // A file that isn't encrypted opens without a question, also in the place of an encrypted wallet
    if signers.is_empty() {
        for key in &receiving_descriptors {
            eprintln!(
                "{i:?} isn't encrypted, so make sure that its key is the one of that signer: {key}"
            );
        }
    }
    Ok(MultisigInputs {
        receiving_descriptors,
        change_descriptors,
        signers,
    })
}

const MAX_SIMPLE_DESCRIPTOR_BYTES: usize = 4096;

/// Reads a key like `[origin]xpub/<0;1>/*`, or with `/0/*`, whose change path is then `/1/*`.
///
/// Any other ending is refused, because receiving and change would share the same addresses.
/// The error is an [`Utf8Error`] if the file isn't text. It never quotes the file, which can be a
/// seed phrase that was picked by mistake.
fn try_parse_input_as_simple_descriptor(
    input: &[u8],
) -> anyhow::Result<(HashSet<DescriptorPublicKey>, HashSet<DescriptorPublicKey>)> {
    let s = from_utf8(&input[..input.len().min(MAX_SIMPLE_DESCRIPTOR_BYTES + 1)])?.trim();
    ensure!(
        input.len() <= MAX_SIMPLE_DESCRIPTOR_BYTES,
        "it has more than {MAX_SIMPLE_DESCRIPTOR_BYTES} bytes"
    );
    let base = s
        .strip_suffix("/<0;1>/*")
        .or_else(|| s.strip_suffix("/0/*"))
        .context("it must end with /<0;1>/* or /0/*")?;
    let [receiving, change] = parse_branches(base)?;

    Ok((HashSet::from([receiving]), HashSet::from([change])))
}

/// The keys of the receiving and change branches, with an error that doesn't quote them
fn parse_branches(base: &str) -> anyhow::Result<[DescriptorPublicKey; 2]> {
    let parse = |branch| DescriptorPublicKey::from_str(&format!("{base}/{branch}/*"));
    match (parse(0), parse(1)) {
        (Ok(receiving), Ok(change)) => Ok([receiving, change]),
        _ => bail!("its extended public key or the origin before it is invalid"),
    }
}

// Coldcard generic/sparrow json export, only the relevant parts
#[derive(serde::Deserialize)]
struct ColdcardJsonExport {
    xfp: String, // 73C5DA0A
    bip48_2: ColdcardBipDetails,
}

#[derive(serde::Deserialize)]
struct ColdcardBipDetails {
    name: String,  // p2wsh
    deriv: String, // 48'/1'/0'/2'
    xpub: String, // tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ
}

fn try_parse_input_as_coldcard_json(
    input: &[u8],
) -> anyhow::Result<(HashSet<DescriptorPublicKey>, HashSet<DescriptorPublicKey>)> {
    let json: ColdcardJsonExport = utils::parse_json(input)?;

    ensure!(
        json.bip48_2.name == "p2wsh",
        "expected bip48_2 to contain a p2wsh"
    );
    let derivation_path = json.bip48_2.deriv.replace("m/", &format!("{}/", json.xfp));
    let base_descriptor = format!("[{derivation_path}]{}", json.bip48_2.xpub);
    let [receiving, change] = parse_branches(&base_descriptor)?;

    Ok((HashSet::from([receiving]), HashSet::from([change])))
}

pub(crate) fn parse_multisig_inputs(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    mut ic: impl InternetChecker,
    script_type: Option<ScriptType>,
    inputs: &[String],
) -> anyhow::Result<MultisigInputs> {
    ic.check()?;
    let mut receiving_descriptors = HashSet::new();
    let mut change_descriptors = HashSet::new();
    let mut signers = Vec::new();
    let inputs = inputs
        .iter()
        .map(|i| handle_input_path(i))
        .collect::<anyhow::Result<Vec<_>>>()?;
    for i in inputs {
        let result = parse_multisig_input(theme, term, secp, script_type, &i)?;
        receiving_descriptors.extend(result.receiving_descriptors);
        change_descriptors.extend(result.change_descriptors);
        signers.extend(result.signers);
    }
    Ok(MultisigInputs {
        receiving_descriptors,
        change_descriptors,
        signers,
    })
}

pub(crate) struct GetMultisigWalletDescriptionParams {
    signers: Option<Vec<SingleSigWalletDescriptionV0>>,
    receiving_descriptor: OutputDescriptor,
    change_descriptor: OutputDescriptor,
    configuration: MultisigType,
    network: bitcoin::Network,
    script_type: ScriptType,
}

fn ui_get_multisig_wallet_description(
    theme: &dyn Theme,
    term: &Term,
    params: GetMultisigWalletDescriptionParams,
    secp: &Secp256k1<All>,
) -> anyhow::Result<MultiSigWalletDescriptionV0> {
    let signers = params.signers.map(Result::Ok).unwrap_or_else(|| {
        ask_open_signers(theme, term, &params.configuration, params.script_type, secp)
    })?;
    let w = MultiSigWalletDescriptionV0::reopen_from_ddpks(
        signers,
        params.receiving_descriptor,
        params.change_descriptor,
        params.configuration,
        params.network,
        params.script_type,
    )?;
    Ok(w)
}

fn ask_open_signers(
    theme: &dyn Theme,
    term: &Term,
    configuration: &MultisigType,
    script_type: ScriptType,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<SingleSigWalletDescriptionV0>> {
    eprintln!("A signer is a singlesig wallet that can sign a PSBT");
    // With MuSig2 the signers above the required ones aren't useless: all of them sign by the key path
    let max = match script_type {
        ScriptType::TaprootMusig2 => configuration.total,
        ScriptType::SegwitNative | ScriptType::Taproot => configuration.required,
    };
    let n: u32 = dialoguer::Input::with_theme(theme)
        .with_prompt(
            "How many signers would you like to open? (only useful if going to sign a PSBT)",
        )
        .default(0)
        .allow_empty(false)
        .validate_with(|v: &u32| {
            if *v <= max {
                Ok(())
            } else {
                Err(format!(
                    "This wallet takes at most {max} signers, you can't load more than that"
                ))
            }
        })
        .interact_on(term)?;
    let mut signers = Vec::with_capacity(n.try_into()?);
    for _ in 0..n {
        let (wallet, non_duress_password) = loop {
            let (_, wallet_input) = ask_wallet_input_file(theme, term)?;
            let encrypted_wallet = wallet_input.into_encrypted()?;

            let keyfiles = ask_for_keyfiles_open(theme, term)?;
            let difficulty = get_ask_difficulty(theme, term, None)?;
            match singlesig_core_open(
                theme,
                term,
                secp,
                None::<InternetCheckerImpl>,
                &encrypted_wallet,
                &keyfiles,
                &difficulty,
                ask_to_open_duress(theme, term)?,
                None,
            )
            .and_then(|opened| {
                opened.0.ensure_script_type(script_type)?;
                Ok(opened)
            }) {
                Ok(r) => break r,
                Err(e) => {
                    eprintln!("{e:?}");
                    if !ask_try_open_again_multisig_parse_multisig_input(
                        theme,
                        term,
                        "another file",
                    )? {
                        bail!("Aborting because we couldn't open all desired signers")
                    }
                }
            }
        };
        let wallet = wallet.change_seed_password(&non_duress_password, secp)?;
        signers.push(wallet);
    }
    Ok(signers)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use frozenkrill_core::{
        anyhow, miniscript::DescriptorPublicKey, rand, random_generation_utils::get_secp,
        utils::create_file,
    };

    use crate::get_term_theme;

    use super::*;

    // The keys at 48'/0'/0'/3' and 48'/1'/0'/3' of the seed phrase "abandon ... about"
    const XPUB: &str = "xpub6DkFAXWQ2dHxr7LX1ByDVebj6u3C5KSKTVXWkiVKb3tdYfh9t7FhXzvUVSxNSikoVTRb2bGjvYoW8PqYBReMeswi3megtqDwRCeVs3vxMeH";
    const TPUB: &str = "tpubDFH9dgzveyD94P86sEzUzWtd2wxFkUoK78rSBqSWyXNuFq46dy4HbPTEZEP4fbSY4L5Vb2LFnm23JeGQppq5SPcPDNuHZU3JQwMSFXLdudh";

    #[test]
    fn pasted_keys_need_an_origin_of_the_script_type() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let (term, theme) = get_term_theme(true);
        let tempdir = tempfile::tempdir()?;
        for (index, (origin, key, segwit, taproot)) in [
            ("[73c5da0a/48'/0'/0'/3']", XPUB, false, true),
            ("[73c5da0a/48'/1'/0'/3']", TPUB, false, true),
            ("[73c5da0a/48'/1'/5'/3']", TPUB, false, true),
            ("[73c5da0a/86'/0'/0']", XPUB, false, false),
            ("[73c5da0a/48'/0'/0'/1']", XPUB, true, false),
            ("[73c5da0a/48'/0'/0'/2']", XPUB, true, false),
            ("[73c5da0a/48'/0'/3'/2']", XPUB, true, false),
            ("[73c5da0a/84'/0'/0']", XPUB, true, false),
            ("[73c5da0a/45'/0'/0'/3']", XPUB, true, false),
            ("[73c5da0a/48'/0'/0'/3'/0']", XPUB, false, false),
            ("[73c5da0a/48'/0'/0'/3]", XPUB, true, false),
            ("[73c5da0a]", XPUB, true, false),
            ("", XPUB, true, true),
        ]
        .into_iter()
        .enumerate()
        {
            for branch in ["0", "<0;1>"] {
                let file = tempdir.path().join(format!("{index}{}", branch.len()));
                create_file(format!("{origin}{key}/{branch}/*").as_bytes(), &file)?;
                for (script_type, accepted) in [
                    (Some(ScriptType::SegwitNative), segwit),
                    (Some(ScriptType::Taproot), taproot),
                    (Some(ScriptType::TaprootMusig2), taproot),
                    (None, true),
                ] {
                    let error =
                        parse_multisig_input(theme.as_ref(), &term, &secp, script_type, &file)
                            .map_or_else(|e| e.to_string(), |_| String::new());
                    // An accepted path can still be a wrong one for the key
                    let refused = error.starts_with("The path of the key");
                    assert_eq!(refused, !accepted, "{origin} for {script_type:?}: {error}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn key_origins_match_the_key() -> anyhow::Result<()> {
        // Keys at 48'/0'/0'/2' and 48'/1'/0'/2'
        const SEGWIT_XPUB: &str = "xpub6DoVLmGBDv79Cf4zbmBejc3iUfGfBEq4hDkvTeLkK2nBCCJ72WpTfDamDziVwaa7YXRSxbJiiR88NMyjchdE7UD9Gj9oGRPE4mQVumkWZD2";
        const SEGWIT_TPUB: &str = "tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz";
        const MASTER: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let secp = get_secp(&mut rand::rng());
        let (term, theme) = get_term_theme(true);
        let tempdir = tempfile::tempdir()?;
        let taproot = [XPUB, TPUB];
        let segwit = [SEGWIT_XPUB, SEGWIT_TPUB];
        let file = tempdir.path().join("key");
        for (script_type, step, [xpub, tpub], [other_xpub, other_tpub]) in [
            (ScriptType::Taproot, 3, taproot, segwit),
            (ScriptType::TaprootMusig2, 3, taproot, segwit),
            (ScriptType::SegwitNative, 2, segwit, taproot),
        ] {
            let coin_type = "but its network uses";
            let child = format!("ends with {step}', but the key is the child");
            for (coin, key, says) in [
                (0, xpub, None),
                (1, tpub, None),
                (1, xpub, Some(coin_type)),
                (0, tpub, Some(coin_type)),
                (2, xpub, Some(coin_type)),
                (0, MASTER, Some("but the key is at depth 0")),
                (0, other_xpub, Some(&child)),
                (1, other_tpub, Some(&child)),
            ] {
                let origin = format!("[73c5da0a/48'/{coin}'/0'/{step}']");
                std::fs::write(&file, format!("{origin}{key}/<0;1>/*"))?;
                let input =
                    parse_multisig_input(theme.as_ref(), &term, &secp, Some(script_type), &file);
                let error = input.err().map(|e| e.to_string());
                match (&error, says) {
                    (None, None) => {}
                    (Some(error), Some(says)) if error.contains(says) => {}
                    _ => panic!("{script_type} {coin} {key}: expected {says:?}, got {error:?}"),
                }
            }
        }
        Ok(())
    }

    #[test]
    fn keys_need_separate_receiving_and_change_paths() -> anyhow::Result<()> {
        let secp = get_secp(&mut rand::rng());
        let (term, theme) = get_term_theme(true);
        let tempdir = tempfile::tempdir()?;
        let file = tempdir.path().join("key");
        let padding = " ".repeat(4096);
        let mut wrong = Vec::new();
        for (key, refused) in [
            (XPUB.to_owned(), Some("must end with")),
            (format!("{XPUB}/*"), Some("must end with")),
            (format!("{XPUB}/1/*"), Some("must end with")),
            (format!("{XPUB}/<1;0>/*"), Some("must end with")),
            (format!("{XPUB}/0/*{padding}"), Some("4096 bytes")),
            (format!("{}{XPUB}/0/*", &padding[..256]), None),
            (format!("{}{XPUB}/<0;1>/*", &padding[..256]), None),
        ] {
            std::fs::write(&file, &key)?;
            let input = parse_multisig_input(theme.as_ref(), &term, &secp, None, &file);
            let ok = match (&input, refused) {
                (Err(e), Some(reason)) => format!("{e:#}").contains(reason),
                (Ok(input), None) => {
                    let keys = |branch| [format!("{XPUB}/{branch}/*").parse().unwrap()].into();
                    input.receiving_descriptors == keys(0) && input.change_descriptors == keys(1)
                }
                _ => false,
            };
            if !ok {
                wrong.push((key.trim().to_owned(), input.err()));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        Ok(())
    }

    #[test]
    fn test_parse_multisig_inputs() -> anyhow::Result<()> {
        use pretty_assertions::assert_eq;
        let tempdir = tempfile::tempdir()?;
        let mut rng = rand::rng();
        let secp = get_secp(&mut rng);
        let (term, theme) = get_term_theme(true);
        let segwit = Some(ScriptType::SegwitNative);

        // simple descriptor using /<0;1>/ syntax
        let input_file = create_file(
            r#" [7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz/<0;1>/* "#.as_bytes(),
            &tempdir.path().join("descriptor1.txt"),
        )?.to_path_buf();
        let input = parse_multisig_input(theme.as_ref(), &term, &secp, segwit, &input_file)?;
        assert_eq!(
            input.receiving_descriptors,
            HashSet::from([DescriptorPublicKey::from_str(
                r#"[7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz/0/*"#
            )?])
        );
        assert_eq!(
            input.change_descriptors,
            HashSet::from([DescriptorPublicKey::from_str(
                r#"[7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz/1/*"#
            )?])
        );
        assert!(input.signers.is_empty());

        // simple descriptor only referring to /0/ path (but we'll generate a change descriptor anyway)
        let input_file = create_file(
            r#" [7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz/0/* "#.as_bytes(),
            &tempdir.path().join("descriptor2.txt"),
        )?.to_path_buf();
        let input = parse_multisig_input(theme.as_ref(), &term, &secp, segwit, &input_file)?;
        assert_eq!(
            input.receiving_descriptors,
            HashSet::from([DescriptorPublicKey::from_str(
                r#"[7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz/0/*"#
            )?])
        );
        assert_eq!(
            input.change_descriptors,
            HashSet::from([DescriptorPublicKey::from_str(
                r#"[7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz/1/*"#
            )?])
        );
        assert!(input.signers.is_empty());

        // This is coldcard/sparrow json export
        let input_file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources/tests/73C5DA0A_coldcard-generic-export.json");
        for taproot in [ScriptType::Taproot, ScriptType::TaprootMusig2] {
            let error =
                parse_multisig_input(theme.as_ref(), &term, &secp, Some(taproot), &input_file)
                    .err()
                    .context("Coldcard's SegWit keys accepted for Taproot")?;
            assert!(error.to_string().contains("is a Coldcard export"));
        }
        let input = parse_multisig_input(theme.as_ref(), &term, &secp, segwit, &input_file)?;
        assert_eq!(
            input.receiving_descriptors,
            HashSet::from([DescriptorPublicKey::from_str(
                r#"[73c5da0a/48'/1'/0'/2']tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ/0/*"#
            )?])
        );
        assert_eq!(
            input.change_descriptors,
            HashSet::from([DescriptorPublicKey::from_str(
                r#"[73c5da0a/48'/1'/0'/2']tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ/1/*"#
            )?])
        );
        assert!(input.signers.is_empty());

        // Something else that was picked by mistake may be secret
        let secret = "zoo wrong";
        let export = r#"{"wallet": "frozenkrill", "version": "zoo wrong"}"#;
        let coldcard = |name, deriv| {
            format!(
                r#"{{"xfp": "", "bip48_2": {{"name": "{name}", "deriv": "{deriv}", "xpub": ""}}}}"#
            )
        };
        for text in [
            secret.to_owned(),
            format!("\"{secret}\""),
            format!("[\"{secret}\"]"),
            format!("{secret}/<0;1>/*"),
            format!("[73c5da0a/{secret}]tpub/0/*"),
            export.into(),
            export.replace("frozenkrill", secret),
            export.replace("\"zoo wrong\"", r#"0, "sigtype": "zoo wrong""#),
            export.replace("\"zoo wrong\"", r#"0, "sigtype": "zoo of wrong""#),
            coldcard(secret, ""),
            coldcard("p2wsh", secret),
        ] {
            let file = tempdir.path().join("secret");
            std::fs::write(&file, &text)?;
            let parsed = parse_multisig_input(theme.as_ref(), &term, &secp, segwit, &file);
            for error in [
                parsed.err().unwrap(),
                read_wallet_input(&file).err().unwrap(),
            ] {
                let error = format!("{error:?}");
                assert!(
                    !error.contains("zoo") && !error.contains("wrong"),
                    "{error}"
                );
            }
        }
        // The public info of a multisig, with something else as its descriptors
        for descriptor in [
            secret.to_owned(),
            format!("wsh({secret})"),
            "wpkh(zoo)#zoowrong".into(),
            format!("wpkh({XPUB}/0/*)"),
            format!("tr({secret},sortedmulti_a(1,{secret}))"),
            "tr(zoo,sortedmulti_a(1,zoo))#zoowrong".into(),
            format!("tr(musig({secret},zoo)/0/*)"),
            format!("tr(musig({XPUB}/0,zoo)/0/*)"),
            "tr(musig(zoo,zoo)/0/*)#zoowrong".into(),
        ] {
            let file = tempdir.path().join("public.json");
            let public_info = MultisigJsonWalletPublicExportV0 {
                wallet: "frozenkrill".into(),
                version: wallet_description::ZERO_MULTISIG_WALLET_VERSION,
                sigtype: "1-of-2".into(),
                script_type: "segwit-native".into(),
                network: "bitcoin".into(),
                receiving_output_descriptor: descriptor.clone(),
                change_output_descriptor: descriptor,
                receiving_addresses: vec![],
                change_addresses: vec![],
            };
            std::fs::write(&file, public_info.to_vec_pretty()?)?;
            let public_info =
                MultisigCoreOpenWalletParam::Json(Secret::from(Box::new(public_info)));
            let opened =
                multisig_core_open(theme.as_ref(), &term, &secp, public_info, Some(vec![]));
            for error in [
                opened.err().unwrap(),
                read_wallet_input(&file)?.into_encrypted().err().unwrap(),
            ] {
                let error = format!("{error:?}");
                let quoted = ["zoo", "wrong ", "#", &XPUB[..20]];
                assert!(!quoted.iter().any(|q| error.contains(q)), "{error}");
            }
        }
        Ok(())
    }
}
