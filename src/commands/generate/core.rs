use std::{path::PathBuf, sync::Arc};

use frozenkrill_core::random_generation_utils::*;

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    MultisigInputs, PaddingParams,
    anyhow::{self, Context, ensure},
    bip39::Mnemonic,
    bitcoin::{
        Network,
        secp256k1::{All, Secp256k1},
    },
    generate_encrypted_encoded_multisig_wallet, generate_encrypted_encoded_singlesig_wallet,
    get_padder,
    key_derivation::{KeyDerivationDifficulty, default_derive_key},
    log,
    rand_core::CryptoRng,
    secrecy::{SecretBox, SecretString},
    wallet_description::{
        EncryptedWalletVersion, KEY_SIZE, MultiSigWalletDescriptionV0,
        MultisigJsonWalletDescriptionV0, MultisigType, SALT_SIZE, ScriptType, generate_seeds,
    },
};

use frozenkrill_core::secrecy::ExposeSecret;

use frozenkrill_core::wallet_description::{
    SinglesigJsonWalletDescriptionV0, WordCount, read_decode_wallet,
};

use crate::{
    ENGLISH, InternetChecker, InternetCheckerImpl, PASSWORD_ENV, ask_non_duress_password,
    ask_password,
    commands::{
        common::{
            AddressGenerationParams, CONTEXT_CORRUPTION_WARNING, calculate_non_duress_output,
            ensure_outside_picked_keyfiles, save_checked,
        },
        generate::{
            export_multisig_public_infos, export_singlesig_public_infos,
            inform_custom_generate_params,
        },
    },
    get_derivation_key_spinner, ui_derive_key, warn_difficulty_level,
};

use super::DuressPublicInfoParams;

type Secret<T> = SecretBox<T>;

pub(crate) struct DuressInputArgs {
    pub(crate) enable_duress_wallet: bool,
    pub(crate) non_duress_output_file_json: Option<PathBuf>,
    pub(crate) public_json_file_path: Option<PathBuf>,
}

pub(crate) struct SinglesigCoreGenerateArgs<'a> {
    pub(crate) password: Option<Arc<SecretString>>,
    pub(crate) output_file_path: PathBuf,
    pub(crate) public_info_json_output: Option<PathBuf>,
    pub(crate) duress_input_args: DuressInputArgs,
    pub(crate) keyfiles: &'a [PathBuf],
    pub(crate) user_mnemonic: Option<Arc<Secret<Mnemonic>>>,
    pub(crate) word_count: WordCount,
    pub(crate) script_type: ScriptType,
    pub(crate) network: Network,
    pub(crate) difficulty: &'a KeyDerivationDifficulty,
    pub(crate) addresses_quantity: u32,
    pub(crate) padding_params: PaddingParams,
    pub(crate) encrypted_wallet_version: EncryptedWalletVersion,
}

pub(crate) struct MultisigCoreGenerateArgs<'a> {
    pub(crate) password: Option<Arc<SecretString>>,
    pub(crate) configuration: MultisigType,
    pub(crate) inputs: MultisigInputs,
    pub(crate) output_file_path_encrypted: PathBuf,
    pub(crate) output_file_path_json: Option<PathBuf>,
    pub(crate) keyfiles: &'a [PathBuf],
    pub(crate) script_type: ScriptType,
    pub(crate) network: Network,
    pub(crate) difficulty: &'a KeyDerivationDifficulty,
    pub(crate) addresses_quantity: u32,
    pub(crate) padding_params: PaddingParams,
    pub(crate) encrypted_wallet_version: EncryptedWalletVersion,
}

pub(crate) fn singlesig_core_generate(
    theme: &dyn Theme,
    term: &Term,
    secp: &mut Secp256k1<All>,
    mut rng: &mut impl CryptoRng,
    ic: impl InternetChecker,
    args: SinglesigCoreGenerateArgs,
) -> anyhow::Result<()> {
    args.script_type.ensure_singlesig()?;
    warn_difficulty_level(args.difficulty);
    let output_file_path = &args.output_file_path;
    log::info!("Will generate a new wallet saving to {output_file_path:?}");
    let password = new_wallet_password(theme, term, Some(ic), args.password)?;

    let duress_params = ask_non_duress_params(theme, term, args.duress_input_args)?;
    let salt = get_random_salt(&mut rng)?;
    let key = ui_derive_key(&password, args.keyfiles, &salt, args.difficulty)?;
    let nonce = get_random_nonce(&mut rng)?;
    let header_nonce = get_random_nonce(&mut rng)?;
    let header_key = Secret::from(Box::new(get_random_key(&mut rng)?));
    let padder = get_padder(&mut rng, &args.padding_params)?;
    let mnemonic = if let Some(ref mnemonic) = args.user_mnemonic {
        Arc::clone(mnemonic)
    } else {
        Arc::new(generate_seeds(&mut rng, args.word_count, ENGLISH)?)
    };
    let seed_password = &None;
    let encrypted_wallet = generate_encrypted_encoded_singlesig_wallet(
        &key,
        header_key,
        mnemonic,
        seed_password,
        salt,
        nonce,
        header_nonce,
        padder,
        args.script_type,
        args.network,
        args.encrypted_wallet_version,
        secp,
    )?;
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    secp.seeded_randomize(&seed);
    let secp = &*secp;
    let wallet_description = save_checked(&encrypted_wallet, output_file_path, || {
        let encrypted_wallet = read_decode_wallet(output_file_path)?;
        let key = match args.public_info_json_output {
            Some(_) => derive_again(
                &password,
                args.keyfiles,
                &encrypted_wallet.salt,
                args.difficulty,
            )?,
            None => key,
        };
        let read_json_wallet_description = encrypted_wallet
            .decrypt_singlesig(&key, seed_password, secp)
            .context(CONTEXT_CORRUPTION_WARNING)?;
        let wallet_description = read_json_wallet_description
            .expose_secret()
            .to(seed_password, secp)
            .context("failure parsing generated wallet")?;
        // Sanity check
        SinglesigJsonWalletDescriptionV0::validate_same(
            &read_json_wallet_description,
            &wallet_description,
            secp,
        )?
        .context("failure checking generated wallet")?;
        Ok(wallet_description)
    })?;
    if let Some(ref public_info_json_output) = args.public_info_json_output {
        let address_params = AddressGenerationParams {
            first_index: 0,
            quantity: args.addresses_quantity,
        };
        export_singlesig_public_infos(
            theme,
            term,
            secp,
            &wallet_description,
            public_info_json_output,
            &duress_params,
            &address_params,
        )?;
    }
    inform_custom_generate_params(args.keyfiles, args.difficulty, duress_params.is_some());
    log::info!("Finished successfully!");
    if args.public_info_json_output.is_none() {
        log::info!(
            "Now run again with the other commands to retrieve the receiving addresses and/or public keys"
        );
    }
    Ok(())
}

/// Derives the key of a wallet that was just written, to make sure that everything is okay and no
/// bit flip happened somewhere. Without public info to export the key is used as it is, because
/// another command will be needed to export it, which derives the key again.
pub(crate) fn derive_again(
    password: &SecretString,
    keyfiles: &[PathBuf],
    salt: &[u8; SALT_SIZE],
    difficulty: &KeyDerivationDifficulty,
) -> anyhow::Result<Secret<[u8; KEY_SIZE]>> {
    log::info!("Will derive the key again to double check against bit flips...");
    let pb = get_derivation_key_spinner();
    let key = default_derive_key(password, keyfiles, salt, difficulty)
        .context("failure trying to derive the same key again")?;
    pb.finish_using_style();
    Ok(key)
}

pub(crate) fn multisig_core_generate(
    theme: &dyn Theme,
    term: &Term,
    secp: &mut Secp256k1<All>,
    mut rng: &mut impl CryptoRng,
    args: MultisigCoreGenerateArgs,
) -> anyhow::Result<()> {
    warn_difficulty_level(args.difficulty);
    let output_file_path_encrypted = &args.output_file_path_encrypted;
    ensure_outside_picked_keyfiles(output_file_path_encrypted)?;
    if let Some(path) = &args.output_file_path_json {
        ensure_outside_picked_keyfiles(path)?;
    }
    args.inputs.validate(&args.configuration)?;
    // Refuse bad keys before asking for a password and deriving a key from it, which is slow
    MultiSigWalletDescriptionV0::generate_from_dpks(
        args.inputs.clone(),
        args.configuration,
        args.network,
        args.script_type,
    )?
    .ensure_derivable(secp)?;
    log::info!("Will generate a multisig wallet saving to {output_file_path_encrypted:?}");
    let password = new_wallet_password(theme, term, None::<InternetCheckerImpl>, args.password)?;
    let salt = get_random_salt(&mut rng)?;
    let key = ui_derive_key(&password, args.keyfiles, &salt, args.difficulty)?;
    let nonce = get_random_nonce(&mut rng)?;
    let header_nonce = get_random_nonce(&mut rng)?;
    let header_key = Secret::from(Box::new(get_random_key(&mut rng)?));
    let padder = get_padder(&mut rng, &args.padding_params)?;
    let encrypted_wallet = generate_encrypted_encoded_multisig_wallet(
        args.configuration,
        args.inputs,
        &key,
        header_key,
        salt,
        nonce,
        header_nonce,
        padder,
        args.script_type,
        args.network,
        args.encrypted_wallet_version,
        secp,
    )?;
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    secp.seeded_randomize(&seed);
    let secp = &*secp;
    let wallet_description = save_checked(&encrypted_wallet, output_file_path_encrypted, || {
        let read_encrypted_wallet = read_decode_wallet(output_file_path_encrypted)?;
        let key = match args.output_file_path_json {
            Some(_) => derive_again(
                &password,
                args.keyfiles,
                &read_encrypted_wallet.salt,
                args.difficulty,
            )?,
            None => key,
        };
        let read_json_wallet_description = read_encrypted_wallet
            .decrypt_multisig(&key, secp)
            .context(CONTEXT_CORRUPTION_WARNING)?;
        let json = read_json_wallet_description.expose_secret();
        let read_wallet_description = MultiSigWalletDescriptionV0::generate_from_ddpks(
            vec![],
            json.receiving_output_descriptor()?,
            json.change_output_descriptor()?,
            json.configuration()?,
            json.network()?,
            json.script_type()?,
        )
        .context("failure parsing generated wallet")?;
        // Sanity check
        MultisigJsonWalletDescriptionV0::validate_same(
            &read_json_wallet_description,
            &read_wallet_description,
            secp,
        )?
        .context("failure checking generated wallet")?;
        Ok(read_wallet_description)
    })?;
    if let Some(ref output_file_path_json) = args.output_file_path_json {
        let address_params = AddressGenerationParams {
            first_index: 0,
            quantity: args.addresses_quantity,
        };
        export_multisig_public_infos(
            secp,
            &wallet_description,
            output_file_path_json,
            &address_params,
        )?;
    }
    inform_custom_generate_params(args.keyfiles, args.difficulty, false);
    log::info!("Finished successfully!");
    if args.output_file_path_json.is_none() {
        log::info!(
            "Now run again with the other commands to retrieve the receiving addresses and/or public keys"
        );
    }
    Ok(())
}

fn ask_non_duress_params(
    theme: &dyn Theme,
    term: &Term,
    args: DuressInputArgs,
) -> anyhow::Result<Option<DuressPublicInfoParams>> {
    let duress_params = match calculate_non_duress_output(
        args.enable_duress_wallet,
        &args.non_duress_output_file_json,
        &args.public_json_file_path,
    )? {
        Some(non_duress_public_info_json_output) => {
            let non_duress_password = ask_non_duress_password(theme, term)?;
            warn_outside_ascii(&non_duress_password);
            Some(DuressPublicInfoParams {
                non_duress_password,
                non_duress_public_info_json_output,
            })
        }
        None => None,
    };
    Ok(duress_params)
}

/// The password to encrypt a new wallet with: the given one, or else one that's asked for.
///
/// Only for new wallets. Those already encrypted with an empty password must still open.
pub(crate) fn new_wallet_password(
    theme: &dyn Theme,
    term: &Term,
    ic: Option<impl InternetChecker>,
    given: Option<Arc<SecretString>>,
) -> anyhow::Result<Arc<SecretString>> {
    let Some(password) = given else {
        let password = generate_ask_password(theme, term, ic)?;
        warn_outside_ascii(&password);
        return Ok(password);
    };
    let exposed = password.expose_secret();
    ensure!(
        !exposed.is_empty(),
        "Refusing to encrypt a new wallet with an empty password. Check --password and the {PASSWORD_ENV} environment variable"
    );
    if std::env::var(PASSWORD_ENV).is_ok_and(|env| env == exposed) {
        log::warn!(
            "The new wallet will be encrypted with the password in the {PASSWORD_ENV} environment variable"
        );
    }
    let score = zxcvbn::zxcvbn(exposed, &[]).score();
    if score < zxcvbn::Score::Three {
        log::warn!("This password is very weak (score of {score}, from 0 to 4)");
    }
    warn_outside_ascii(&password);
    Ok(password)
}

/// The key comes from the bytes of the password, and the same text can have different ones on
/// another system. Changing that now would lock out those who already have such a password.
pub(crate) fn warn_outside_ascii(new_password: &SecretString) {
    if !new_password.expose_secret().is_ascii() {
        log::warn!(
            "This password has characters outside ASCII, like accented letters. Another keyboard or system may type them differently, and then the password won't work"
        );
    }
}

fn generate_ask_password(
    theme: &dyn Theme,
    term: &Term,
    ic: Option<impl InternetChecker>,
) -> anyhow::Result<Arc<SecretString>> {
    ic.map(|mut i| i.check()).transpose()?;
    log::info!("Enter a new password to encrypt the wallet:");
    loop {
        let password = Arc::new(ask_password(theme, term)?);
        let password_strength = zxcvbn::zxcvbn(password.expose_secret(), &[]);
        if password_strength.score() < zxcvbn::Score::Three {
            if let Some(feedback) = password_strength.feedback() {
                for suggestion in feedback.suggestions() {
                    log::info!("Suggestion: {suggestion}");
                }
            }
            if dialoguer::Confirm::with_theme(theme)
                .with_prompt(format!(
                    "This password is very weak (score of {}, from 0 to 4), continue?",
                    password_strength.score()
                ))
                .interact_on(term)?
            {
                return Ok(password);
            }
        } else {
            return Ok(password);
        }
    }
}
