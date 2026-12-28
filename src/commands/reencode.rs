use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    PaddingParams,
    anyhow::{self, Context, bail, ensure},
    bitcoin::{
        Network,
        secp256k1::{All, Secp256k1},
    },
    generate_encrypted_encoded_singlesig_wallet, get_padder,
    key_derivation::KeyDerivationDifficulty,
    log, parse_keyfiles_paths,
    rand_core::CryptoRng,
    secrecy::{ExposeSecret, SecretBox, SecretString},
    utils::create_file,
    wallet_description::{
        MultiSigWalletDescriptionV0, MultisigJsonWalletDescriptionV0, SingleSigWalletDescriptionV0,
        SinglesigJsonWalletDescriptionV0, read_decode_wallet,
    },
};
use frozenkrill_core::{key_derivation::default_derive_key, random_generation_utils::*};

use crate::{
    InternetChecker, MultisigOpenArgs, MultisigReencodeArgs, SinglesigOpenArgs,
    SinglesigReencodeArgs, WalletFileType,
    commands::{
        common::CONTEXT_CORRUPTION_WARNING,
        generate::{core::new_wallet_password, inform_custom_generate_params},
    },
    get_derivation_key_spinner, handle_output_path_outside, ui_derive_key, warn_difficulty_level,
};

use super::common::from_input_to_reencoded;

type Secret<T> = SecretBox<T>;

/// Reencoding keeps the wallet's network, script type and addresses
fn reencode_network(requested: Option<Network>, wallet: Network) -> anyhow::Result<Network> {
    match requested {
        Some(Network::Testnet) if wallet != Network::Testnet => bail!(
            "The wallet is on {wallet}, not testnet. Reencoding keeps the wallet's network, so drop --use-testnet"
        ),
        Some(requested) if requested != wallet => bail!(
            "The wallet is on {wallet}, not {requested}. Reencoding keeps the wallet's network"
        ),
        _ => Ok(wallet),
    }
}

pub(crate) fn singlesig_reencode_parse_args(
    open_args: &SinglesigOpenArgs,
    args: &SinglesigReencodeArgs,
) -> anyhow::Result<SinglesigCoreReencodeArgs> {
    let output_file_path = match &args.wallet_output_file {
        Some(p) => p.into(),
        None => from_input_to_reencoded(Path::new(&open_args.common.wallet_input_file))?,
    };
    // The original has to open afterwards, too
    let all_keyfiles = [&open_args.common.keyfile[..], &args.common.keyfile].concat();
    let output_file_path =
        handle_output_path_outside(&all_keyfiles, &output_file_path)?.into_owned();
    let keyfiles = parse_keyfiles_paths(&args.common.keyfile)?;
    let network = args.common.use_testnet.then_some(Network::Testnet);
    let password = args
        .common
        .password
        .clone()
        .map(|s| SecretString::new(s.into()))
        .map(Arc::new);
    Ok(SinglesigCoreReencodeArgs {
        password,
        output_file_path,
        keyfiles,
        network,
        difficulty: args.common.difficulty,
        padding_params: PaddingParams::new(
            args.common.disable_all_padding,
            Some(args.common.min_additional_padding_bytes),
            Some(args.common.max_additional_padding_bytes),
        )?,
        wallet_file_type: args.common.wallet_file_type,
    })
}

pub(crate) struct SinglesigCoreReencodeArgs {
    pub(crate) password: Option<Arc<SecretString>>,
    pub(crate) output_file_path: PathBuf,
    pub(crate) keyfiles: Vec<PathBuf>,
    /// The network asked for, refused if it isn't the wallet's
    pub(crate) network: Option<Network>,
    pub(crate) difficulty: KeyDerivationDifficulty,
    pub(crate) padding_params: PaddingParams,
    pub(crate) wallet_file_type: WalletFileType,
}

pub(crate) fn singlesig_core_reencode(
    theme: &dyn Theme,
    term: &Term,
    secp: &mut Secp256k1<All>,
    mut rng: &mut impl CryptoRng,
    ic: impl InternetChecker,
    wallet: &SingleSigWalletDescriptionV0,
    args: SinglesigCoreReencodeArgs,
) -> anyhow::Result<()> {
    let network = reencode_network(args.network, wallet.network)?;
    let encrypted_wallet_version = args
        .wallet_file_type
        .to_encrypted_wallet_version(network, wallet.script_type)?;
    warn_difficulty_level(&args.difficulty);
    let output_file_path = &args.output_file_path;
    log::info!("Will generate a new wallet saving to {output_file_path:?}");
    let password = new_wallet_password(theme, term, Some(ic), args.password)?;
    let salt = get_random_salt(&mut rng)?;
    let key = ui_derive_key(&password, &args.keyfiles, &salt, &args.difficulty)?;
    let nonce = get_random_nonce(&mut rng)?;
    let header_nonce = get_random_nonce(&mut rng)?;
    let header_key = Secret::from(Box::new(get_random_key(&mut rng)?));
    let padder = get_padder(&mut rng, &args.padding_params)?;
    let mnemonic = Arc::clone(&wallet.mnemonic);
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
        wallet.script_type,
        network,
        encrypted_wallet_version,
        secp,
    )?;
    // Write file
    create_file(&encrypted_wallet, output_file_path)
        .with_context(|| format!("failure saving encrypted wallet to {output_file_path:?}"))?;
    log::info!("Wallet saved to {output_file_path:?}");
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    secp.seeded_randomize(&seed);
    let encrypted_wallet = read_decode_wallet(output_file_path)?;
    log::info!("Will derive the key again to double check against bit flips...");
    let pb = get_derivation_key_spinner();
    let key = default_derive_key(
        &password,
        &args.keyfiles,
        &encrypted_wallet.salt,
        &args.difficulty,
    )
    .context("failure trying to derive the same key again")?;
    pb.finish_using_style();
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
    SinglesigJsonWalletDescriptionV0::validate_same(&read_json_wallet_description, wallet, secp)?
        .context("the reencoded wallet differs from the original")?;
    inform_custom_generate_params(&args.keyfiles, &args.difficulty, false);
    log::info!("Finished successfully!");
    Ok(())
}

pub(crate) struct MultisigCoreReencodeArgs {
    pub(crate) password: Option<Arc<SecretString>>,
    pub(crate) output_file_path: PathBuf,
    pub(crate) keyfiles: Vec<PathBuf>,
    /// The network asked for, refused if it isn't the wallet's
    pub(crate) network: Option<Network>,
    pub(crate) difficulty: KeyDerivationDifficulty,
    pub(crate) padding_params: PaddingParams,
    pub(crate) wallet_file_type: WalletFileType,
}

pub(crate) fn multisig_reencode_parse_args(
    open_args: &MultisigOpenArgs,
    args: &MultisigReencodeArgs,
) -> anyhow::Result<MultisigCoreReencodeArgs> {
    let output_file_path = match &args.wallet_output_file {
        Some(p) => p.into(),
        None => from_input_to_reencoded(Path::new(&open_args.common.wallet_input_file))?,
    };
    // The original has to open afterwards, too
    let all_keyfiles = [&open_args.common.keyfile[..], &args.common.keyfile].concat();
    let output_file_path =
        handle_output_path_outside(&all_keyfiles, &output_file_path)?.into_owned();
    let keyfiles = parse_keyfiles_paths(&args.common.keyfile)?;
    let network = args.common.use_testnet.then_some(Network::Testnet);
    let password = args
        .common
        .password
        .clone()
        .map(|s| SecretString::new(s.into()))
        .map(Arc::new);
    Ok(MultisigCoreReencodeArgs {
        password,
        output_file_path,
        keyfiles,
        network,
        difficulty: args.common.difficulty,
        padding_params: PaddingParams::new(
            args.common.disable_all_padding,
            Some(args.common.min_additional_padding_bytes),
            Some(args.common.max_additional_padding_bytes),
        )?,
        wallet_file_type: args.common.wallet_file_type,
    })
}

pub(crate) fn multisig_core_reencode(
    theme: &dyn Theme,
    term: &Term,
    secp: &mut Secp256k1<All>,
    mut rng: &mut impl CryptoRng,
    ic: impl InternetChecker,
    wallet: &MultiSigWalletDescriptionV0,
    args: MultisigCoreReencodeArgs,
) -> anyhow::Result<()> {
    let network = reencode_network(args.network, wallet.network)?;
    let encrypted_wallet_version = args
        .wallet_file_type
        .to_encrypted_wallet_version(network, wallet.script_type)?;
    warn_difficulty_level(&args.difficulty);
    let output_file_path_encrypted = &args.output_file_path;
    log::info!("Will generate a multisig wallet saving to {output_file_path_encrypted:?}");
    let password = new_wallet_password(theme, term, Some(ic), args.password)?;
    let salt = get_random_salt(&mut rng)?;
    let key = ui_derive_key(&password, &args.keyfiles, &salt, &args.difficulty)?;
    let nonce = get_random_nonce(&mut rng)?;
    let header_nonce = get_random_nonce(&mut rng)?;
    let header_key = Secret::from(Box::new(get_random_key(&mut rng)?));
    let padder = get_padder(&mut rng, &args.padding_params)?;
    let copy = MultiSigWalletDescriptionV0::reopen_from_dpks(
        wallet.inputs.clone(),
        wallet.configuration,
        network,
        wallet.script_type,
    )?;
    let encrypted_wallet = frozenkrill_core::encrypt_encode_multisig_wallet(
        copy,
        &key,
        header_key,
        salt,
        nonce,
        header_nonce,
        padder,
        encrypted_wallet_version,
        secp,
    )?;

    // Write file
    create_file(&encrypted_wallet, output_file_path_encrypted).with_context(|| {
        format!("failure saving encrypted wallet to {output_file_path_encrypted:?}")
    })?;
    log::info!("Wallet saved to {output_file_path_encrypted:?}");
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    secp.seeded_randomize(&seed);

    let read_encrypted_wallet = read_decode_wallet(output_file_path_encrypted)?;
    log::info!("Will derive the key again to double check against bit flips...");
    let pb = get_derivation_key_spinner();
    let key = default_derive_key(
        &password,
        &args.keyfiles,
        &read_encrypted_wallet.salt,
        &args.difficulty,
    )
    .context("failure trying to derive the same key again")?;
    pb.finish_using_style();
    let read_json_wallet_description = read_encrypted_wallet
        .decrypt_multisig(&key, secp)
        .context(CONTEXT_CORRUPTION_WARNING)?;
    let read_wallet_description = MultiSigWalletDescriptionV0::reopen_from_ddpks(
        vec![],
        read_json_wallet_description
            .expose_secret()
            .receiving_output_descriptor()?,
        read_json_wallet_description
            .expose_secret()
            .change_output_descriptor()?,
        read_json_wallet_description
            .expose_secret()
            .configuration()?,
        read_json_wallet_description.expose_secret().network()?,
        read_json_wallet_description.expose_secret().script_type()?,
    )
    .context("failure parsing generated wallet")?;
    // Sanity check
    MultisigJsonWalletDescriptionV0::validate_same(
        &read_json_wallet_description,
        &read_wallet_description,
        secp,
    )?
    .context("failure checking generated wallet")?;
    ensure_same_multisig(wallet, &read_wallet_description, secp)
        .context("the reencoded wallet differs from the original")?;
    inform_custom_generate_params(&args.keyfiles, &args.difficulty, false);
    log::info!("Finished successfully!");
    Ok(())
}

/// Whether two multisig wallets have the same keys, rules and addresses. The order of the keys in
/// the descriptors doesn't matter: they are sorted for each address, and reencoding sorts them.
fn ensure_same_multisig(
    original: &MultiSigWalletDescriptionV0,
    reencoded: &MultiSigWalletDescriptionV0,
    secp: &Secp256k1<All>,
) -> anyhow::Result<()> {
    ensure!(
        original.network == reencoded.network,
        "Networks don't match"
    );
    ensure!(
        original.script_type == reencoded.script_type,
        "Script types don't match"
    );
    ensure!(
        original.configuration == reencoded.configuration,
        "Configurations don't match"
    );
    ensure!(
        original.inputs.receiving_descriptors == reencoded.inputs.receiving_descriptors
            && original.inputs.change_descriptors == reencoded.inputs.change_descriptors,
        "Public keys don't match"
    );
    ensure!(
        original.first_receiving_address(secp)?.address
            == reencoded.first_receiving_address(secp)?.address,
        "First addresses don't match"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use frozenkrill_core::{
        output_descriptor::OutputDescriptor,
        rand,
        wallet_description::{MultisigType, ScriptType},
    };

    use super::*;

    #[test]
    fn reencoded_multisig_is_compared_with_the_original() -> anyhow::Result<()> {
        const KEYS: [&str; 2] = [
            "[7f4d5c70/48'/1'/0'/2']tpubDFHGoJYXaCkKaEDP9Tt5mQA9uCuXdLeXqbJGagwKsffJJbfMGoBfzgrJtAu4oWLsxJFSytQhzpBE74jQ77eJZPwtags3yEqZ7DEp7VGfSvz",
            "[98d0d15a/48'/1'/0'/2']tpubDF83NP8zFt9V85eg5zWKNHu5R17i6kAwEocvLcEGFctCB1VJrqupjvGDwepLTDVNTDZkPjzwTNgvVijmvKhsDreMjGLbAadaUCaDoXDoMeB",
        ];
        let secp = get_secp(&mut rand::rng());
        const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
        let wallet = |script_type, required, [a, b]: [&str; 2], change, network| {
            let descriptor = |branch| {
                let keys = format!("({required},{a}/{branch}/*,{b}/{branch}/*)");
                OutputDescriptor::from_str(&match script_type {
                    ScriptType::SegwitNative => format!("wsh(sortedmulti{keys})"),
                    ScriptType::Taproot => format!("tr({NUMS},sortedmulti_a{keys})"),
                    ScriptType::TaprootMusig2 if required == 2 => {
                        format!("tr(musig({a},{b})/{branch}/*)")
                    }
                    ScriptType::TaprootMusig2 => {
                        format!("tr(musig({a},{b})/{branch}/*,sortedmulti_a{keys})")
                    }
                })
            };
            MultiSigWalletDescriptionV0::generate_from_ddpks(
                vec![],
                descriptor(0)?,
                descriptor(change)?,
                MultisigType::new(required, 2)?,
                network,
                script_type,
            )
        };
        let [a, b] = KEYS;
        for (this, other) in [
            (ScriptType::SegwitNative, ScriptType::Taproot),
            (ScriptType::Taproot, ScriptType::SegwitNative),
        ] {
            let original = wallet(this, 1, [a, b], 1, Network::Testnet)?;
            let same = |other| ensure_same_multisig(&original, &other, &secp).is_ok();
            assert!(same(wallet(this, 1, [b, a], 1, Network::Testnet)?));
            assert!(!same(wallet(other, 1, [a, b], 1, Network::Testnet)?));
            assert!(!same(wallet(this, 2, [a, b], 1, Network::Testnet)?));
            assert!(!same(wallet(this, 1, [a, b], 2, Network::Testnet)?));
            assert!(!same(wallet(this, 1, [a, b], 1, Network::Signet)?));
        }
        let musig = ScriptType::TaprootMusig2;
        let original = wallet(musig, 2, [a, b], 1, Network::Testnet)?;
        let same = |other| ensure_same_multisig(&original, &other, &secp).is_ok();
        assert!(same(wallet(musig, 2, [b, a], 1, Network::Testnet)?));
        assert!(!same(wallet(musig, 2, [a, b], 1, Network::Signet)?));
        let hybrid = wallet(musig, 1, [a, b], 1, Network::Testnet)?;
        let reordered = wallet(musig, 1, [b, a], 1, Network::Testnet)?;
        assert!(ensure_same_multisig(&hybrid, &reordered, &secp).is_ok());
        assert!(ensure_same_multisig(&hybrid, &original, &secp).is_err());
        assert!(!same(hybrid));
        assert!(!same(wallet(
            ScriptType::Taproot,
            2,
            [a, b],
            1,
            Network::Testnet
        )?));
        Ok(())
    }

    #[test]
    fn test_reencode_keeps_network() {
        use Network::{Bitcoin, Testnet};
        assert_eq!(reencode_network(None, Testnet).unwrap(), Testnet);
        assert_eq!(reencode_network(Some(Testnet), Testnet).unwrap(), Testnet);
        let testnet_err = reencode_network(Some(Testnet), Bitcoin)
            .unwrap_err()
            .to_string();
        assert!(testnet_err.contains("drop --use-testnet"), "{testnet_err}");
        let mainnet_err = reencode_network(Some(Bitcoin), Testnet)
            .unwrap_err()
            .to_string();
        assert!(
            mainnet_err.contains("Reencoding keeps the wallet's network"),
            "{mainnet_err}"
        );
        assert!(!mainnet_err.contains("--use-testnet"), "{mainnet_err}");
    }
}
