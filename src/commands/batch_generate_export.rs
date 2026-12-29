use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    hash::{Hash, Hasher},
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
    generate_encrypted_encoded_singlesig_wallet, get_padder, itertools,
    key_derivation::{KeyDerivationDifficulty, default_derive_key},
    log,
    rand_core::CryptoRng,
    random_generation_utils::get_random_key,
    secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString},
    utils::{create_file, create_private_file},
    wallet_description::{
        EncryptedWalletVersion, KEY_SIZE, NONCE_SIZE, SALT_SIZE, ScriptType,
        calculate_seed_entropy_bytes, fill_seed_entropy, generate_seeds_from_entropy,
    },
};

use path_absolutize::Absolutize;

use crate::commands::{
    common::singlesig::generate_singlesig_public_info,
    generate::core::{new_wallet_password, warn_outside_ascii},
};
use frozenkrill_core::wallet_description::{
    SinglesigJsonWalletDescriptionV0, WordCount, read_decode_wallet,
};

use crate::{
    ENGLISH, InternetChecker, SinglesigBatchGenerateExportArgs, ask_non_duress_password,
    commands::common::{
        CONTEXT_CORRUPTION_WARNING, double_check_non_duress_password, ensure_same_bytes,
        from_public_info_json_path_to_non_duress, from_wallet_to_public_info_json_path,
        generate_name, remove_unchecked,
    },
    progress_bar::get_prefixed_progress_bar,
    warn_difficulty_level,
};

use super::generate::{expand_keyfiles, generate_check_keyfiles, inform_custom_generate_params};

type Secret<T> = SecretBox<T>;

/// A boxed secret, wiped on drop, that a `HashSet` can deduplicate
struct UniqueSecret<const N: usize>(Secret<[u8; N]>);

impl<const N: usize> PartialEq for UniqueSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.0.expose_secret() == other.0.expose_secret()
    }
}

impl<const N: usize> Eq for UniqueSecret<N> {}

impl<const N: usize> Hash for UniqueSecret<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.expose_secret().hash(state)
    }
}

pub(super) struct CoreBatchGenerateExportArgs<'a> {
    pub(super) password: Option<Arc<SecretString>>,
    /// As given, with directories not expanded
    pub(super) keyfiles: &'a [String],
    pub(super) word_count: WordCount,
    pub(super) network: Network,
    pub(super) script_type: ScriptType,
    pub(super) wallets_quantity: usize,
    pub(super) output_prefix: &'a str,
    pub(super) enable_duress_wallet: bool,
    pub(super) difficulty: &'a KeyDerivationDifficulty,
    pub(super) disable_public_info_export: bool,
    pub(super) addresses_quantity: u32,
    pub(super) padding_params: PaddingParams,
    pub(super) encrypted_wallet_version: EncryptedWalletVersion,
}

pub(super) fn core_batch_generate_export(
    theme: &dyn Theme,
    term: &Term,
    secp: &mut Secp256k1<All>,
    rng: &mut impl CryptoRng,
    ic: impl InternetChecker,
    args: CoreBatchGenerateExportArgs,
) -> anyhow::Result<()> {
    args.script_type.ensure_singlesig()?;
    if args.enable_duress_wallet && args.disable_public_info_export {
        bail!("--enable-duress-wallet is incompatible with --disable-public-info-export")
    }
    ensure!(args.wallets_quantity > 0, "There is no wallet to generate");
    warn_difficulty_level(args.difficulty);
    let output_prefix = args.output_prefix;
    let wallets_quantity = args.wallets_quantity;
    let nonces_quantity = wallets_quantity
        .checked_mul(2)
        .context("Too many wallets requested")?;
    let difficulty = args.difficulty;
    let mut name_salt = [0u8; KEY_SIZE];
    rng.fill_bytes(&mut name_salt);
    let trimmed = output_prefix.trim();
    // The name of a directory can start or end with a space
    let dir = [output_prefix, trimmed]
        .into_iter()
        .find(|dir| Path::new(dir).is_dir());
    let (output_dir, output_prefix) = match (dir, trimmed) {
        (Some(dir), _) => (Path::new(dir), "".into()),
        (None, "") => (Path::new(""), "".into()),
        (None, prefix) => (Path::new(""), format!("{prefix}_")),
    };
    use frozenkrill_core::rayon::prelude::*;
    let pb = Arc::new(get_prefixed_progress_bar(
        wallets_quantity,
        "Output paths",
        "Generating...",
    ));
    let mut output_paths = Vec::new();
    output_paths
        .try_reserve_exact(wallets_quantity)
        .context("Too many output paths requested")?;
    (0..wallets_quantity)
        .into_par_iter()
        .map(|i| generate_name(&output_prefix, &name_salt, i, ""))
        .map(|name| {
            pb.inc(1);
            output_dir.join(name)
        })
        .collect_into_vec(&mut output_paths);
    pb.finish_using_style();
    // All of them go to the same directory
    let first_output: Vec<_> = output_paths.iter().take(1).map(PathBuf::as_path).collect();
    let keyfiles = &expand_keyfiles(args.keyfiles, &first_output)?;
    // pb.finish_and_clear(); // May overlap with the password prompt below if we don't clear
    if let Some(path) = output_paths.first() {
        let _ = OpenOptions::new().read(false).write(true).create_new(true).open(path).with_context(|| anyhow::anyhow!("failure creating test file {path:?}, check if all directories exist and the permissions are ok"))?;
        fs::remove_file(path)
            .with_context(|| anyhow::anyhow!("failure deleting test file {path:?}"))?;
    }
    let password = new_wallet_password(theme, term, Some(ic), args.password.clone())?;

    let non_duress_password = if args.enable_duress_wallet {
        let password = ask_non_duress_password(theme, term)?;
        warn_outside_ascii(&password);
        Some(password)
    } else {
        None
    };
    let pb = get_prefixed_progress_bar(wallets_quantity, "Nonces", "Generating...");
    let mut nonces = HashSet::new();
    nonces
        .try_reserve(nonces_quantity)
        .context("Too many nonces requested")?;
    while nonces.len() < nonces_quantity {
        let mut nonce = [0u8; NONCE_SIZE];
        rng.fill_bytes(&mut nonce);
        nonces.insert(nonce);
        pb.set_position(nonces.len().try_into()?);
    }
    let nonces: Vec<(_, _)> = itertools::Itertools::tuples(nonces.into_iter()).collect();
    pb.finish_using_style();
    let pb = get_prefixed_progress_bar(wallets_quantity, "Salts", "Generating...");
    let mut salts = HashSet::with_capacity(wallets_quantity);
    while salts.len() < wallets_quantity {
        let mut salt = [0u8; SALT_SIZE];
        rng.fill_bytes(&mut salt);
        salts.insert(salt);
        pb.set_position(salts.len().try_into()?);
    }
    let salts: Vec<_> = salts.into_iter().collect();
    pb.finish_using_style();
    let pb = get_prefixed_progress_bar(wallets_quantity, "Header keys", "Generating...");
    let mut header_keys = HashSet::with_capacity(wallets_quantity);
    while header_keys.len() < wallets_quantity {
        let header_key = get_random_key(rng);
        header_keys.insert(UniqueSecret(header_key));
        pb.set_position(header_keys.len().try_into()?);
    }
    let header_keys: Vec<_> = header_keys.into_iter().map(|k| k.0).collect();
    pb.finish_using_style();
    let pb = get_prefixed_progress_bar(wallets_quantity, "Paddings", "Generating...");
    let paddings = (0..wallets_quantity)
        .map(|_| {
            let padder = get_padder(rng, &args.padding_params);
            pb.inc(1);
            padder
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    pb.finish_using_style();
    let pb = get_prefixed_progress_bar(wallets_quantity, "Seeds", "Generating...");
    let entropy_bytes = calculate_seed_entropy_bytes(args.word_count);
    let mut seeds_entropy = HashSet::with_capacity(wallets_quantity);
    while seeds_entropy.len() < wallets_quantity {
        let mut entropy = Secret::from(Box::new([0; 32]));
        fill_seed_entropy(entropy_bytes, rng, entropy.expose_secret_mut())?;
        seeds_entropy.insert(UniqueSecret(entropy));
        pb.set_position(seeds_entropy.len().try_into()?);
    }
    let seeds = seeds_entropy
        .par_iter()
        .map(|entropy| {
            generate_seeds_from_entropy(entropy_bytes, entropy.0.expose_secret(), ENGLISH)
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .context("failure generating seeds from entropy")?;
    pb.finish_using_style();
    let pb = Arc::new(get_prefixed_progress_bar(
        wallets_quantity,
        "Derived keys",
        "Generating...",
    ));
    let derived_keys = par_map_bounded(difficulty.max_parallel_derivations(), &salts, |salt| {
        let key = default_derive_key(&password, keyfiles, salt, difficulty);
        pb.inc(1);
        key
    })?;
    pb.finish_using_style();
    let pb = Arc::new(get_prefixed_progress_bar(
        wallets_quantity,
        "Wallet files",
        "Encrypting...",
    ));
    let seed_password = &None; // Not supported under batch mode
    let encrypted_wallets: anyhow::Result<Vec<_>> = seeds
        .into_par_iter()
        .zip(header_keys)
        .zip(paddings)
        .zip(salts)
        .zip(nonces)
        .zip(derived_keys)
        .map(
            |(((((mnemonic, header_key), padding), salt), (nonce, header_nonce)), key)| {
                let encrypted_wallet = generate_encrypted_encoded_singlesig_wallet(
                    &key,
                    header_key,
                    Arc::new(mnemonic),
                    seed_password,
                    salt,
                    nonce,
                    header_nonce,
                    padding,
                    args.script_type,
                    args.network,
                    args.encrypted_wallet_version,
                    secp,
                );
                pb.inc(1);
                encrypted_wallet
            },
        )
        .collect();
    let encrypted_wallets = encrypted_wallets?;
    pb.finish_using_style();
    let pb = Arc::new(get_prefixed_progress_bar(
        wallets_quantity,
        "Wallet files",
        "Saving...",
    ));
    for (i, (encrypted_wallet, output_path)) in
        encrypted_wallets.iter().zip(&output_paths).enumerate()
    {
        create_private_file(encrypted_wallet, output_path)
            .with_context(|| format!("failure saving encrypted wallet {output_path:?}"))
            .inspect_err(|_| remove_unchecked(&output_paths[..i]))?;
    }
    pb.finish_using_style();
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    secp.seeded_randomize(&seed);
    let secp = &*secp;
    let read_again = || -> anyhow::Result<Vec<_>> {
        for (encrypted_wallet, output_path) in encrypted_wallets.iter().zip(&output_paths) {
            ensure_same_bytes(encrypted_wallet, output_path)?;
        }
        let pb = Arc::new(get_prefixed_progress_bar(
            wallets_quantity,
            "Wallet files",
            "Reading...",
        ));
        let read_wallets: anyhow::Result<Vec<_>> =
            output_paths.iter().map(|o| read_decode_wallet(o)).collect();
        let read_wallets = read_wallets?;
        pb.finish_using_style();
        let pb = Arc::new(get_prefixed_progress_bar(
            wallets_quantity,
            "Derived keys",
            "Double-checking...",
        ));
        let derived_keys =
            par_map_bounded(difficulty.max_parallel_derivations(), &read_wallets, |w| {
                let key = default_derive_key(&password, keyfiles, &w.salt, difficulty);
                pb.inc(1);
                key
            })?;
        pb.finish_using_style();
        let pb = Arc::new(get_prefixed_progress_bar(
            wallets_quantity,
            "Wallet files",
            "Decrypting...",
        ));
        let decrypted_json_read_wallets = read_wallets
            .par_iter()
            .zip(derived_keys)
            .map(|(w, k)| {
                let decrypted_json = w
                    .decrypt_singlesig(&k, seed_password, secp)
                    .context(CONTEXT_CORRUPTION_WARNING);
                pb.inc(1);
                decrypted_json
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        pb.finish_using_style();
        let pb = Arc::new(get_prefixed_progress_bar(
            wallets_quantity,
            "Wallet files",
            "Checking...",
        ));
        let decrypted_read_wallets: anyhow::Result<Vec<_>> = decrypted_json_read_wallets
            .par_iter()
            .map(|w| {
                let decrypted = w.expose_secret().to(seed_password, secp);
                if let Ok(d) = &decrypted {
                    // Sanity check
                    SinglesigJsonWalletDescriptionV0::validate_same(w, d, secp)?
                        .context("failure checking generated wallet")?;
                }
                pb.inc(1);
                decrypted
            })
            .collect();
        let decrypted_read_wallets = decrypted_read_wallets?;
        pb.finish_using_style();
        Ok(decrypted_read_wallets)
    };
    let decrypted_read_wallets = read_again().inspect_err(|_| remove_unchecked(&output_paths))?;
    // They are good wallets, even if the public info can't be saved
    for path in &output_paths {
        log::info!("Saved {:?}", path.absolutize()?);
    }
    let mut public_paths = Vec::new();
    if !args.disable_public_info_export {
        let pb = Arc::new(get_prefixed_progress_bar(
            wallets_quantity,
            "Public info",
            "Generating...",
        ));
        let public_infos = decrypted_read_wallets
            .par_iter()
            .map(|w| generate_singlesig_public_info(secp, w, 0, args.addresses_quantity))
            .collect::<anyhow::Result<Vec<_>>>()?;
        pb.finish_using_style();
        let non_duress_public_infos = if let Some(non_duress_password) = &non_duress_password {
            double_check_non_duress_password(theme, term, non_duress_password)?;
            let pb = Arc::new(get_prefixed_progress_bar(
                wallets_quantity,
                "Non Duress",
                "Preparing...",
            ));
            let non_duress_wallets = decrypted_read_wallets
                .par_iter()
                .map(|w| w.change_seed_password(&Some(Arc::clone(non_duress_password)), secp))
                .collect::<anyhow::Result<Vec<_>>>()?;
            pb.finish_using_style();
            let pb = Arc::new(get_prefixed_progress_bar(
                wallets_quantity,
                "Non Duress",
                "Generating...",
            ));
            let public_infos = non_duress_wallets
                .par_iter()
                .map(|w| generate_singlesig_public_info(secp, w, 0, args.addresses_quantity))
                .collect::<anyhow::Result<Vec<_>>>()?;
            pb.finish_using_style();
            Some(public_infos)
        } else {
            None
        };
        let pb = Arc::new(get_prefixed_progress_bar(
            wallets_quantity,
            "Public info",
            "Saving...",
        ));
        for (public_info, output_path) in public_infos.into_iter().zip(&output_paths) {
            let output_path = from_wallet_to_public_info_json_path(output_path)?;
            create_file(&public_info, &output_path)?;
            public_paths.push(output_path);
        }
        pb.finish_using_style();
        if let Some(non_duress_public_infos) = non_duress_public_infos {
            let pb = Arc::new(get_prefixed_progress_bar(
                wallets_quantity,
                "Non Duress",
                "Saving...",
            ));
            for (public_info, output_path) in non_duress_public_infos.into_iter().zip(&output_paths)
            {
                let output_path = from_public_info_json_path_to_non_duress(
                    &from_wallet_to_public_info_json_path(output_path)?,
                )?;
                create_private_file(&public_info, &output_path)?;
                public_paths.push(output_path);
            }
            pb.finish_using_style();
        }
        log::info!(
            "Note: public information (containing xpub, receiving addresses and other params) have a .json extension. The encrypted wallets have no extension"
        );
    }
    for path in public_paths {
        log::info!("Saved {:?}", path.absolutize()?);
    }
    inform_custom_generate_params(keyfiles, difficulty, args.enable_duress_wallet);
    log::info!("Finished successfully!");
    Ok(())
}

/// Like `par_iter().map(f).collect()`, in order, but on its own pool of `threads` threads so
/// memory-hungry work doesn't run once per core
fn par_map_bounded<T: Sync, R: Send>(
    threads: usize,
    items: &[T],
    f: impl Fn(&T) -> anyhow::Result<R> + Sync + Send,
) -> anyhow::Result<Vec<R>> {
    use frozenkrill_core::rayon::{ThreadPoolBuilder, prelude::*};
    let pool = ThreadPoolBuilder::new().num_threads(threads).build()?;
    pool.install(|| items.par_iter().map(f).collect())
}

pub(crate) fn batch_generate_export(
    theme: &dyn Theme,
    term: &Term,
    secp: &mut Secp256k1<All>,
    rng: &mut impl CryptoRng,
    ic: impl InternetChecker,
    args: &SinglesigBatchGenerateExportArgs,
) -> anyhow::Result<()> {
    args.script_type.ensure_singlesig()?;
    let keyfiles = generate_check_keyfiles(theme, term, &args.common.keyfile)?;
    let word_count = if args.use_12_words {
        WordCount::W12
    } else {
        WordCount::W24
    };
    let network = if args.common.use_testnet {
        Network::Testnet
    } else {
        Network::Bitcoin
    };
    let script_type = args.script_type;
    let password = args
        .common
        .password
        .clone()
        .map(|s| SecretString::new(s.into()))
        .map(Arc::new);
    let args = CoreBatchGenerateExportArgs {
        password,
        keyfiles: &keyfiles,
        word_count,
        network,
        script_type,
        wallets_quantity: args.wallets_quantity,
        output_prefix: &args.output_prefix,
        enable_duress_wallet: args.enable_duress_wallet,
        difficulty: &args.common.difficulty,
        disable_public_info_export: args.disable_public_info_export,
        addresses_quantity: args.common.addresses_quantity,
        padding_params: args.common.wallet_file_type.padding_params(
            args.common.disable_all_padding,
            args.common.min_additional_padding_bytes,
            args.common.max_additional_padding_bytes,
        )?,
        encrypted_wallet_version: args
            .common
            .wallet_file_type
            .to_encrypted_wallet_version(network, script_type)?,
    };
    core_batch_generate_export(theme, term, secp, rng, ic, args)
}

#[cfg(test)]
mod tests {
    use frozenkrill_core::key_derivation::DIFFICULTY_LEVELS;

    use super::*;

    #[test]
    fn test_par_map_bounded() -> anyhow::Result<()> {
        assert_eq!(
            DIFFICULTY_LEVELS.map(|d| d.max_parallel_derivations()),
            [2, 2, 1, 1]
        );
        let items = [4, 3, 2, 1];
        let output = par_map_bounded(2, &items, |i| {
            Ok((*i, frozenkrill_core::rayon::current_num_threads()))
        })?;
        assert_eq!(output, [(4, 2), (3, 2), (2, 2), (1, 2)]);
        Ok(())
    }
}
