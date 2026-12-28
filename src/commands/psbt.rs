use std::path::{Path, PathBuf};

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    anyhow::{self, bail, ensure},
    bitcoin::{
        Address, Network, Psbt,
        secp256k1::{All, Secp256k1},
    },
    itertools::Itertools,
    log::{self, debug},
    psbt::{
        SigningPsbt, SigningWallet,
        musig2::{SecondRound, SpendPath},
        validate_for_signing, verified_fee,
    },
    wallet_description::{MultiSigWalletDescriptionV0, PsbtWallet, ScriptType},
};

use crate::open_multisig_wallet_non_interactive;
use crate::open_singlesig_wallet_non_interactive;

use crate::{
    InternetChecker, MultisigOpenArgs, MultisigSignPsbtArgs, SignPsbtArgs, SinglesigOpenArgs,
    handle_input_path, handle_output_path_outside,
};

use super::common::{
    double_check_non_duress_password, from_input_to_round1_psbt, from_input_to_signed_psbt,
};

/// What the user reads before confirming: every output, then the fee.
fn review_lines(
    psbt: &Psbt,
    wallet: &impl PsbtWallet,
    network: Network,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<String>> {
    let fee = verified_fee(psbt)?;
    let change_indexes = wallet.find_change_indexes(psbt, secp)?;
    let mut lines = Vec::new();
    for (output_index, (output, change_index)) in psbt
        .unsigned_tx
        .output
        .iter()
        .zip(change_indexes)
        .enumerate()
    {
        let label = match change_index {
            Some(index) => format!("Change (index {index})"),
            None => "Output".to_string(),
        };
        let address = Address::from_script(output.script_pubkey.as_script(), network);
        let s = address
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|_| output.script_pubkey.as_script().to_string());
        let address_type = match address.as_ref().map(|a| a.address_type()) {
            Ok(Some(address_type)) => address_type.to_string(),
            other => {
                debug!("Got {other:?} while trying to figure address type");
                "unknown".to_string()
            }
        };
        lines.push(format!(
            "- {output_index}: {label} {s} ({address_type}): {:.8} BTC",
            output.value.to_btc()
        ));
    }
    lines.push(format!(
        "Fee: {:.8} BTC ({} sats)",
        fee.to_btc(),
        fee.to_sat()
    ));
    Ok(lines)
}

pub(super) fn ask_sign_non_duress(theme: &dyn Theme, term: &Term) -> anyhow::Result<bool> {
    let items = [
        "Sign using default duress (decoy) wallet",
        "Sign using non duress (real) wallet",
    ];
    let item = dialoguer::Select::with_theme(theme)
        .items(items)
        .default(1)
        .with_prompt("Pick an option")
        .interact_on(term)?;
    Ok(item == 1)
}

pub(super) fn sign_core(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    wallet: &impl SigningWallet,
    mut psbt: SigningPsbt,
    signed_psbt_output_file_path: &PathBuf,
    network: Network,
) -> anyhow::Result<()> {
    let signature_count = |psbt: &Psbt| {
        psbt.inputs
            .iter()
            .map(|i| {
                i.partial_sigs.len()
                    + usize::from(i.tap_key_sig.is_some())
                    + i.tap_script_sigs.len()
            })
            .sum::<usize>()
    };
    let partial_sigs_count_before = signature_count(psbt.as_psbt());
    if psbt.sign(wallet, secp)? == 0 {
        bail!(
            "This PSBT file has not input matching our fingerprints {}",
            wallet.get_pub_fingerprints().iter().join(" ")
        )
    }
    let partial_sigs_count_after = signature_count(psbt.as_psbt());
    if partial_sigs_count_before == partial_sigs_count_after {
        log::warn!("The PSBT file has been already signed!");
        if !dialoguer::Confirm::with_theme(theme)
            .with_prompt("Sign again?")
            .default(false)
            .interact_on(term)?
        {
            return Ok(());
        }
    }
    let new_sigs = partial_sigs_count_after - partial_sigs_count_before;

    for line in review_lines(psbt.as_psbt(), wallet, network, secp)? {
        eprintln!("{line}");
    }
    eprintln!("The signed PSBT will be saved in binary format.");
    if dialoguer::Confirm::with_theme(theme)
        .with_prompt("Sign the transaction with the above outputs?")
        .interact_on(term)?
    {
        psbt.save(signed_psbt_output_file_path)?;
        log::info!("Saved signed PSBT to {signed_psbt_output_file_path:?}");
        log::info!("Added {new_sigs} new signatures");
        Ok(())
    } else {
        Ok(())
    }
}

/// How a MuSig2 multisig is signed
#[derive(Clone, Copy)]
pub(super) enum Musig2Signing<'a> {
    /// All the signers are loaded
    OneRound,
    /// Has the path for the PSBT of the first round
    TwoRounds(&'a Path),
    /// By the script of a hybrid
    Script,
}

/// Signs for a MuSig2 multisig. Nothing is done with a private key before the user confirms
/// the PSBT.
pub(super) fn musig2_sign_core(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    wallet: &MultiSigWalletDescriptionV0,
    mut psbt: SigningPsbt,
    signing: Musig2Signing,
    signed_psbt_output_file_path: &Path,
) -> anyhow::Result<()> {
    ensure!(wallet.has_signers(), "No signer is loaded");
    let spend_path = match signing {
        Musig2Signing::OneRound | Musig2Signing::TwoRounds(_) => SpendPath::Key,
        Musig2Signing::Script => SpendPath::Script,
    };
    ensure!(
        psbt.check_musig2(wallet, spend_path, secp)? > 0,
        "This PSBT file has no input of this wallet"
    );
    ensure!(
        !matches!(signing, Musig2Signing::TwoRounds(path) if path == signed_psbt_output_file_path),
        "The PSBTs of the two rounds must have different file names"
    );
    for line in review_lines(psbt.as_psbt(), wallet, wallet.network, secp)? {
        eprintln!("{line}");
    }
    eprintln!("The signed PSBT will be saved in binary format.");
    if !dialoguer::Confirm::with_theme(theme)
        .with_prompt("Sign the transaction with the above outputs?")
        .interact_on(term)?
    {
        return Ok(());
    }
    let done = match signing {
        Musig2Signing::OneRound => {
            let signed = psbt.sign(wallet, secp)?;
            key_path_summary(signed, signed)
        }
        Musig2Signing::Script => {
            let made = psbt.sign_musig2_script(wallet, secp)?;
            format!(
                "Made {made} signatures for the script, which needs those of {} signers for each input",
                wallet.configuration.required
            )
        }
        Musig2Signing::TwoRounds(round1_psbt_output_file_path) => {
            let mut ceremony = psbt.start_musig2(wallet, secp)?;
            psbt.save(round1_psbt_output_file_path)?;
            log::info!("Saved the PSBT of the first round to {round1_psbt_output_file_path:?}");
            eprintln!("Not all the signers are here, so signing takes two rounds:");
            eprintln!("1. Each of the other signers has to add its public nonces to the PSBT.");
            eprintln!("2. Then enter here the PSBT that has the nonces of all of them.");
            eprintln!(
                "Keep this program open for round 2. Its secret nonces exist only in memory, so closing it means starting again."
            );
            eprintln!(
                "Do not snapshot, clone, or hibernate this machine while waiting: reusing a nonce reveals the private key."
            );
            if wallet.has_musig2_fallback() {
                eprintln!(
                    "If a signer isn't available, cancel and sign the original PSBT by the script path, which needs only {} signers.",
                    wallet.configuration.required
                );
            }
            loop {
                let input = dialoguer::Input::<String>::with_theme(theme)
                    .with_prompt("PSBT with the nonces of all the signers (empty to cancel)")
                    .allow_empty(true)
                    .interact_text_on(term)?;
                if input.trim().is_empty() {
                    bail!("Cancelled. The secret nonces were erased");
                }
                let opened =
                    handle_input_path(input.trim()).and_then(|path| SigningPsbt::open(&path));
                psbt = match opened {
                    Ok(psbt) => psbt,
                    Err(e) => {
                        log::error!("Error reading PSBT: {e:#}");
                        continue;
                    }
                };
                match ceremony.finish(&mut psbt, secp)? {
                    SecondRound::Signed { signed, complete } => {
                        break key_path_summary(signed, complete);
                    }
                    SecondRound::Incomplete(same, problem) => {
                        log::error!(
                            "{problem:#}. Nothing was signed, so you can enter another PSBT"
                        );
                        ceremony = *same;
                    }
                }
            }
        }
    };
    // The nonces are gone, so losing the signatures now would mean another ceremony
    let mut path = signed_psbt_output_file_path.to_path_buf();
    while let Err(e) = psbt.save(&path) {
        log::error!("Error saving the signed PSBT to {path:?}: {e:#}");
        path = dialoguer::Input::<String>::with_theme(theme)
            .with_prompt("Another place to save the signed PSBT")
            .interact_text_on(term)?
            .into();
    }
    log::info!("Saved signed PSBT to {path:?}");
    log::info!("{done}");
    Ok(())
}

fn key_path_summary(signed: usize, complete: usize) -> String {
    format!("Signed {signed} inputs, and {complete} of them have the signatures of all signers")
}

/// The path to spend by, if it's the kind of multisig that has a choice or that signs with MuSig2.
fn choose_spend_path(
    wallet: &MultiSigWalletDescriptionV0,
    requested: Option<SpendPath>,
) -> anyhow::Result<Option<SpendPath>> {
    if wallet.script_type != ScriptType::TaprootMusig2 {
        ensure!(
            requested.is_none(),
            "--spend-path is only for a taproot-musig2 multisig, and this one is {}",
            wallet.script_type
        );
        return Ok(None);
    }
    ensure!(
        requested != Some(SpendPath::Script) || wallet.has_musig2_fallback(),
        "This {} MuSig2 multisig has no script path: all its signers must sign, with --spend-path key",
        wallet.configuration
    );
    Ok(Some(requested.unwrap_or(SpendPath::Key)))
}

pub(crate) fn singlesig_sign_non_interactive(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    ic: impl InternetChecker,
    open_args: &SinglesigOpenArgs,
    args: &SignPsbtArgs,
) -> anyhow::Result<()> {
    let input_psbt_file_path = handle_input_path(&args.input_psbt_file)?;
    let psbt = SigningPsbt::open(&input_psbt_file_path)?;
    validate_for_signing(psbt.as_psbt())?;
    let signed_psbt_output_file_path = match &args.signed_output_psbt_file {
        Some(s) => s.to_owned(),
        None => from_input_to_signed_psbt(&input_psbt_file_path)?
            .display()
            .to_string(),
    };
    let signed_psbt_output_file_path =
        handle_output_path_outside(&open_args.common.keyfile, &signed_psbt_output_file_path)?
            .to_path_buf();
    let (wallet, non_duress_password) =
        open_singlesig_wallet_non_interactive(theme, term, secp, ic, open_args)?;
    let wallet = match non_duress_password {
        Some(non_duress_password) => {
            if ask_sign_non_duress(theme, term)? {
                double_check_non_duress_password(theme, term, &non_duress_password)?;
                wallet.change_seed_password(&Some(non_duress_password), secp)?
            } else {
                wallet
            }
        }
        None => wallet,
    };
    sign_core(
        theme,
        term,
        secp,
        &wallet,
        psbt,
        &signed_psbt_output_file_path,
        wallet.network,
    )
}

pub(crate) fn multisig_sign_non_interactive(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    ic: impl InternetChecker,
    open_args: &MultisigOpenArgs,
    args: &MultisigSignPsbtArgs,
) -> anyhow::Result<()> {
    ensure!(
        args.spend_path != Some(SpendPath::Script) || args.round1_psbt_output_file.is_none(),
        "--round1-psbt-output-file can't be used with --spend-path script, which has a single round"
    );
    let input_psbt_file_path = handle_input_path(&args.common.input_psbt_file)?;
    let psbt = SigningPsbt::open(&input_psbt_file_path)?;
    validate_for_signing(psbt.as_psbt())?;
    let signed_psbt_output_file_path = match &args.common.signed_output_psbt_file {
        Some(s) => s.to_owned(),
        None => from_input_to_signed_psbt(&input_psbt_file_path)?
            .display()
            .to_string(),
    };
    let signed_psbt_output_file_path =
        handle_output_path_outside(&open_args.common.keyfile, &signed_psbt_output_file_path)?
            .to_path_buf();
    let round1_psbt_output_file_path = match &args.round1_psbt_output_file {
        Some(s) => Some(handle_output_path_outside(&open_args.common.keyfile, s)?.to_path_buf()),
        None => None,
    };
    let wallet = open_multisig_wallet_non_interactive(theme, term, secp, ic, open_args)?;
    if let Some(spend_path) = choose_spend_path(&wallet, args.spend_path)? {
        // Before the file of a first round that can't take place is asked for
        ensure!(wallet.has_signers(), "No signer is loaded");
        let round1_path;
        let signing = if spend_path == SpendPath::Script {
            Musig2Signing::Script
        } else if wallet.has_all_musig2_signers()? {
            ensure!(
                round1_psbt_output_file_path.is_none(),
                "--round1-psbt-output-file is only used when signing in two rounds, but all the signers are loaded"
            );
            Musig2Signing::OneRound
        } else {
            round1_path = match round1_psbt_output_file_path {
                Some(path) => path,
                None => handle_output_path_outside(
                    &open_args.common.keyfile,
                    &from_input_to_round1_psbt(&input_psbt_file_path)?,
                )?
                .to_path_buf(),
            };
            Musig2Signing::TwoRounds(&round1_path)
        };
        return musig2_sign_core(
            theme,
            term,
            secp,
            &wallet,
            psbt,
            signing,
            &signed_psbt_output_file_path,
        );
    }
    ensure!(
        round1_psbt_output_file_path.is_none(),
        "Only a MuSig2 multisig is signed in two rounds, and this one is {}",
        wallet.script_type
    );
    sign_core(
        theme,
        term,
        secp,
        &wallet,
        psbt,
        &signed_psbt_output_file_path,
        wallet.network,
    )
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc};

    use frozenkrill_core::{
        key_derivation::KeyDerivationDifficulty, psbt::open_psbt_file, rand,
        random_generation_utils::get_secp, secrecy::SecretString,
        wallet_description::read_decode_wallet,
    };

    use super::*;
    use crate::{commands::common::singlesig::singlesig_core_open, get_term_theme};

    #[test]
    fn test_docs_example_review_and_signature() -> anyhow::Result<()> {
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/examples");
        let secp = get_secp(&mut rand::rng());
        let (term, theme) = get_term_theme(true);
        let (wallet, _) = singlesig_core_open(
            theme.as_ref(),
            &term,
            &secp,
            None::<crate::MockInternetChecker>,
            &read_decode_wallet(&docs.join("wallet.fk"))?,
            &[],
            &KeyDerivationDifficulty::Easy,
            false,
            Some(Arc::new(SecretString::new(
                "Public-Frozenkrill-Example-42!".into(),
            ))),
        )?;
        let mut psbt = open_psbt_file(&docs.join("unsigned.psbt"))?;
        let lines = review_lines(&psbt, &wallet, wallet.network, &secp)?;
        assert_eq!(
            lines,
            [
                "- 0: Output tb1qysjzgfpyysjzgfpyysjzgfpyysjzgfpynu3cgm (p2wpkh): 0.00060000 BTC",
                "- 1: Change (index 0) tb1qr9jw8taqt4ytdgswj4z0m7elkp62zc8hkzzw88 (p2wpkh): 0.00039000 BTC",
                "Fee: 0.00001000 BTC (1000 sats)",
            ]
        );
        let example_docs = include_str!("../../docs/examples/README.md");
        assert!(
            example_docs.contains(&format!("```\n{}\n```", lines.join("\n"))),
            "docs/examples/README.md is out of date"
        );
        wallet.sign_psbt(&mut psbt, &secp)?;
        assert!(psbt == open_psbt_file(&docs.join("signed.psbt"))?);
        Ok(())
    }
}
