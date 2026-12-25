use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    anyhow::{self, bail},
    bitcoin::secp256k1::{All, Secp256k1},
    psbt::{SigningPsbt, musig2::SpendPath, validate_for_signing},
    secrecy::SecretString,
    wallet_description::{MultiSigWalletDescriptionV0, ScriptType, SingleSigWalletDescriptionV0},
};
use path_absolutize::Absolutize;

use crate::{
    commands::{
        common::{
            double_check_non_duress_password, from_input_to_round1_psbt, from_input_to_signed_psbt,
        },
        interactive::ValidateOutputFile,
        psbt::{Musig2Signing, ask_sign_non_duress},
    },
    handle_input_path, handle_output_path,
};

const PROMPT: &str = "Where to save the signed PSBT?";

pub(super) fn singlesig_sign(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    wallet: &SingleSigWalletDescriptionV0,
    non_duress_password: &Option<Arc<SecretString>>,
) -> anyhow::Result<()> {
    let (input_path, psbt) = ask_psbt_input_file(theme, term)?;
    let suggested_output_psbt_path = from_input_to_signed_psbt(&input_path)?;
    let output_psbt_path = ask_psbt_output_file(theme, term, PROMPT, &suggested_output_psbt_path)?;
    let non_duress_wallet = match non_duress_password {
        Some(non_duress_password) => {
            if ask_sign_non_duress(theme, term)? {
                double_check_non_duress_password(theme, term, non_duress_password)?;
                Some(wallet.change_seed_password(&Some(Arc::clone(non_duress_password)), secp)?)
            } else {
                None
            }
        }
        None => None,
    };
    let wallet = non_duress_wallet.as_ref().unwrap_or(wallet);
    crate::commands::psbt::sign_core(
        theme,
        term,
        secp,
        wallet,
        psbt,
        &output_psbt_path,
        wallet.network,
    )
}

pub(super) fn multisig_sign(
    theme: &dyn Theme,
    term: &Term,
    secp: &Secp256k1<All>,
    wallet: &MultiSigWalletDescriptionV0,
) -> anyhow::Result<()> {
    let (input_path, psbt) = ask_psbt_input_file(theme, term)?;
    let suggested_output_psbt_path = from_input_to_signed_psbt(&input_path)?;
    let output_psbt_path = ask_psbt_output_file(theme, term, PROMPT, &suggested_output_psbt_path)?;
    if wallet.script_type == ScriptType::TaprootMusig2 {
        let round1_psbt_path;
        let signing = if ask_spend_path(theme, term, wallet)? == SpendPath::Script {
            Musig2Signing::Script
        } else if wallet.has_all_musig2_signers(secp)? {
            Musig2Signing::OneRound
        } else {
            let prompt = "Where to save the PSBT of the first round?";
            let suggested = from_input_to_round1_psbt(&input_path)?;
            round1_psbt_path = ask_psbt_output_file(theme, term, prompt, &suggested)?;
            Musig2Signing::TwoRounds(&round1_psbt_path)
        };
        return crate::commands::psbt::musig2_sign_core(
            theme,
            term,
            secp,
            wallet,
            psbt,
            signing,
            &output_psbt_path,
        );
    }
    crate::commands::psbt::sign_core(
        theme,
        term,
        secp,
        wallet,
        psbt,
        &output_psbt_path,
        wallet.network,
    )
}

/// Only a hybrid has a choice
fn ask_spend_path(
    theme: &dyn Theme,
    term: &Term,
    wallet: &MultiSigWalletDescriptionV0,
) -> anyhow::Result<SpendPath> {
    if !wallet.has_musig2_fallback() {
        return Ok(SpendPath::Key);
    }
    let item = dialoguer::Select::with_theme(theme)
        .with_prompt("How do you want to spend?")
        .items([
            "Cooperative key path (MuSig2, all signers)".to_string(),
            format!(
                "Fallback script path ({} recovery, 1 round)",
                wallet.configuration
            ),
        ])
        .default(0)
        .interact_on(term)?;
    Ok([SpendPath::Key, SpendPath::Script][item])
}

fn ask_psbt_input_file(theme: &dyn Theme, term: &Term) -> anyhow::Result<(PathBuf, SigningPsbt)> {
    let mut files = fs::read_dir(".")?
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .filter(|i| i.file_type().is_ok() && i.file_type().unwrap().is_file())
        .map(|i| i.path().display().to_string())
        .filter(|i| i.to_lowercase().ends_with(".psbt"))
        .collect::<Vec<_>>();
    files.sort();
    if files.is_empty() {
        eprintln!(
            "You can't pick a PSBT file because there are no .psbt files in current directory"
        );
        bail!(
            "Copy some .psbt file to current directory or change the current directory so you can load the PSBT"
        );
    }
    loop {
        let file = dialoguer::Select::with_theme(theme)
            .with_prompt("Select a .psbt file")
            .items(&files)
            .interact_on(term)?;
        let file = handle_input_path(&files[file])?.into_owned();
        match SigningPsbt::open(&file)
            .and_then(|psbt| validate_for_signing(psbt.as_psbt()).map(|_| psbt))
        {
            Ok(w) => return Ok((file, w)),
            Err(e) => {
                eprintln!("Error reading PSBT: {e:?}");
                if !dialoguer::Confirm::with_theme(theme)
                    .with_prompt("The selected file is invalid, do you want to pick another file?")
                    .default(true)
                    .interact_on(term)?
                {
                    bail!("No valid PSBT file selected");
                }
            }
        }
    }
}

fn ask_psbt_output_file(
    theme: &dyn Theme,
    term: &Term,
    prompt: &str,
    suggested: &Path,
) -> anyhow::Result<PathBuf> {
    let suggested = suggested.absolutize()?.display().to_string();
    let name = dialoguer::Input::with_theme(theme)
        .with_prompt(prompt)
        .with_initial_text(suggested)
        .validate_with(ValidateOutputFile)
        .interact_text_on(term)?;
    Ok(handle_output_path(&name)?.into_owned())
}
