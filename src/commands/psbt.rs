use std::path::PathBuf;

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    anyhow::{self, bail},
    bitcoin::{
        Address, Network, Psbt,
        secp256k1::{All, Secp256k1},
    },
    itertools::Itertools,
    log::{self, debug},
    psbt::{SigningPsbt, SigningWallet, ensure_sighash_all, verified_fee},
    wallet_description::PsbtWallet,
};

use crate::open_multisig_wallet_non_interactive;
use crate::open_singlesig_wallet_non_interactive;

use crate::{
    InternetChecker, MultisigOpenArgs, SignPsbtArgs, SinglesigOpenArgs, handle_input_path,
    handle_output_path,
};

use super::common::{double_check_non_duress_password, from_input_to_signed_psbt};

pub(super) fn validated_input_psbt_sign(psbt: &Psbt) -> anyhow::Result<()> {
    anyhow::ensure!(
        !psbt.outputs.is_empty(),
        "The PSBT has no outputs, better avoid signing that"
    );
    // Checked here too, before the wallet is opened, so a bad PSBT fails fast
    ensure_sighash_all(psbt)?;
    verified_fee(psbt)?;
    Ok(())
}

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
    validated_input_psbt_sign(psbt.as_psbt())?;
    let partial_sigs_count_before: usize = psbt
        .as_psbt()
        .inputs
        .iter()
        .map(|i| i.partial_sigs.len())
        .sum();
    if psbt.sign(wallet, secp)? == 0 {
        bail!(
            "This PSBT file has not input matching our fingerprints {}",
            wallet.get_pub_fingerprints().iter().join(" ")
        )
    }
    let partial_sigs_count_after: usize = psbt
        .as_psbt()
        .inputs
        .iter()
        .map(|i| i.partial_sigs.len())
        .sum();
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
    validated_input_psbt_sign(psbt.as_psbt())?;
    let signed_psbt_output_file_path = match &args.signed_output_psbt_file {
        Some(s) => s.to_owned(),
        None => from_input_to_signed_psbt(&input_psbt_file_path)?
            .display()
            .to_string(),
    };
    let signed_psbt_output_file_path =
        handle_output_path(&signed_psbt_output_file_path)?.to_path_buf();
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
    args: &SignPsbtArgs,
) -> anyhow::Result<()> {
    let input_psbt_file_path = handle_input_path(&args.input_psbt_file)?;
    let psbt = SigningPsbt::open(&input_psbt_file_path)?;
    validated_input_psbt_sign(psbt.as_psbt())?;
    let signed_psbt_output_file_path = match &args.signed_output_psbt_file {
        Some(s) => s.to_owned(),
        None => from_input_to_signed_psbt(&input_psbt_file_path)?
            .display()
            .to_string(),
    };
    let signed_psbt_output_file_path =
        handle_output_path(&signed_psbt_output_file_path)?.to_path_buf();
    let wallet = open_multisig_wallet_non_interactive(theme, term, secp, ic, open_args)?;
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
        let readme = include_str!("../../README.md");
        assert!(readme.contains(&lines.join("\n")), "README is out of date");
        wallet.sign_psbt(&mut psbt, &secp)?;
        assert!(psbt == open_psbt_file(&docs.join("signed.psbt"))?);
        Ok(())
    }
}
