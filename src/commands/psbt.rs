use std::path::{Path, PathBuf};

use dialoguer::{console::Term, theme::Theme};
use frozenkrill_core::{
    anyhow::{self, bail, ensure},
    bitcoin::{
        Address, Amount, Network, Psbt, Script, Transaction,
        absolute::LockTime,
        relative,
        secp256k1::{All, Secp256k1},
    },
    log::{self, debug},
    psbt::{
        SigningPsbt, SigningWallet, SpentCoin,
        musig2::{SecondRound, SpendPath},
        validate_for_signing, verified_fee,
    },
    wallet_description::{
        CHANGE_SCAN_QUANTITY, MultiSigWalletDescriptionV0, PsbtWallet, ScriptType,
    },
};

use crate::open_multisig_wallet_non_interactive;
use crate::open_singlesig_wallet_non_interactive;

use crate::{
    InternetChecker, MultisigOpenArgs, MultisigSignPsbtArgs, SignPsbtArgs, SinglesigOpenArgs,
    handle_input_path, handle_output_path, handle_output_path_outside,
};

use super::common::{
    double_check_non_duress_password, ensure_outside_picked_keyfiles, from_input_to_round1_psbt,
    from_input_to_signed_psbt,
};

/// What the user reads before confirming: the inputs that have to wait, the coin of every input,
/// every output, then the fee and how much gets signed. Whatever isn't usual about the whole
/// transaction follows.
///
/// The outputs and the fee alone don't tell who pays: in a transaction of several people, a coin of
/// this wallet could take the place of one of theirs.
fn review_lines(
    psbt: &Psbt,
    coins: &[SpentCoin],
    wallet: &impl PsbtWallet,
    network: Network,
    secp: &Secp256k1<All>,
) -> anyhow::Result<Vec<String>> {
    let fee = verified_fee(psbt)?;
    let change_indexes = wallet.find_change_indexes(psbt, secp)?;
    let mut lines = relative_lock_times(&psbt.unsigned_tx);
    for (index, SpentCoin { output, signed }) in coins.iter().enumerate() {
        lines.push(format!(
            "- Input {index} {}: {}: {:.8} BTC",
            if *signed {
                "that you sign"
            } else {
                "that you don't sign"
            },
            address_or_script(&output.script_pubkey, network),
            output.value.to_btc()
        ));
    }
    let mut sent = 0;
    let mut change = 0;
    for (output_index, (output, change_index)) in psbt
        .unsigned_tx
        .output
        .iter()
        .zip(change_indexes)
        .enumerate()
    {
        let label = match change_index {
            // Change goes to the next unused index, so the coins may be hard to find there
            Some(index) => {
                change += output.value.to_sat();
                if index >= CHANGE_SCAN_QUANTITY {
                    format!("Change (index {index}, beyond the first {CHANGE_SCAN_QUANTITY})")
                } else {
                    format!("Change (index {index})")
                }
            }
            None => {
                sent += output.value.to_sat();
                "Output".to_string()
            }
        };
        let address = Address::from_script(output.script_pubkey.as_script(), network);
        let s = address_or_script(&output.script_pubkey, network);
        let address_type = match address.as_ref().map(|a| a.address_type()) {
            Ok(Some(address_type)) => address_type.to_string(),
            _ if output.script_pubkey.is_op_return() => "data".to_string(),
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
    lines.push(total(coins, change));
    lines.extend(high_fee(&psbt.unsigned_tx, fee.to_sat(), sent));
    lines.extend(lock_time(&psbt.unsigned_tx));
    Ok(lines)
}

fn address_or_script(script: &Script, network: Network) -> String {
    if let Ok(address) = Address::from_script(script, network) {
        return address.to_string();
    }
    // It can be long enough to push the other lines off the screen
    let text = script.to_string();
    match text.get(..200) {
        Some(start) if text.len() > 200 => format!("{start}... ({} bytes)", script.len()),
        _ => text,
    }
}

/// Doesn't tell what the wallet pays, because it can't be sure. An input that isn't signed now may
/// still be of this wallet, and an output that isn't change may be one of its receiving addresses.
fn total(coins: &[SpentCoin], change: u64) -> String {
    let btc = |sats| format!("{:.8} BTC", Amount::from_sat(sats).to_btc());
    let signed = coins.iter().filter(|coin| coin.signed);
    format!(
        "In total you sign for {} ({} of {} inputs). {} comes back as change",
        btc(signed.clone().map(|coin| coin.output.value.to_sat()).sum()),
        signed.count(),
        coins.len(),
        btc(change)
    )
}

/// Warns about a fee above 10% of the amount sent, or above any usual fee rate.
fn high_fee(tx: &Transaction, fee: u64, sent: u64) -> Option<String> {
    let outputs = tx.output.iter().map(|output| output.value.to_sat()).sum();
    // A payment to oneself has only change
    let amount = if sent > 0 { sent } else { outputs };
    // The signatures will make it bigger, so this is the most that it can be
    let rate = fee / (tx.vsize() as u64).max(1);
    let percent = u128::from(fee) * 100 / u128::from(amount.max(1));
    (percent >= 10 || rate >= 1000).then(|| {
        format!(
            "WARNING: this fee is very high: {percent}% of the amount sent, up to {rate} sats/vB"
        )
    })
}

/// The lock time of the transaction, if the network will enforce it.
fn lock_time(tx: &Transaction) -> Option<String> {
    let until = match tx.lock_time {
        LockTime::Blocks(height) => format!("block {}", height.to_consensus_u32()),
        LockTime::Seconds(time) => utc(time.to_consensus_u32()),
    };
    // A lock time of zero is always over
    (tx.is_lock_time_enabled() && tx.lock_time != LockTime::ZERO)
        .then(|| format!("Lock time: it can only be mined after {until}"))
}

/// The lock times of the inputs that the network will enforce. All of them, or the longest one could
/// be hidden.
fn relative_lock_times(tx: &Transaction) -> Vec<String> {
    let mut waits = Vec::new();
    for (index, input) in tx.input.iter().enumerate() {
        let wait = match input.sequence.to_relative_lock_time() {
            Some(relative::LockTime::Blocks(n)) if n.value() > 0 => format!("{} blocks", n.value()),
            Some(relative::LockTime::Time(n)) if n.value() > 0 => {
                format!("{} minutes", (u32::from(n.value()) * 512).div_ceil(60))
            }
            _ => continue,
        };
        // The network takes the version as unsigned, so a negative one counts too
        if tx.version.0 as u32 >= 2 {
            waits.push(format!(
                "Lock time: it can only be mined {wait} after the coin of input {index}"
            ));
        }
    }
    waits
}

/// The date and time of a Unix time, by the usual algorithm for the Gregorian calendar.
fn utc(time: u32) -> String {
    let (days, seconds) = (time / 86_400, time % 86_400);
    // Counted from March, so that the leap day is the last one of a year
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (year, month) = match month {
        0..=9 => (year + era * 400, month + 3),
        _ => (year + era * 400 + 1, month - 9),
    };
    let (hour, minute) = (seconds / 3600, seconds / 60 % 60);
    format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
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
    ensure_outside_picked_keyfiles(signed_psbt_output_file_path)?;
    // Nothing is signed before the user has seen what it is
    let preview = psbt.preview(wallet, secp)?;
    ensure!(
        preview.signed > 0,
        "There is nothing to sign in this PSBT file:\n- {}",
        preview.notes.join("\n- ")
    );
    if preview.added == 0 {
        log::warn!("The PSBT file has been already signed!");
        if !dialoguer::Confirm::with_theme(theme)
            .with_prompt("Sign again?")
            .default(false)
            .interact_on(term)?
        {
            return Ok(());
        }
    }
    // There can be one for each input, and the outputs have to be right above the question
    for note in preview.notes {
        eprintln!("{note}");
    }
    for line in review_lines(psbt.as_psbt(), &preview.coins, wallet, network, secp)? {
        eprintln!("{line}");
    }
    eprintln!("The signed PSBT will be saved in binary format.");
    if dialoguer::Confirm::with_theme(theme)
        .with_prompt("Sign the transaction with the above outputs?")
        .interact_on(term)?
    {
        let before = signature_count(psbt.as_psbt());
        ensure!(
            psbt.sign(wallet, secp)? > 0,
            "No signature could be made, so nothing was saved"
        );
        let new_sigs = signature_count(psbt.as_psbt()) - before;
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
    let coins = psbt.check_musig2(wallet, spend_path, secp)?;
    ensure!(
        coins.iter().any(|coin| coin.signed),
        "No input of this PSBT file could be matched to this wallet"
    );
    ensure!(
        !matches!(signing, Musig2Signing::TwoRounds(path) if path == signed_psbt_output_file_path),
        "The PSBTs of the two rounds must have different file names"
    );
    ensure_outside_picked_keyfiles(signed_psbt_output_file_path)?;
    if let Musig2Signing::TwoRounds(path) = signing {
        ensure_outside_picked_keyfiles(path)?;
    }
    for line in review_lines(psbt.as_psbt(), &coins, wallet, wallet.network, secp)? {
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
    let mut saved = psbt.save(&path).map(|_| ());
    while let Err(e) = saved {
        log::error!("Error saving the signed PSBT to {path:?}: {e:#}");
        path = dialoguer::Input::<String>::with_theme(theme)
            .with_prompt("Another place to save the signed PSBT")
            .interact_text_on(term)?
            .into();
        saved = handle_output_path(&path).and_then(|path| psbt.save(&path).map(|_| ()));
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
        anyhow::Context,
        bitcoin::{ScriptBuf, Sequence, WPubkeyHash, hashes::Hash, transaction::Version},
        key_derivation::KeyDerivationDifficulty,
        psbt::open_psbt_file,
        rand,
        random_generation_utils::get_secp,
        secrecy::SecretString,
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
        let coins = SigningPsbt::open(&docs.join("unsigned.psbt"))?
            .preview(&wallet, &secp)?
            .coins;
        let review = |psbt: &Psbt| review_lines(psbt, &coins, &wallet, wallet.network, &secp);
        let lines = review(&psbt)?;
        assert_eq!(
            lines,
            [
                "- Input 0 that you sign: tb1qdnerkw5tr60fvhj5y2w7jqlutw3306hy6jre67: 0.00100000 BTC",
                "- 0: Output tb1qysjzgfpyysjzgfpyysjzgfpyysjzgfpynu3cgm (p2wpkh): 0.00060000 BTC",
                "- 1: Change (index 0) tb1qr9jw8taqt4ytdgswj4z0m7elkp62zc8hkzzw88 (p2wpkh): 0.00039000 BTC",
                "Fee: 0.00001000 BTC (1000 sats)",
                "In total you sign for 0.00100000 BTC (1 of 1 inputs). 0.00039000 BTC comes back as change",
            ]
        );
        let example_docs = include_str!("../../docs/examples/README.md");
        assert!(
            example_docs.contains(&format!("```\n{}\n```", lines.join("\n"))),
            "docs/examples/README.md is out of date"
        );
        // Whatever isn't usual is added below, or above if it's about an input
        let mut unusual = psbt.clone();
        let sequences = [Sequence::ENABLE_LOCKTIME_NO_RBF, Sequence::from_height(144)];
        let mined = "Lock time: it can only be mined";
        for (lock_time, sequence, above, below) in [
            (0, sequences[0], None, None),
            (900_000, sequences[0], None, Some("after block 900000")),
            (900_000, Sequence::MAX, None, None),
            (
                1_835_438_400,
                sequences[0],
                None,
                Some("after 2028-02-29 12:00 UTC"),
            ),
            (
                900_000,
                sequences[1],
                Some("144 blocks after the coin of input 0"),
                Some("after block 900000"),
            ),
        ] {
            unusual.unsigned_tx.lock_time = LockTime::from_consensus(lock_time);
            unusual.unsigned_tx.input[0].sequence = sequence;
            let expected: Vec<_> = above
                .map(|says| format!("{mined} {says}"))
                .into_iter()
                .chain(lines.iter().cloned())
                .chain(below.map(|says| format!("{mined} {says}")))
                .collect();
            assert_eq!(review(&unusual)?, expected);
        }
        // The longest one can't hide behind others
        let mut many = unusual.unsigned_tx.clone();
        many.input = vec![many.input[0].clone(); 9];
        many.input[8].sequence = Sequence::from_height(65_535);
        let waits = relative_lock_times(&many);
        assert_eq!(waits.len(), 9);
        assert!(waits[8].contains("65535 blocks after the coin of input 8"));
        // Only the versions 0 and 1 have none, and the time isn't understated
        many.input[8].sequence = Sequence::from_512_second_intervals(1);
        for (version, count) in [(-1, 9), (0, 0), (1, 0), (3, 9)] {
            many.version = Version(version);
            let waits = relative_lock_times(&many);
            assert_eq!(waits.len(), count, "{version}");
            assert!(
                waits
                    .last()
                    .is_none_or(|wait| wait.contains("mined 9 minutes after"))
            );
        }
        unusual.unsigned_tx.input[0].sequence = Sequence::MAX;
        // The outputs stay in sight, however many bytes they have
        let outputs = &mut unusual.unsigned_tx.output;
        outputs[1].value = Amount::from_sat(34_000);
        let far = wallet.derive_change_addresses(150, 1, &secp)?;
        outputs[1].script_pubkey = far[0].address.script_pubkey();
        outputs[0].script_pubkey = ScriptBuf::new_op_return([7; 3]);
        for (_, path) in unusual.outputs[1].bip32_derivation.values_mut() {
            *path = "84'/1'/0'/1/150".parse()?;
        }
        let lines = review(&unusual)?;
        assert!(lines[1].contains("070707 (data): "), "{}", lines[1]);
        assert!(lines[2].starts_with("- 1: Change (index 150, beyond the first 100) tb1q"));
        assert!(lines[5].starts_with("WARNING: this fee is very high: 10% of the amount sent"));
        unusual.unsigned_tx.output[0].script_pubkey = ScriptBuf::from(vec![0x6a; 5000]);
        let lines = review(&unusual)?;
        assert!(lines[1].contains("... (5000 bytes) (data): ") && lines[1].len() < 300);
        a_swapped_coin_is_seen(&psbt, &wallet, &secp)?;

        // Another wallet can't sign, and says why before asking anything
        let other = Some(Arc::new(SecretString::new("other".into())));
        let refused = sign_core(
            theme.as_ref(),
            &term,
            &secp,
            &wallet.change_seed_password(&other, &secp)?,
            SigningPsbt::open(&docs.join("unsigned.psbt"))?,
            &PathBuf::from("unused"),
            wallet.network,
        );
        let error = refused.unwrap_err().to_string();
        assert!(
            error.contains("Input 0 can't be signed: it needs a key of"),
            "{error}"
        );

        wallet.sign_psbt(&mut psbt, &secp)?;
        assert!(psbt == open_psbt_file(&docs.join("signed.psbt"))?);
        Ok(())
    }

    /// Two people pay together. The coin of the other one is replaced by one of this wallet.
    fn a_swapped_coin_is_seen(
        example: &Psbt,
        wallet: &impl SigningWallet,
        secp: &Secp256k1<All>,
    ) -> anyhow::Result<()> {
        let shared = |coin_is_ours: bool| -> anyhow::Result<Vec<String>> {
            let mut psbt = example.clone();
            let mut input = psbt.inputs[0].clone();
            let previous = input.non_witness_utxo.as_mut().context("no transaction")?;
            // Another transaction with the same output, ten times as big
            previous.lock_time = LockTime::from_consensus(1);
            let mut tx_input = psbt.unsigned_tx.input[0].clone();
            let coin = &mut previous.output[tx_input.previous_output.vout as usize];
            coin.value = Amount::from_sat(1_000_000);
            if !coin_is_ours {
                coin.script_pubkey = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([7; 20]));
                input.bip32_derivation.clear();
            }
            input.witness_utxo = input.witness_utxo.is_some().then(|| coin.clone());
            tx_input.previous_output.txid = previous.compute_txid();
            psbt.unsigned_tx.input.push(tx_input);
            psbt.inputs.push(input);
            psbt.unsigned_tx.output[0].value += Amount::from_sat(1_000_000);
            let coins = SigningPsbt::from_bytes(&psbt.serialize())?
                .preview(wallet, secp)?
                .coins;
            review_lines(&psbt, &coins, wallet, Network::Testnet, secp)
        };
        let [honest, swapped] = [shared(false)?, shared(true)?];
        assert!(honest[1].starts_with("- Input 1 that you don't sign: tb1q"));
        assert!(swapped[1].starts_with("- Input 1 that you sign: tb1q"));
        for lines in [&honest, &swapped] {
            assert!(lines[1].ends_with(": 0.01000000 BTC"), "{}", lines[1]);
        }
        // The outputs and the fee, which don't tell
        assert_eq!(honest[2..5], swapped[2..5]);
        assert!(honest[4].starts_with("Fee: "));
        assert!(honest[5].starts_with("In total you sign for 0.00100000 BTC (1 of 2 inputs). "));
        assert!(swapped[5].starts_with("In total you sign for 0.01100000 BTC (2 of 2 inputs). "));
        Ok(())
    }
}
