//! What a wallet may claim about a PSBT somebody else wrote.
use std::{str::FromStr, sync::Arc};

use bitcoin::{
    Amount, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, absolute::LockTime,
    psbt::Input, secp256k1::All, secp256k1::Secp256k1, transaction::Version,
};
use frozenkrill_core::{
    bip39,
    psbt::verified_fee,
    random_generation_utils::get_secp,
    wallet_description::{PsbtWallet, ScriptType, SingleSigWalletDescriptionV0},
};
use miniscript::psbt::PsbtExt;
use secrecy::SecretBox;

const SEED: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn wallet(seed: &str, secp: &Secp256k1<All>) -> anyhow::Result<SingleSigWalletDescriptionV0> {
    let mnemonic = SecretBox::from(Box::new(bip39::Mnemonic::from_str(seed)?));
    SingleSigWalletDescriptionV0::generate(
        Arc::new(mnemonic),
        &None,
        Network::Testnet,
        ScriptType::SegwitNative,
        secp,
    )
}

fn transaction(input: Vec<TxIn>, output: Vec<(ScriptBuf, u64)>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output: output
            .into_iter()
            .map(|(script_pubkey, sats)| TxOut {
                value: Amount::from_sat(sats),
                script_pubkey,
            })
            .collect(),
    }
}

/// An honest PSBT spending the given coins, each created by its own previous transaction.
fn spend(coins: Vec<(ScriptBuf, u64)>, outputs: Vec<(ScriptBuf, u64)>) -> anyhow::Result<Psbt> {
    let previous: Vec<Transaction> = coins
        .into_iter()
        .map(|coin| transaction(vec![TxIn::default()], vec![coin]))
        .collect();
    let inputs = previous
        .iter()
        .map(|tx| TxIn {
            previous_output: OutPoint::new(tx.compute_txid(), 0),
            ..Default::default()
        })
        .collect();
    let mut psbt = Psbt::from_unsigned_tx(transaction(inputs, outputs))?;
    for (input, tx) in psbt.inputs.iter_mut().zip(previous) {
        input.witness_utxo = Some(tx.output[0].clone());
        input.non_witness_utxo = Some(tx);
    }
    Ok(psbt)
}

fn foreign_script(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_raw_hash(
        bitcoin::hashes::Hash::from_byte_array([tag; 20]),
    ))
}

/// Two of the wallet's coins, 1 BTC each, sending 0.9 BTC: the true fee is 1.1 BTC.
fn two_coins(wallet: &SingleSigWalletDescriptionV0, secp: &Secp256k1<All>) -> anyhow::Result<Psbt> {
    let descriptor = wallet.receiving_singlesig_output_descriptor()?;
    let script = |index| -> anyhow::Result<ScriptBuf> {
        Ok(wallet
            .derive_receiving_address(index, secp)?
            .script_pubkey())
    };
    let mut psbt = spend(
        vec![(script(0)?, 100_000_000), (script(1)?, 100_000_000)],
        vec![(foreign_script(1), 90_000_000)],
    )?;
    for index in 0..2 {
        psbt.update_input_with_descriptor(index, &descriptor.at_derivation_index(index as u32)?)?;
    }
    Ok(psbt)
}

fn signed_inputs(psbt: &Psbt) -> Vec<bool> {
    psbt.inputs
        .iter()
        .map(|i| !i.partial_sigs.is_empty())
        .collect()
}

fn assert_refused(psbt: &mut Psbt, wallet: &impl PsbtWallet, secp: &Secp256k1<All>, says: &[&str]) {
    let error = wallet
        .sign_psbt(psbt, secp)
        .expect_err("signing must be refused")
        .to_string();
    for text in says {
        assert!(error.contains(text), "{text:?} isn't in: {error}");
    }
    assert_eq!(signed_inputs(psbt), [false, false]);
}

#[test]
fn test_refuses_unproven_input_amounts() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEED, &secp)?;
    let mut honest = two_coins(&wallet, &secp)?;
    // The second input belongs to somebody else
    honest.inputs[1].bip32_derivation.clear();
    type Lie = (&'static str, fn(&mut Input));
    let lies: [Lie; 4] = [
        ("doesn't include its full previous transaction", |i| {
            i.non_witness_utxo = None
        }),
        ("includes the wrong previous transaction", |i| {
            i.non_witness_utxo.as_mut().unwrap().output[0].value += Amount::ONE_SAT
        }),
        ("claims an amount of", |i| {
            i.witness_utxo.as_mut().unwrap().value -= Amount::ONE_SAT
        }),
        ("has a script in witness_utxo that differs", |i| {
            i.witness_utxo.as_mut().unwrap().script_pubkey = foreign_script(9)
        }),
    ];
    for index in 0..2 {
        let input = format!("Input {index} (");
        let advice = "export the PSBT again with full previous transactions included";
        for (problem, lie) in lies {
            let mut psbt = honest.clone();
            lie(&mut psbt.inputs[index]);
            assert_refused(&mut psbt, &wallet, &secp, &[&input, problem, advice]);
        }
        let mut psbt = honest.clone();
        psbt.unsigned_tx.input[index].previous_output.vout = 1;
        let problem = "spends an output that doesn't exist";
        assert_refused(&mut psbt, &wallet, &secp, &[&input, problem, advice]);
    }

    // The full previous transaction is enough by itself
    honest.inputs[0].witness_utxo = None;
    assert_eq!(verified_fee(&honest)?, Amount::from_sat(110_000_000));
    wallet.sign_psbt(&mut honest, &secp)?;
    assert_eq!(signed_inputs(&honest), [true, false]);
    Ok(())
}

// Each session claims that the other input is worth nothing, so both would show a fee of 0.1 BTC.
// The signatures for the honest inputs are valid together in a transaction that pays 1.1 BTC.
#[test]
fn test_refuses_both_sessions_of_the_fee_attack() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEED, &secp)?;
    let honest = two_coins(&wallet, &secp)?;
    for lied_about in [1, 0] {
        for keep_previous in [true, false] {
            let mut psbt = honest.clone();
            let input = &mut psbt.inputs[lied_about];
            input.witness_utxo.as_mut().unwrap().value = Amount::ZERO;
            if !keep_previous {
                input.non_witness_utxo = None;
            }
            assert_refused(
                &mut psbt,
                &wallet,
                &secp,
                &[&format!("Input {lied_about} (")],
            );
        }
    }
    let mut psbt = honest;
    assert_eq!(verified_fee(&psbt)?, Amount::from_sat(110_000_000));
    wallet.sign_psbt(&mut psbt, &secp)?;
    assert_eq!(signed_inputs(&psbt), [true, true]);
    Ok(())
}

#[test]
fn test_refuses_impossible_amounts() -> anyhow::Result<()> {
    let fee = |coins: &[u64], outputs: &[u64]| -> anyhow::Result<Amount> {
        let scripts = |sats: &[u64]| sats.iter().map(|s| (foreign_script(1), *s)).collect();
        verified_fee(&spend(scripts(coins), scripts(outputs))?)
    };
    assert_eq!(fee(&[1000], &[1000])?, Amount::ZERO);
    for (coins, outputs, says) in [
        (vec![1000], vec![1001], "are above its inputs"),
        (vec![u64::MAX, 1], vec![1], "input amounts overflows"),
        (vec![1000], vec![u64::MAX, 1001], "output amounts overflows"),
    ] {
        let error = fee(&coins, &outputs).expect_err("must be refused");
        assert!(error.to_string().contains(says), "{error}");
    }
    let mut psbt = spend(
        vec![(foreign_script(1), 1000)],
        vec![(foreign_script(2), 1)],
    )?;
    psbt.inputs.clear();
    assert!(verified_fee(&psbt).is_err());
    Ok(())
}
