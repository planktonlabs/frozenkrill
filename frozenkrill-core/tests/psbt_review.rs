//! What a wallet may claim about a PSBT somebody else wrote: its fee and its change outputs.
use std::{collections::HashSet, str::FromStr, sync::Arc};

use bitcoin::{
    Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, VarInt,
    absolute::LockTime,
    bip32::{ChildNumber, DerivationPath, Xpriv, Xpub},
    consensus::{Decodable, Encodable, serialize},
    psbt::{
        Input,
        raw::{Key, ProprietaryKey},
    },
    secp256k1::{All, PublicKey, Secp256k1, SecretKey},
    transaction::Version,
};
use frozenkrill_core::{
    MultisigInputs, bip39,
    musig2::AggregateKey,
    output_descriptor::OutputDescriptor,
    psbt::{
        SigningPsbt,
        musig2::{Ceremony, SecondRound, SpendPath},
        verified_fee,
    },
    random_generation_utils::get_secp,
    wallet_description::{
        MultiSigWalletDescriptionV0, MultisigType, PsbtWallet, ScriptType,
        SingleSigWalletDescriptionV0,
    },
};
use miniscript::{DescriptorPublicKey, psbt::PsbtExt};
use secrecy::SecretBox;

const SEEDS: [&str; 3] = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "fly often rather version bulk text affair super iron bunker whip shrug",
    "father engine pizza shrimp suffer add outside inspire two visa neglect quote",
];

fn wallet(seed: &str, secp: &Secp256k1<All>) -> anyhow::Result<SingleSigWalletDescriptionV0> {
    wallet_of(seed, ScriptType::SegwitNative, secp)
}

fn wallet_of(
    seed: &str,
    script_type: ScriptType,
    secp: &Secp256k1<All>,
) -> anyhow::Result<SingleSigWalletDescriptionV0> {
    let mnemonic = SecretBox::from(Box::new(bip39::Mnemonic::from_str(seed)?));
    SingleSigWalletDescriptionV0::generate(
        Arc::new(mnemonic),
        &None,
        Network::Testnet,
        script_type.of_signers(),
        secp,
    )
}

/// The 2-of-3 multisig of the test seeds with only the given signers loaded.
fn multisig_of(
    script_type: ScriptType,
    loaded: &[usize],
    secp: &Secp256k1<All>,
) -> anyhow::Result<MultiSigWalletDescriptionV0> {
    multisig_with(MultisigType::new(2, 3)?, script_type, loaded, secp)
}

/// A multisig of the first test seeds.
fn multisig_with(
    configuration: MultisigType,
    script_type: ScriptType,
    loaded: &[usize],
    secp: &Secp256k1<All>,
) -> anyhow::Result<MultiSigWalletDescriptionV0> {
    let signers = SEEDS[..configuration.total as usize]
        .iter()
        .map(|seed| wallet_of(seed, script_type, secp))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let receiving = signers
        .iter()
        .map(|s| s.receiving_multisig_public_descriptor());
    let change = signers
        .iter()
        .map(|s| s.change_multisig_public_descriptor());
    let inputs = MultisigInputs {
        receiving_descriptors: receiving.collect(),
        change_descriptors: change.collect(),
        signers: loaded.iter().map(|i| signers[*i].clone()).collect(),
    };
    MultiSigWalletDescriptionV0::generate_from_dpks(
        inputs,
        configuration,
        Network::Testnet,
        script_type,
    )
}

/// The MuSig2 multisig of the first test seeds, a hybrid if fewer than all are required.
fn musig2_of(
    (required, total): (u32, u32),
    loaded: &[usize],
    secp: &Secp256k1<All>,
) -> anyhow::Result<MultiSigWalletDescriptionV0> {
    let configuration = MultisigType::new(required, total)?;
    multisig_with(configuration, ScriptType::TaprootMusig2, loaded, secp)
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

fn foreign_taproot() -> ScriptBuf {
    ScriptBuf::from_bytes([[0x51, 0x20].as_slice(), &[7; 32]].concat())
}

/// Two of the wallet's coins, 1 BTC each, sending 0.9 BTC: the true fee is 1.1 BTC.
fn two_coins(wallet: &SingleSigWalletDescriptionV0, secp: &Secp256k1<All>) -> anyhow::Result<Psbt> {
    let script = |index| -> anyhow::Result<ScriptBuf> {
        Ok(wallet
            .derive_receiving_address(index, secp)?
            .script_pubkey())
    };
    let descriptor = wallet.receiving_singlesig_output_descriptor()?.into();
    let psbt = two_coins_of(&descriptor)?;
    for (index, input) in (0..).zip(&psbt.inputs) {
        let spent = input.witness_utxo.as_ref().unwrap();
        assert_eq!(spent.script_pubkey, script(index)?);
    }
    Ok(psbt)
}

fn two_coins_of(descriptor: &OutputDescriptor) -> anyhow::Result<Psbt> {
    spend_from(
        &[(descriptor, 0), (descriptor, 1)],
        (foreign_script(1), 90_000_000),
    )
}

/// Spends a coin of 1 BTC from each of the addresses, with their key origins.
fn spend_from(
    addresses: &[(&OutputDescriptor, u32)],
    output: (ScriptBuf, u64),
) -> anyhow::Result<Psbt> {
    let derived = addresses
        .iter()
        .map(|(descriptor, index)| descriptor.at_derivation_index(*index))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let coins = derived.iter().map(|d| (d.script_pubkey(), 100_000_000));
    let mut psbt = spend(coins.collect(), vec![output])?;
    for (index, descriptor) in derived.iter().enumerate() {
        psbt.update_input_with_descriptor(index, descriptor)?;
    }
    Ok(psbt)
}

#[test]
fn master_origins_sign_once_per_input_and_count_only_additions() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let mut psbt = two_coins(&wallet, &secp)?;
    let (_, origin) = psbt.inputs[0].bip32_derivation.first_key_value().unwrap();
    assert_eq!(origin.0, wallet.master_fingerprint);
    assert_eq!(wallet.sign_psbt(&mut psbt, &secp)?, 2);
    assert_eq!(signed_inputs(&psbt), [true, true]);
    assert_eq!(wallet.sign_psbt(&mut psbt, &secp)?, 0);

    // A second map entry can name the same key origin. The CLI must still
    // recognize a re-sign, counting each actual signing key once per input.
    let (other, _) = psbt.inputs[1].bip32_derivation.first_key_value().unwrap();
    let other = *other;
    let origins = &mut psbt.inputs[0].bip32_derivation;
    origins.insert(other, origins.values().next().unwrap().clone());
    let mut request = SigningPsbt::from_bytes(&psbt.serialize())?;
    assert_eq!(request.sign(&wallet, &secp)?, 2);
    assert_eq!(request.serialize(), psbt.serialize());
    Ok(())
}

// Convert the test's v0 PSBT while leaving its shared key-value records intact.
fn v2_for(psbt: &Psbt, flags: u8) -> anyhow::Result<Vec<u8>> {
    v2_with(psbt, Some(flags))
}

/// Like `v2_for`, optionally without the modifiable flags.
fn v2_with(psbt: &Psbt, flags: Option<u8>) -> anyhow::Result<Vec<u8>> {
    let mut bytes = b"psbt\xff".to_vec();
    let field = |bytes: &mut Vec<u8>, key, value: Vec<u8>| {
        bytes.extend([1, key]);
        value.consensus_encode(bytes).unwrap();
    };
    let tx = &psbt.unsigned_tx;
    field(&mut bytes, 0xfb, serialize(&2u32));
    field(&mut bytes, 0x02, serialize(&tx.version));
    field(&mut bytes, 0x03, serialize(&tx.lock_time));
    field(&mut bytes, 0x04, serialize(&VarInt::from(tx.input.len())));
    field(&mut bytes, 0x05, serialize(&VarInt::from(tx.output.len())));
    if let Some(flags) = flags {
        field(&mut bytes, 0x06, vec![flags]);
    }

    let v0 = psbt.serialize();
    let mut original = &v0[5..];
    assert_eq!(Vec::<u8>::consensus_decode(&mut original)?, [0]);
    Vec::<u8>::consensus_decode(&mut original)?;
    let fields = std::iter::once(vec![])
        .chain(tx.input.iter().map(|i| {
            vec![
                (0x0e, serialize(&i.previous_output.txid)),
                (0x0f, serialize(&i.previous_output.vout)),
                (0x10, serialize(&i.sequence)),
            ]
        }))
        .chain(tx.output.iter().map(|o| {
            vec![
                (0x03, serialize(&o.value.to_sat())),
                (0x04, o.script_pubkey.to_bytes()),
            ]
        }));
    for map_fields in fields {
        for (key, value) in map_fields {
            field(&mut bytes, key, value);
        }
        let start = original;
        while !Vec::<u8>::consensus_decode(&mut original)?.is_empty() {
            Vec::<u8>::consensus_decode(&mut original)?;
        }
        bytes.extend_from_slice(&start[..start.len() - original.len()]);
    }
    assert!(original.is_empty());
    Ok(bytes)
}

fn signed_inputs(psbt: &Psbt) -> Vec<bool> {
    psbt.inputs
        .iter()
        .map(|i| {
            !i.partial_sigs.is_empty() || i.tap_key_sig.is_some() || !i.tap_script_sigs.is_empty()
        })
        .collect()
}

fn assert_refused(
    psbt: &mut Psbt,
    wallet: &SingleSigWalletDescriptionV0,
    secp: &Secp256k1<All>,
    says: &[&str],
) {
    let mut v2 = SigningPsbt::from_bytes(&v2_for(psbt, 0).unwrap()).unwrap();
    let v2_error = v2
        .sign(wallet, secp)
        .expect_err("v2 signing must be refused");
    let error = wallet
        .sign_psbt(psbt, secp)
        .expect_err("v0 signing must be refused")
        .to_string();
    assert_eq!(v2_error.to_string(), error);
    for text in says {
        assert!(error.contains(text), "{text:?} isn't in: {error}");
    }
    assert_eq!(signed_inputs(psbt), [false, false]);
    assert_eq!(signed_inputs(v2.as_psbt()), [false, false]);
}

#[test]
fn test_refuses_mismatched_input_scripts() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let mut psbt = two_coins(&wallet, &secp)?;
    let witness_error = ["Input 1", "witness_script that doesn't match"];
    psbt.inputs[1].witness_script = Some(foreign_script(2));
    assert_refused(&mut psbt, &wallet, &secp, &witness_error);

    let redeem_script = foreign_script(3).to_p2wsh();
    psbt.inputs[1].redeem_script = Some(redeem_script.clone());
    assert_refused(
        &mut psbt,
        &wallet,
        &secp,
        &["Input 1", "redeem_script that doesn't match"],
    );

    let input = &mut psbt.inputs[1];
    let previous = input.non_witness_utxo.as_mut().unwrap();
    previous.output[0].script_pubkey = redeem_script.to_p2sh();
    psbt.unsigned_tx.input[1].previous_output.txid = previous.compute_txid();
    input.witness_utxo = Some(previous.output[0].clone());
    assert_refused(&mut psbt, &wallet, &secp, &witness_error);
    Ok(())
}

#[test]
fn test_signs_with_foreign_nested_p2wsh_without_redeem_script() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let mut psbt = two_coins(&wallet, &secp)?;
    let witness_script = ScriptBuf::builder().push_int(1).into_script();
    let mut previous = psbt.inputs[1].non_witness_utxo.take().unwrap();
    previous.output[0].script_pubkey = witness_script.to_p2wsh().to_p2sh();
    psbt.unsigned_tx.input[1].previous_output.txid = previous.compute_txid();
    psbt.inputs[1] = Input {
        witness_utxo: Some(previous.output[0].clone()),
        non_witness_utxo: Some(previous),
        witness_script: Some(witness_script),
        ..Default::default()
    };

    wallet.sign_psbt(&mut psbt, &secp)?;
    assert_eq!(signed_inputs(&psbt), [true, false]);
    Ok(())
}

#[test]
fn test_refuses_no_outputs() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let mut psbt = two_coins(&wallet, &secp)?;
    psbt.outputs.clear();
    psbt.unsigned_tx.output.clear();
    assert_refused(&mut psbt, &wallet, &secp, &["The PSBT has no outputs"]);
    Ok(())
}

#[test]
fn test_refuses_unproven_input_amounts() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let mut honest = two_coins(&wallet, &secp)?;
    // The second input belongs to somebody else
    honest.inputs[1].bip32_derivation.clear();
    type Lie = (&'static str, fn(&mut Input));
    let lies: [Lie; 3] = [
        ("doesn't include its full previous transaction", |i| {
            i.non_witness_utxo = None
        }),
        ("includes the wrong previous transaction", |i| {
            i.non_witness_utxo.as_mut().unwrap().output[0].value += Amount::ONE_SAT
        }),
        ("has a script in witness_utxo that differs", |i| {
            i.witness_utxo.as_mut().unwrap().script_pubkey = foreign_script(9)
        }),
    ];
    for index in 0..2 {
        let mut honest = honest.clone();
        honest.inputs[index].sighash_type = Some(bitcoin::TapSighashType::Default.into());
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
    let mut psbt = honest.clone();
    psbt.unsigned_tx.input[1] = psbt.unsigned_tx.input[0].clone();
    psbt.inputs[1] = psbt.inputs[0].clone();
    let problem = "Input 1 (";
    assert_refused(
        &mut psbt,
        &wallet,
        &secp,
        &[problem, "same output as input 0"],
    );
    let mut psbt = honest.clone();
    psbt.inputs[1].sighash_type = Some(bitcoin::EcdsaSighashType::None.into());
    assert_refused(&mut psbt, &wallet, &secp, &["only SIGHASH_ALL"]);

    // The full previous transaction is enough by itself
    honest.inputs[0].witness_utxo = None;
    assert_eq!(verified_fee(&honest)?, Amount::from_sat(110_000_000));
    wallet.sign_psbt(&mut honest, &secp)?;
    assert_eq!(signed_inputs(&honest), [true, false]);
    Ok(())
}

#[test]
fn test_accepts_sighash_default_only_on_taproot_inputs() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let mut honest = two_coins(&wallet, &secp)?;
    // The second input belongs to somebody else
    honest.inputs[1].bip32_derivation.clear();
    let default = Some(bitcoin::TapSighashType::Default.into());
    for index in 0..2 {
        let mut psbt = honest.clone();
        psbt.inputs[index].sighash_type = default;
        assert_eq!(verified_fee(&psbt)?, Amount::from_sat(110_000_000));
        let input = format!("Input {index} (");
        let problem =
            "sighash type 0x00 (SIGHASH_DEFAULT), which frozenkrill accepts only on Taproot";
        assert_refused(&mut psbt, &wallet, &secp, &[&input, problem]);
    }

    let mut psbt = honest;
    let input = &mut psbt.inputs[1];
    let previous = input.non_witness_utxo.as_mut().unwrap();
    previous.output[0].script_pubkey = foreign_taproot();
    psbt.unsigned_tx.input[1].previous_output.txid = previous.compute_txid();
    input.witness_utxo = Some(previous.output[0].clone());
    input.sighash_type = default;
    let mut v2 = SigningPsbt::from_bytes(&v2_for(&psbt, 0)?)?;
    v2.sign(&wallet, &secp)?;
    wallet.sign_psbt(&mut psbt, &secp)?;
    assert_eq!(signed_inputs(&psbt), [true, false]);
    assert_eq!(signed_inputs(v2.as_psbt()), [true, false]);
    Ok(())
}

#[test]
fn fee_of_claimed_taproot_coins_needs_signatures_that_commit_to_them() -> anyhow::Result<()> {
    use bitcoin::TapSighashType as Type;
    let coin = || (foreign_taproot(), 1000);
    let mut psbt = spend(vec![coin(), coin()], vec![(foreign_script(1), 1500)])?;
    for input in &mut psbt.inputs {
        input.non_witness_utxo = None;
    }
    // Two coins with the same transaction ID would be a duplicate
    psbt.unsigned_tx.input[1].previous_output.vout = 1;
    for sighash_type in [None, Some(Type::Default), Some(Type::All)] {
        psbt.inputs[1].sighash_type = sighash_type.map(Into::into);
        assert_eq!(verified_fee(&psbt)?, Amount::from_sat(500));
    }
    for sighash_type in [Type::AllPlusAnyoneCanPay, Type::None, Type::Single] {
        psbt.inputs[1].sighash_type = Some(sighash_type.into());
        let error = verified_fee(&psbt)
            .expect_err("must be refused")
            .to_string();
        assert!(error.contains("Input 1 requests sighash type"), "{error}");
    }
    Ok(())
}

/// Whether miniscript, which computes the sighashes itself, accepts every signature for the
/// outputs that the PSBT says it spends.
fn verifies(mut psbt: Psbt, secp: &Secp256k1<All>) -> bool {
    psbt.finalize_mut(secp).is_ok() && psbt.extract(secp).is_ok()
}

#[test]
fn taproot_key_path_signs_v0_and_v2() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?;
    let mut unsigned = two_coins(&wallet, &secp)?;
    // Without previous transactions, and with both sighash types that commit to everything
    for input in &mut unsigned.inputs {
        input.non_witness_utxo = None;
    }
    unsigned.inputs[1].sighash_type = Some(bitcoin::TapSighashType::All.into());
    let change = wallet.change_singlesig_output_descriptor()?;
    unsigned.unsigned_tx.output[0].script_pubkey = change.at_derivation_index(3)?.script_pubkey();
    unsigned.update_output_with_descriptor(0, &change.at_derivation_index(3)?)?;

    let mut v0 = unsigned.clone();
    assert_eq!(wallet.sign_psbt(&mut v0, &secp)?, 2);
    let sizes = v0
        .inputs
        .iter()
        .map(|i| i.tap_key_sig.unwrap().to_vec().len());
    assert_eq!(sizes.collect::<Vec<_>>(), [64, 65]);
    assert!(verifies(v0.clone(), &secp));
    // The rule for witness-only inputs rests on this: a false amount for one input invalidates the
    // signatures of both.
    let mut lied_to = unsigned.clone();
    lied_to.inputs[1].witness_utxo.as_mut().unwrap().value += Amount::ONE_SAT;
    assert_eq!(wallet.sign_psbt(&mut lied_to, &secp)?, 2);
    for lied in 0..2 {
        let mut psbt = v0.clone();
        psbt.inputs[lied].tap_key_sig = lied_to.inputs[lied].tap_key_sig;
        assert!(!verifies(psbt, &secp), "input {lied}");
    }

    // Signing again replaces the signatures without counting additions
    let mut v2 = SigningPsbt::from_bytes(&v2_for(&unsigned, 0xff)?)?;
    for _ in 0..2 {
        assert_eq!(v2.sign(&wallet, &secp)?, 2);
        let reread = SigningPsbt::from_bytes(&v2.serialize())?;
        assert_eq!(reread.version(), 2);
        assert_eq!(&reread.as_psbt().inputs, &v2.as_psbt().inputs);
        assert!(verifies(reread.as_psbt().clone(), &secp));
        // Everything but the signatures and the locked flags survives
        let mut stripped = reread.as_psbt().clone();
        for input in &mut stripped.inputs {
            input.tap_key_sig = None;
        }
        assert_eq!(stripped, unsigned);
    }
    assert_eq!(wallet.sign_psbt(&mut v0, &secp)?, 0);
    Ok(())
}

#[test]
fn v2_keeps_every_taproot_field() -> anyhow::Result<()> {
    use bitcoin::taproot::{LeafVersion, TaprootBuilder};
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?;
    let mut psbt = two_coins(&wallet, &secp)?;
    let mut signed = psbt.clone();
    wallet.sign_psbt(&mut signed, &secp)?;
    // The second input is somebody else's script path, already signed
    let signature = signed.inputs[1].tap_key_sig.unwrap();
    let input = &mut psbt.inputs[1];
    let key = input.tap_internal_key.unwrap();
    let script = ScriptBuf::builder().push_int(1).into_script();
    let tree = TaprootBuilder::new().add_leaf(0, script.clone())?;
    let spend_info = tree.clone().finalize(&secp, key).unwrap();
    let leaf = (script.clone(), LeafVersion::TapScript);
    let hash = script.tapscript_leaf_hash();
    input.tap_key_sig = Some(signature);
    input.tap_script_sigs.insert((key, hash), signature);
    let control = spend_info.control_block(&leaf).unwrap();
    input.tap_scripts.insert(control, leaf);
    input.tap_key_origins.get_mut(&key).unwrap().0 = vec![hash];
    input.tap_merkle_root = spend_info.merkle_root();
    let origins = input.tap_key_origins.clone();
    psbt.outputs[0].tap_internal_key = Some(key);
    psbt.outputs[0].tap_tree = Some(tree.try_into()?);
    psbt.outputs[0].tap_key_origins = origins;

    let mut v2 = SigningPsbt::from_bytes(&v2_for(&psbt, 0)?)?;
    assert_eq!(v2.sign(&wallet, &secp)?, 1);
    let reread = SigningPsbt::from_bytes(&v2.serialize())?;
    assert_eq!(reread.as_psbt().inputs[1], psbt.inputs[1]);
    assert_eq!(reread.as_psbt().outputs, psbt.outputs);
    assert!(reread.as_psbt().inputs[0].tap_key_sig.is_some());
    Ok(())
}

#[test]
fn v2_rewrites_only_the_taproot_signatures_it_makes() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?;
    let mut psbt = two_coins(&wallet, &secp)?;
    let mut signed = psbt.clone();
    wallet.sign_psbt(&mut signed, &secp)?;
    // Another signer wrote DEFAULT as a 65th byte, which BIP 341 forbids but the parser accepts
    let malformed = |input: &Input| [&input.tap_key_sig.unwrap().to_vec()[..], &[0]].concat();
    let tap_key_sig = Key {
        type_value: 0x13,
        key: vec![],
    };
    for (input, signed) in psbt.inputs.iter_mut().zip(&signed.inputs) {
        let record = (tap_key_sig.clone(), malformed(signed));
        input.unknown.extend([record]);
    }
    psbt.inputs[1].tap_key_origins.clear();

    let mut v2 = SigningPsbt::from_bytes(&v2_for(&psbt, 0)?)?;
    assert_eq!(v2.sign(&wallet, &secp)?, 1);
    let bytes = v2.serialize();
    let holds = |value: &[u8]| {
        let record = [&[1, 0x13, value.len() as u8], value].concat();
        bytes.windows(record.len()).any(|window| window == record)
    };
    // Ours is replaced, theirs keeps its bytes
    let ours = v2.as_psbt().inputs[0].tap_key_sig.unwrap();
    assert_ne!(Some(ours), signed.inputs[0].tap_key_sig);
    assert!(holds(&ours.to_vec()));
    assert!(!holds(&malformed(&signed.inputs[0])));
    assert!(holds(&malformed(&signed.inputs[1])));
    Ok(())
}

#[test]
fn taproot_signs_only_keys_proven_to_be_ours() -> anyhow::Result<()> {
    use bitcoin::{TapNodeHash, hashes::Hash, taproot::TapLeafHash};
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?;
    let honest = two_coins(&wallet, &secp)?;
    let theirs = two_coins(&wallet_of(SEEDS[1], ScriptType::Taproot, &secp)?, &secp)?;
    let ours_at_0 = honest.inputs[0].clone();
    let theirs = theirs.inputs[1].clone();
    let use_origins_of = |input: &mut Input, other: &Input| {
        input.tap_internal_key = other.tap_internal_key;
        input.tap_key_origins = other.tap_key_origins.clone();
    };
    type Lie<'a> = (&'static str, &'static str, Box<dyn Fn(&mut Input) + 'a>);
    let lies: [Lie; 8] = [
        (
            "another of our keys",
            "its Taproot internal key doesn't match the output",
            Box::new(|i| use_origins_of(i, &ours_at_0)),
        ),
        (
            "a foreign key claimed as ours",
            "its Taproot internal key doesn't match the output",
            Box::new(|i| {
                let origin = i.tap_key_origins.values().next().unwrap().clone();
                use_origins_of(i, &theirs);
                *i.tap_key_origins.values_mut().next().unwrap() = origin;
            }),
        ),
        (
            "our key at another path",
            "the wallet has another key than",
            Box::new(|i| {
                let other = ours_at_0.tap_key_origins.values().next().unwrap().clone();
                *i.tap_key_origins.values_mut().next().unwrap() = other;
            }),
        ),
        (
            "a merkle root",
            "its Taproot internal key doesn't match the output",
            Box::new(|i| i.tap_merkle_root = Some(TapNodeHash::all_zeros())),
        ),
        (
            "a script-path key",
            "the PSBT doesn't include it as a BIP 342 script",
            Box::new(|i| {
                let (leaves, _) = i.tap_key_origins.values_mut().next().unwrap();
                leaves.push(TapLeafHash::all_zeros());
            }),
        ),
        (
            "no internal key",
            "isn't the Taproot internal key",
            Box::new(|i| i.tap_internal_key = None),
        ),
        (
            "no key origin",
            "doesn't have the origin of its key",
            Box::new(|i| i.tap_key_origins.clear()),
        ),
        (
            "a path too deep to derive",
            "at the path 0/0/0/0/0/0/0/0/0/0/...",
            Box::new(|i| {
                let (_, (_, path)) = i.tap_key_origins.values_mut().next().unwrap();
                *path = vec![ChildNumber::from(0); 256].into();
            }),
        ),
    ];
    for (name, says, lie) in lies {
        let mut psbt = honest.clone();
        lie(&mut psbt.inputs[1]);
        let preview = SigningPsbt::from_bytes(&psbt.serialize())?.preview(&wallet, &secp)?;
        assert_eq!((preview.signed, preview.notes.len()), (1, 1), "{name}");
        let note = &preview.notes[0];
        assert!(note.starts_with("Input 1 can't be signed: "), "{note}");
        assert!(note.contains(says), "{name}: {note}");
        assert_eq!(wallet.sign_psbt(&mut psbt, &secp)?, 1, "{name}");
        assert_eq!(signed_inputs(&psbt), [true, false], "{name}");
    }

    // With our key data, a foreign output stays unsigned, but one that also commits to scripts is
    // ours to spend by the key path.
    let root = TapNodeHash::all_zeros();
    let key = honest.inputs[1].tap_internal_key.unwrap();
    let with_scripts = ScriptBuf::new_p2tr(&secp, key, Some(root));
    for (script, merkle_root, ours) in [
        (foreign_taproot(), None, false),
        (with_scripts, Some(root), true),
    ] {
        let mut psbt = honest.clone();
        let previous = psbt.inputs[1].non_witness_utxo.as_mut().unwrap();
        previous.output[0].script_pubkey = script;
        psbt.unsigned_tx.input[1].previous_output.txid = previous.compute_txid();
        psbt.inputs[1].witness_utxo = Some(previous.output[0].clone());
        psbt.inputs[1].tap_merkle_root = merkle_root;
        wallet.sign_psbt(&mut psbt, &secp)?;
        assert_eq!(signed_inputs(&psbt), [true, ours]);
    }
    Ok(())
}

#[test]
fn preview_tells_what_the_wallet_would_sign() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let ours = wallet(SEEDS[0], &secp)?;
    let own = ours.receiving_singlesig_output_descriptor()?.into();
    let stranger = wallet(SEEDS[1], &secp)?;
    let theirs = stranger.receiving_singlesig_output_descriptor()?.into();
    let multisig = multisig_of(ScriptType::SegwitNative, &[], &secp)?;
    let coins = [
        (&own, 0),
        (&own, 1),
        (&own, 2),
        (&theirs, 0),
        (&multisig.receiving_descriptor, 0),
    ];
    let mut psbt = spend_from(&coins, (foreign_script(1), 90_000_000))?;
    psbt.inputs[1].bip32_derivation.clear();
    let (_, path) = psbt.inputs[2].bip32_derivation.values_mut().next().unwrap();
    *path = "84'/1'/0'/0/7".parse()?;
    let mut request = SigningPsbt::from_bytes(&psbt.serialize())?;
    let says = [
        "Input 1 can't be signed: the PSBT doesn't have the origin".to_string(),
        "Input 2 can't be signed: the wallet has another key than".into(),
        format!(
            "Input 3 can't be signed: it needs a key of {}",
            stranger.master_fingerprint
        ),
        "Input 4 doesn't spend one of this wallet's own addresses".into(),
    ];
    for added in [2, 0] {
        let preview = request.preview(&ours, &secp)?;
        assert_eq!((preview.signed, preview.added), (2, added));
        assert_eq!(preview.notes.len(), says.len());
        for (note, says) in preview.notes.iter().zip(&says) {
            assert!(note.starts_with(says), "{note}");
        }
        let signed = signed_inputs(request.as_psbt());
        assert_eq!(signed, [added == 0, false, false, false, added == 0]);
        request.sign(&ours, &secp)?;
    }
    // The multisig signs none but its own coins
    let multisig = multisig_of(ScriptType::SegwitNative, &[0, 1], &secp)?;
    let preview = request.preview(&multisig, &secp)?;
    assert_eq!((preview.signed, preview.added), (2, 1));
    assert_eq!(
        preview.notes[0],
        "Input 0 can't be signed: it doesn't belong to the opened wallet"
    );
    psbt.inputs[4].bip32_derivation.clear();
    let preview = SigningPsbt::from_bytes(&psbt.serialize())?.preview(&multisig, &secp)?;
    assert_eq!(
        preview.notes[4],
        "Input 4 can't be signed: the PSBT names no key of this wallet for it"
    );
    // Endless problems would push the outputs off the screen
    let endless: DerivationPath = vec![ChildNumber::from(0); 10_000].into();
    for i in 1..=9 {
        let key = SecretKey::from_slice(&[i; 32])?.public_key(&secp);
        let origin = (ours.master_fingerprint, endless.clone());
        psbt.inputs[0].bip32_derivation.insert(key, origin);
    }
    let preview = SigningPsbt::from_bytes(&psbt.serialize())?.preview(&ours, &secp)?;
    let note = &preview.notes[0];
    assert!(note.starts_with("Input 0 lacks a signature: the path 0/0/"));
    assert!(
        note.ends_with("and 6 more problems") && note.len() < 600,
        "{note}"
    );
    Ok(())
}

/// Signs with some of the signers of the Taproot multisig, and returns the number of signatures.
fn sign_with(
    psbt: &mut SigningPsbt,
    loaded: &[usize],
    secp: &Secp256k1<All>,
) -> anyhow::Result<usize> {
    psbt.sign(&multisig_of(ScriptType::Taproot, loaded, secp)?, secp)
}

/// Signs with every loaded signer, a hybrid by one of its paths.
fn sign_by(
    path: SpendPath,
    psbt: &mut SigningPsbt,
    wallet: &MultiSigWalletDescriptionV0,
    secp: &Secp256k1<All>,
) -> anyhow::Result<usize> {
    match (wallet.script_type, path) {
        (ScriptType::TaprootMusig2, SpendPath::Script) => psbt.sign_musig2_script(wallet, secp),
        _ => psbt.sign(wallet, secp),
    }
}

#[test]
fn taproot_multisig_signs_by_script_path_in_v0_and_v2() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let requests = [ScriptType::Taproot, ScriptType::TaprootMusig2].map(|script_type| {
        let mut unsigned = match script_type {
            ScriptType::TaprootMusig2 => musig2_spend((2, 3), &secp)?,
            _ => two_coins_of(&multisig_of(script_type, &[], &secp)?.receiving_descriptor)?,
        };
        for input in &mut unsigned.inputs {
            input.non_witness_utxo = None;
        }
        unsigned.inputs[1].sighash_type = Some(bitcoin::TapSighashType::All.into());
        let v2 = v2_for(&unsigned, 0xff)?;
        anyhow::Ok([
            (script_type, unsigned.serialize(), false),
            (script_type, v2, true),
        ])
    });
    let requests = requests.into_iter().collect::<anyhow::Result<Vec<_>>>()?;
    for (script_type, bytes, is_v2) in requests.concat() {
        let unsigned = SigningPsbt::from_bytes(&bytes)?.as_psbt().clone();
        // Two signers one after the other, two at once, and a signer's own wallet at the end
        for sessions in [&[&[0][..], &[2]][..], &[&[1, 2]], &[&[0]]] {
            let mut psbt = SigningPsbt::from_bytes(&bytes)?;
            let mut signers = 0;
            for loaded in sessions {
                assert!(!verifies(psbt.as_psbt().clone(), &secp));
                // Signing again replaces the signatures and adds none
                for _ in 0..2 {
                    let wallet = multisig_of(script_type, loaded, &secp)?;
                    let made = sign_by(SpendPath::Script, &mut psbt, &wallet, &secp)?;
                    assert_eq!(made, 2 * loaded.len());
                    if is_v2 {
                        // Nothing can be added to the transaction anymore
                        let expected = v2_for(psbt.as_psbt(), 0xfc)?;
                        let expected = SigningPsbt::from_bytes(&expected)?;
                        assert_eq!(psbt.serialize(), expected.serialize());
                    }
                    psbt = SigningPsbt::from_bytes(&psbt.serialize())?;
                }
                signers += loaded.len();
                for input in &psbt.as_psbt().inputs {
                    assert_eq!(input.tap_script_sigs.len(), signers);
                    assert_eq!(input.tap_key_sig, None);
                }
            }
            if signers == 1 {
                let alone = wallet_of(SEEDS[1], ScriptType::Taproot, &secp)?;
                assert_eq!(psbt.sign(&alone, &secp)?, 2);
            }
            // Everything but the signatures survives
            let mut stripped = psbt.as_psbt().clone();
            for input in &mut stripped.inputs {
                input.tap_script_sigs.clear();
            }
            assert_eq!(stripped, unsigned);

            // The finalizer builds the witness, and extracting checks its signatures
            let mut signed = psbt.as_psbt().clone();
            signed
                .finalize_mut(&secp)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let tx = signed.extract(&secp)?;
            for ((input, original), size) in tx.input.iter().zip(&unsigned.inputs).zip([64, 65]) {
                let (control, (script, _)) = original.tap_scripts.first_key_value().unwrap();
                let witness = input.witness.to_vec();
                let [signatures @ .., witness_script, witness_control] = &witness[..] else {
                    panic!("short witness");
                };
                assert_eq!(witness_script, script.as_bytes());
                assert_eq!(*witness_control, control.serialize());
                let mut sizes: Vec<_> = signatures.iter().map(Vec::len).collect();
                sizes.sort();
                assert_eq!(sizes, [0, size, size]);
            }
        }
    }
    Ok(())
}

/// Anybody who knows the public keys of a signer can ask a multisig session for a signature that
/// spends the signer's other coins, with real change of the multisig as the only output.
#[test]
fn multisig_never_signs_the_other_coins_of_its_signers() -> anyhow::Result<()> {
    use ScriptType::{SegwitNative, Taproot, TaprootMusig2};
    let secp = get_secp(&mut rand::rng());
    for (script_type, required, path) in [
        (SegwitNative, 2, SpendPath::Script),
        (Taproot, 2, SpendPath::Script),
        (TaprootMusig2, 2, SpendPath::Key),
        (TaprootMusig2, 1, SpendPath::Key),
        (TaprootMusig2, 1, SpendPath::Script),
    ] {
        let multisig = match script_type {
            TaprootMusig2 => musig2_of((required, 2), &[0, 1], &secp)?,
            _ => multisig_of(script_type, &[0, 1], &secp)?,
        };
        // The two signers make a single signature with MuSig2
        let each = if path == SpendPath::Key { 1 } else { 2 };
        let (receiving, change) = (&multisig.receiving_descriptor, &multisig.change_descriptor);
        let to_change = (change.at_derivation_index(2)?.script_pubkey(), 90_000_000);
        // One signature of the first signer is enough for all of these
        let bip84 = wallet_of(SEEDS[0], SegwitNative, &secp)?;
        let bip86 = wallet_of(SEEDS[0], Taproot, &secp)?;
        let of_two = MultisigType::new(1, 2)?;
        for (name, theirs) in [
            (
                "BIP 84",
                bip84.receiving_singlesig_output_descriptor()?.into(),
            ),
            (
                "BIP 86",
                bip86.receiving_singlesig_output_descriptor()?.into(),
            ),
            (
                "another SegWit multisig",
                multisig_with(of_two, SegwitNative, &[], &secp)?.receiving_descriptor,
            ),
            (
                "another Taproot multisig",
                multisig_with(of_two, Taproot, &[], &secp)?.receiving_descriptor,
            ),
            (
                "another MuSig2 multisig",
                musig2_of((3, 3), &[], &secp)?.receiving_descriptor,
            ),
            (
                // It has the same aggregate key as the hybrid here
                "MuSig2 without the script",
                musig2_of((2, 2), &[], &secp)?.receiving_descriptor,
            ),
            (
                "another hybrid",
                musig2_of((2, 3), &[], &secp)?.receiving_descriptor,
            ),
        ] {
            if theirs == multisig.receiving_descriptor {
                continue;
            }
            for index in [0, 150] {
                let coin = (&theirs, index);
                let alone = spend_from(&[coin], to_change.clone())?;
                let mixed = [(receiving, 3), coin, (change, 150)];
                let mixed = spend_from(&mixed, to_change.clone())?;
                for (psbt, expected) in [(&alone, &[false][..]), (&mixed, &[true, false, true][..])]
                {
                    let label = format!(
                        "{name} {index} with a {required} {script_type} multisig, {path:?}"
                    );
                    let signatures = each * expected.iter().filter(|ours| **ours).count();
                    for bytes in [psbt.serialize(), v2_for(psbt, 0)?] {
                        let mut request = SigningPsbt::from_bytes(&bytes)?;
                        let made = sign_by(path, &mut request, &multisig, &secp)?;
                        assert_eq!(made, signatures, "{label}");
                        assert_eq!(signed_inputs(request.as_psbt()), expected, "{label}");
                    }
                    let mut request = SigningPsbt::from_bytes(&psbt.serialize())?;
                    sign_by(path, &mut request, &multisig, &secp)?;
                    let mut psbt = request.as_psbt().clone();
                    let theirs = match name {
                        "another MuSig2 multisig" => Some(musig2_of((3, 3), &[0, 1, 2], &secp)?),
                        "MuSig2 without the script" => Some(musig2_of((2, 2), &[0, 1], &secp)?),
                        _ => None,
                    };
                    if let Some(theirs) = theirs {
                        assert_eq!(theirs.sign_psbt(&mut psbt, &secp)?, 1, "{label}");
                        continue;
                    }
                    // The request is good: the signer's own wallet accepts it
                    let made = bip84.sign_psbt(&mut psbt, &secp)?;
                    // It also knows its key in the script of a hybrid that was signed by the key path
                    let in_scripts = if (required, path) == (1, SpendPath::Key) {
                        signatures
                    } else {
                        0
                    };
                    assert_eq!(made, 1 + in_scripts, "{label}");
                    assert!(signed_inputs(&psbt).iter().all(|signed| *signed));
                }
            }
        }
    }
    Ok(())
}

#[test]
fn multisig_finds_its_coins_behind_forged_origins() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    for (script_type, required) in [
        (ScriptType::SegwitNative, 2),
        (ScriptType::Taproot, 2),
        (ScriptType::TaprootMusig2, 2),
        (ScriptType::TaprootMusig2, 1),
    ] {
        let multisig = match script_type {
            ScriptType::TaprootMusig2 => musig2_of((required, 2), &[0, 1], &secp)?,
            _ => multisig_of(script_type, &[0], &secp)?,
        };
        let coin = (&multisig.receiving_descriptor, 50);
        let mut psbt = spend_from(&[coin], (foreign_script(1), 1))?;
        // More indexes than are tried, all below the real one
        for index in 0..16 {
            let key = SecretKey::from_slice(&[index + 1; 32])?;
            let key = PublicKey::from_secret_key(&secp, &key);
            let origin = (Default::default(), format!("0/{index}").parse()?);
            let input = &mut psbt.inputs[0];
            if script_type != ScriptType::SegwitNative {
                let key = key.x_only_public_key().0;
                input.tap_key_origins.insert(key, (vec![], origin));
            } else {
                input.bip32_derivation.insert(key, origin);
            }
        }
        assert_eq!(multisig.sign_psbt(&mut psbt, &secp)?, 1, "{script_type}");
    }
    Ok(())
}

/// The MuSig2 fields of an input that name the key in its output, of one type.
fn musig2_fields(psbt: &Psbt, input: usize, type_value: u8) -> Vec<Key> {
    let input = &psbt.inputs[input];
    let output = &input
        .witness_utxo
        .as_ref()
        .unwrap()
        .script_pubkey
        .as_bytes()[2..];
    let fields = input.unknown.keys().filter(|key| {
        key.type_value == type_value && key.key.len() == 66 && &key.key[34..] == output
    });
    fields.cloned().collect()
}

/// The aggregate key of the first test seeds.
fn aggregate_of(n: usize, secp: &Secp256k1<All>) -> anyhow::Result<AggregateKey> {
    let keys = SEEDS[..n].iter().map(|seed| {
        let signer = wallet_of(seed, ScriptType::TaprootMusig2, secp)?;
        match signer.receiving_multisig_public_descriptor() {
            DescriptorPublicKey::XPub(key) => Ok(key.xkey.public_key),
            other => anyhow::bail!("not an extended key: {other}"),
        }
    });
    AggregateKey::new(keys.collect::<anyhow::Result<_>>()?)
}

fn field(type_value: u8, keys: &[PublicKey]) -> Key {
    let key = keys.iter().flat_map(PublicKey::serialize).collect();
    Key { type_value, key }
}

/// Spends the receiving address 0 and the change address 130 of a MuSig2 multisig. There are also
/// nonces and signatures for the keys of somebody else, and for a script.
fn musig2_spend(of: (u32, u32), secp: &Secp256k1<All>) -> anyhow::Result<Psbt> {
    let wallet = musig2_of(of, &[], secp)?;
    let coins = [
        (&wallet.receiving_descriptor, 0),
        (&wallet.change_descriptor, 130),
    ];
    let mut psbt = spend_from(&coins, (foreign_script(1), 90_000_000))?;
    psbt.inputs[1].sighash_type = Some(bitcoin::TapSighashType::All.into());
    let aggregate = aggregate_of(of.1 as usize, secp)?;
    let participants = field(0, aggregate.participants()).key;
    let [first, second] = [[1; 32], [2; 32]]
        .map(|key| PublicKey::from_secret_key(secp, &SecretKey::from_slice(&key).unwrap()));
    for input in &mut psbt.inputs {
        input.non_witness_utxo = None;
        let fields = &mut input.unknown;
        fields.insert(field(0x1a, &[aggregate.public_key()]), participants.clone());
        for (type_value, size) in [(0x1b, 66), (0x1c, 32)] {
            let mut foreign = field(type_value, &[first, second]);
            fields.insert(foreign.clone(), vec![9; size]);
            foreign.key.extend([8; 32]);
            fields.insert(foreign, vec![9; size]);
        }
    }
    let of_output = field(0, &[first, second]).key;
    psbt.outputs[0]
        .unknown
        .insert(field(0x08, &[first]), of_output);
    Ok(psbt)
}

fn signed(round: SecondRound) -> (usize, usize) {
    match round {
        SecondRound::Signed { signed, complete } => (signed, complete),
        SecondRound::Incomplete(_, problem) => panic!("{problem:#}"),
    }
}

fn incomplete<'a>(round: SecondRound<'a>, says: &str) -> Ceremony<'a> {
    match round {
        SecondRound::Signed { .. } => panic!("signed, but expected: {says}"),
        SecondRound::Incomplete(ceremony, problem) => {
            assert!(format!("{problem:#}").contains(says), "{problem:#}");
            *ceremony
        }
    }
}

#[test]
fn musig2_signs_in_one_or_two_rounds_in_v0_and_v2() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    for (of, sessions) in [
        ((2, 2), &[&[0, 1][..]][..]),
        ((3, 3), &[&[0, 1, 2]]),
        ((2, 2), &[&[0], &[1]]),
        ((3, 3), &[&[2], &[0, 1]]),
        ((3, 3), &[&[1], &[0], &[2]]),
        // All of them sign for a hybrid too
        ((2, 3), &[&[0, 1, 2]]),
        ((1, 2), &[&[0], &[1]]),
        ((2, 3), &[&[1], &[0, 2]]),
    ] {
        let unsigned = musig2_spend(of, &secp)?;
        for (bytes, flags) in [
            (unsigned.serialize(), None),
            (v2_for(&unsigned, 0xff)?, Some(0xff)),
        ] {
            let assert_flags = |psbt: &SigningPsbt, expected| -> anyhow::Result<()> {
                // The same fields after the flags, so that the whole PSBT is compared
                let expected = flags
                    .map(|_| v2_for(psbt.as_psbt(), expected))
                    .transpose()?;
                let parsed = expected
                    .map(|bytes| SigningPsbt::from_bytes(&bytes))
                    .transpose()?;
                assert!(parsed.is_none_or(|p| p.serialize() == psbt.serialize()));
                Ok(())
            };
            let wallets = sessions
                .iter()
                .map(|loaded| musig2_of(of, loaded, &secp))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let mut psbt = SigningPsbt::from_bytes(&bytes)?;
            for wallet in &wallets {
                let coins = psbt.check_musig2(wallet, SpendPath::Key, &secp)?;
                assert_eq!(coins.len(), 2);
                for (coin, input) in coins.iter().zip(&psbt.as_psbt().inputs) {
                    assert!(coin.signed);
                    assert_eq!(Some(&coin.output), input.witness_utxo.as_ref());
                }
                assert_eq!(wallet.has_all_musig2_signers()?, sessions.len() == 1);
            }
            if let [wallet] = &wallets[..] {
                assert_eq!(psbt.sign(wallet, &secp)?, 2);
            } else {
                let mut ceremonies = Vec::new();
                for (wallet, loaded) in wallets.iter().zip(sessions) {
                    assert!(psbt.sign(wallet, &secp).is_err());
                    // The nonces of an abandoned first round are replaced
                    drop(psbt.start_musig2(wallet, &secp)?);
                    let abandoned = psbt.as_psbt().clone();
                    ceremonies.push(psbt.start_musig2(wallet, &secp)?);
                    let changed = |input: usize| {
                        let new = &psbt.as_psbt().inputs[input].unknown;
                        let old = &abandoned.inputs[input].unknown;
                        new.iter().filter(|(k, v)| old[*k] != **v).count()
                    };
                    assert_eq!([changed(0), changed(1)], [loaded.len(); 2]);
                    assert_flags(&psbt, 0xff)?;
                    psbt = SigningPsbt::from_bytes(&psbt.serialize())?;
                }
                for (made, ceremony) in (1..).zip(ceremonies) {
                    let complete = if made == sessions.len() { 2 } else { 0 };
                    assert_eq!(signed(ceremony.finish(&mut psbt, &secp)?), (2, complete));
                    assert_flags(&psbt, 0xfc)?;
                    psbt = SigningPsbt::from_bytes(&psbt.serialize())?;
                }
            }
            assert_flags(&psbt, 0xfc)?;

            let mut stripped = psbt.as_psbt().clone();
            for index in 0..2 {
                let count = if sessions.len() == 1 { 0 } else { of.1 };
                for type_value in [0x1b, 0x1c] {
                    let fields = musig2_fields(&stripped, index, type_value);
                    assert_eq!(fields.len(), count as usize);
                    for field in fields {
                        stripped.inputs[index].unknown.remove(&field);
                    }
                }
                stripped.inputs[index].tap_key_sig = None;
            }
            assert_eq!(stripped, unsigned);

            let mut signed = psbt.as_psbt().clone();
            signed
                .finalize_mut(&secp)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let tx = signed.extract(&secp)?;
            let witnesses = tx.input.iter().map(|input| input.witness.to_vec());
            let sizes: Vec<Vec<_>> = witnesses
                .map(|w| w.iter().map(Vec::len).collect())
                .collect();
            assert_eq!(sizes, [[64], [65]]);
        }
    }
    Ok(())
}

/// The secret nonces are lost with each of these, since the ceremony is consumed.
#[test]
fn musig2_second_round_refuses_another_request() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    type Change = fn(&mut Psbt, &Psbt);
    let changes: [(&str, Change); 16] = [
        ("The transaction isn't", |p, _| {
            p.unsigned_tx.output[0].value -= Amount::from_sat(1)
        }),
        ("The transaction isn't", |p, _| {
            p.unsigned_tx.output[0].script_pubkey = foreign_script(2)
        }),
        ("The transaction isn't", |p, _| {
            p.unsigned_tx.input[0].sequence = Sequence::ZERO
        }),
        ("The transaction isn't", |p, _| {
            p.unsigned_tx.input[1].previous_output.vout = 1
        }),
        ("The amounts or scripts", |p, _| {
            p.inputs[1].witness_utxo.as_mut().unwrap().value += Amount::from_sat(1)
        }),
        ("The amounts or scripts", |p, _| {
            p.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = foreign_taproot()
        }),
        ("The sighash types", |p, _| {
            p.inputs[0].sighash_type = Some(bitcoin::TapSighashType::All.into())
        }),
        ("doesn't have the public nonce", |p, own| {
            // One nonce that is valid, but of the other input
            let fields = [0, 1].map(|i| musig2_fields(own, i, 0x1b).remove(0));
            let other = p.inputs[1].unknown[&fields[1]].clone();
            p.inputs[0].unknown.insert(fields[0].clone(), other);
        }),
        ("doesn't have the public nonce", |p, own| {
            let field = musig2_fields(own, 1, 0x1b).remove(0);
            p.inputs[1].unknown.remove(&field).unwrap();
        }),
        ("other MuSig2 participants", |p, _| {
            // The right keys in the wrong order
            change_participants(p, |keys| keys.rotate_left(33))
        }),
        ("other MuSig2 participants", |p, _| {
            change_participants(p, |keys| keys.copy_within(..33, 33))
        }),
        ("other MuSig2 participants", |p, _| {
            let of_the_output = p.inputs[0].witness_utxo.as_ref().unwrap();
            let output = &of_the_output.script_pubkey.as_bytes()[2..];
            let key = [&[2], output].concat();
            let fields = &mut p.inputs[0].unknown;
            let participants = fields.iter().find(|(key, _)| key.type_value == 0x1a);
            let participants = participants.unwrap().1.clone();
            let type_value = 0x1a;
            fields.insert(Key { type_value, key }, participants);
        }),
        ("has no participants", |p, _| {
            change_participants(p, Vec::clear)
        }),
        ("another Taproot internal key", |p, _| {
            p.inputs[0].tap_internal_key = p.inputs[1].tap_internal_key
        }),
        ("Taproot internal key or scripts", |p, _| {
            use bitcoin::{TapNodeHash, hashes::Hash};
            p.inputs[1].tap_merkle_root = Some(TapNodeHash::from_byte_array([1; 32]))
        }),
        ("Taproot internal key or scripts", |p, _| {
            add_script(&mut p.inputs[1])
        }),
    ];
    // The hybrid has the same signers
    for of in [(2, 2), (1, 2)] {
        let wallets = [musig2_of(of, &[0], &secp)?, musig2_of(of, &[1], &secp)?];
        let unsigned = musig2_spend(of, &secp)?.serialize();
        for (says, change) in &changes {
            let mut psbt = SigningPsbt::from_bytes(&unsigned)?;
            let ceremony = psbt.start_musig2(&wallets[0], &secp)?;
            let own = psbt.as_psbt().clone();
            let _other = psbt.start_musig2(&wallets[1], &secp)?;
            let mut changed = psbt.as_psbt().clone();
            change(&mut changed, &own);
            let mut changed = SigningPsbt::from_bytes(&changed.serialize())?;
            let before = changed.serialize();
            let Err(error) = ceremony.finish(&mut changed, &secp) else {
                panic!("accepted, but expected: {says}");
            };
            let error = format!("{error:#}");
            assert!(
                error.contains("start again from the first round"),
                "{error}"
            );
            assert!(error.contains(says), "{error}");
            assert_eq!(changed.serialize(), before);
        }
    }
    Ok(())
}

/// The script of a single leaf, which commits to nothing here
fn add_script(input: &mut Input) {
    use bitcoin::{
        secp256k1::Parity,
        taproot::{ControlBlock, LeafVersion, TaprootMerkleBranch},
    };
    let control_block = ControlBlock {
        leaf_version: LeafVersion::TapScript,
        output_key_parity: Parity::Even,
        internal_key: input.tap_internal_key.unwrap(),
        merkle_branch: TaprootMerkleBranch::default(),
    };
    let script = (ScriptBuf::new(), LeafVersion::TapScript);
    input.tap_scripts.insert(control_block, script);
}

fn change_participants(psbt: &mut Psbt, change: impl Fn(&mut Vec<u8>)) {
    let mut fields = psbt.inputs[0].unknown.iter_mut();
    let (_, participants) = fields.find(|(key, _)| key.type_value == 0x1a).unwrap();
    change(participants);
}

const FOR_A_SCRIPT: &str = "Input 1 has a MuSig2 nonce or signature for a script";

/// Nothing is signed until all that the other signers provide is there and valid, and the same
/// first round can still be completed.
#[test]
fn musig2_second_round_waits_for_the_other_signers() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let [first, second] = [
        musig2_of((2, 2), &[0], &secp)?,
        musig2_of((2, 2), &[1], &secp)?,
    ];
    let mut psbt = SigningPsbt::from_bytes(&musig2_spend((2, 2), &secp)?.serialize())?;
    let mut ceremony = psbt.start_musig2(&first, &secp)?;
    let alone = psbt.as_psbt().clone();
    let of_second = psbt.start_musig2(&second, &secp)?;
    let nonces = psbt.as_psbt().clone();
    let mut signatures = SigningPsbt::from_bytes(&psbt.serialize())?;
    assert_eq!(signed(of_second.finish(&mut signatures, &secp)?), (2, 0));

    let its_nonce = musig2_fields(&nonces, 1, 0x1b);
    let its_nonce = its_nonce
        .into_iter()
        .find(|key| !alone.inputs[1].unknown.contains_key(key))
        .unwrap();
    let mut no_point = nonces.clone();
    let mut short = nonces.clone();
    let mut for_a_script = nonces.clone();
    no_point.inputs[1]
        .unknown
        .insert(its_nonce.clone(), vec![5; 66]);
    let fields = &mut for_a_script.inputs[1].unknown;
    let nonce = fields.remove(&its_nonce).unwrap();
    let mut with_leaf = its_nonce.clone();
    with_leaf.key.extend([7; 32]);
    fields.insert(with_leaf.clone(), nonce.clone());
    // The same next to the nonce that it should have, and a signature like that
    let mut also_for_a_script = nonces.clone();
    let fields = &mut also_for_a_script.inputs[1].unknown;
    fields.insert(with_leaf.clone(), nonce);
    let mut signature_for_a_script = signatures.as_psbt().clone();
    with_leaf.type_value = 0x1c;
    let fields = &mut signature_for_a_script.inputs[1].unknown;
    fields.insert(with_leaf, vec![1; 32]);
    short.inputs[1].unknown.insert(its_nonce, vec![2; 65]);
    let mut bad_signature = signatures.as_psbt().clone();
    let field = musig2_fields(&bad_signature, 1, 0x1c).remove(0);
    let signature = bad_signature.inputs[1].unknown.get_mut(&field).unwrap();
    signature[31] ^= 1;
    let mut no_scalar = bad_signature.clone();
    no_scalar.inputs[1].unknown.insert(field, vec![0xff; 32]);
    for (psbt, says) in [
        (alone, "Input 0 lacks the public nonce"),
        (no_point, "Input 1 has an invalid public nonce"),
        (short, "Input 1 has an invalid MuSig2 field"),
        (also_for_a_script, FOR_A_SCRIPT),
        (signature_for_a_script, FOR_A_SCRIPT),
        (for_a_script, FOR_A_SCRIPT),
        (bad_signature, "Input 1 has an invalid partial signature"),
        (no_scalar, "Input 1 has an invalid partial signature"),
    ] {
        let mut psbt = SigningPsbt::from_bytes(&psbt.serialize())?;
        let before = psbt.serialize();
        ceremony = incomplete(ceremony.finish(&mut psbt, &secp)?, says);
        assert_eq!(psbt.serialize(), before);
    }
    assert_eq!(signed(ceremony.finish(&mut signatures, &secp)?), (2, 2));
    assert!(verifies(signatures.as_psbt().clone(), &secp));
    Ok(())
}

#[test]
fn musig2_first_round_refuses_what_it_cannot_sign() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = musig2_of((2, 2), &[0], &secp)?;
    let refused =
        |psbt: &Psbt, wallet: &MultiSigWalletDescriptionV0, says: &str| -> anyhow::Result<()> {
            let mut request = SigningPsbt::from_bytes(&psbt.serialize())?;
            let before = request.serialize();
            let Err(error) = request.start_musig2(wallet, &secp) else {
                panic!("accepted, but expected: {says}");
            };
            assert!(format!("{error:#}").contains(says), "{error:#}");
            assert_eq!(request.serialize(), before);
            Ok(())
        };
    let psbt = musig2_spend((2, 2), &secp)?;
    refused(
        &psbt,
        &musig2_of((2, 2), &[], &secp)?,
        "No signer is loaded",
    )?;
    refused(
        &psbt,
        &musig2_of((3, 3), &[0], &secp)?,
        "No input of the PSBT",
    )?;
    let script_path = multisig_of(ScriptType::Taproot, &[0], &secp)?;
    let its_coin = two_coins_of(&script_path.receiving_descriptor)?;
    refused(&its_coin, &script_path, "This isn't a MuSig2 multisig")?;

    let mut single = psbt.clone();
    single.inputs[0].sighash_type = Some(bitcoin::TapSighashType::Single.into());
    refused(&single, &wallet, "SIGHASH")?;

    // Fields for a script. Those of other keys, which `musig2_spend` adds, are accepted
    let mut started = SigningPsbt::from_bytes(&psbt.serialize())?;
    drop(started.start_musig2(&wallet, &secp)?);
    let nonce = musig2_fields(started.as_psbt(), 1, 0x1b).remove(0);
    for (type_value, size) in [(0x1b, 66), (0x1c, 32)] {
        let mut field = nonce.clone();
        field.type_value = type_value;
        field.key.extend([7; 32]);
        let mut for_a_script = psbt.clone();
        let fields = &mut for_a_script.inputs[1].unknown;
        fields.insert(field, vec![2; size]);
        refused(&for_a_script, &wallet, FOR_A_SCRIPT)?;
    }
    let mut with_script = psbt.clone();
    add_script(&mut with_script.inputs[1]);
    refused(&with_script, &wallet, "internal key or scripts")?;

    // No participants, even for the keys of somebody else
    let mut empty = [psbt.clone(), psbt.clone()];
    let somebody = PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32])?);
    empty[0].inputs[0]
        .unknown
        .insert(field(0x1a, &[somebody]), vec![]);
    empty[1].outputs[0]
        .unknown
        .insert(field(0x08, &[somebody]), vec![]);
    refused(&empty[0], &wallet, "Input 0 has an invalid MuSig2 field")?;
    refused(&empty[1], &wallet, "Output 0 has an invalid MuSig2 field")?;

    // Another kind of multisig is refused even if no input is of it
    for script_type in [ScriptType::SegwitNative, ScriptType::Taproot] {
        let request = SigningPsbt::from_bytes(&psbt.serialize())?;
        let other = multisig_of(script_type, &[0], &secp)?;
        let error = request.check_musig2(&other, SpendPath::Key, &secp);
        let error = error.unwrap_err().to_string();
        assert!(error.contains("This isn't a MuSig2 multisig"), "{error}");
    }

    // Signatures for nonces that a new first round would replace
    let mut started = SigningPsbt::from_bytes(&psbt.serialize())?;
    let ceremony = started.start_musig2(&wallet, &secp)?;
    drop(started.start_musig2(&musig2_of((2, 2), &[1], &secp)?, &secp)?);
    assert_eq!(signed(ceremony.finish(&mut started, &secp)?), (2, 0));
    refused(started.as_psbt(), &wallet, "already has MuSig2 partial")?;

    // The same signer twice isn't both of them
    let twice = musig2_of((2, 2), &[0, 0], &secp)?;
    assert!(!twice.has_all_musig2_signers()?);
    let mut request = SigningPsbt::from_bytes(&psbt.serialize())?;
    let error = request.sign(&twice, &secp).unwrap_err().to_string();
    assert!(error.contains("Only 1 of the 2 signers"), "{error}");
    Ok(())
}

/// A request that isn't for the one script of the hybrid, or that others sign by the other path.
#[test]
fn hybrids_refuse_other_scripts_and_the_other_path() -> anyhow::Result<()> {
    use bitcoin::{
        TapNodeHash,
        secp256k1::Parity,
        taproot::{ControlBlock, LeafVersion},
    };
    let secp = get_secp(&mut rand::rng());
    let wallet = musig2_of((2, 3), &[0, 1, 2], &secp)?;
    let honest = musig2_spend((2, 3), &secp)?;
    let signed_by = |path| -> anyhow::Result<Psbt> {
        let mut psbt = SigningPsbt::from_bytes(&honest.serialize())?;
        sign_by(path, &mut psbt, &wallet, &secp)?;
        assert!(verifies(psbt.as_psbt().clone(), &secp));
        Ok(psbt.as_psbt().clone())
    };
    let (by_key, by_script) = (signed_by(SpendPath::Key)?, signed_by(SpendPath::Script)?);
    let mut started = SigningPsbt::from_bytes(&honest.serialize())?;
    drop(started.start_musig2(&wallet, &secp)?);
    let nonce = musig2_fields(started.as_psbt(), 1, 0x1b).remove(0);
    let change_control = |input: &mut Input, change: &dyn Fn(&mut ControlBlock)| {
        let (mut control, script) = input.tap_scripts.pop_first().unwrap();
        change(&mut control);
        input.tap_scripts.insert(control, script);
    };
    let add_field = |input: &mut Input, type_value, size, leaf: &[u8]| {
        let key = [&nonce.key, leaf].concat();
        input.unknown.insert(Key { type_value, key }, vec![2; size]);
    };
    const DESCRIBED: &str = "Input 1 has another Taproot internal key or scripts";
    const BY_KEY: &str = "Input 1 already has MuSig2 signatures for the key path";
    const MALFORMED: &str = "Input 1 has an invalid MuSig2 field";
    type Lie<'a> = Box<dyn Fn(&mut Input) + 'a>;
    // What each path says
    let lies: [(&str, Option<&str>, Option<&str>, Lie); 18] = [
        ("nothing changed", None, None, Box::new(|_| {})),
        (
            "only the script",
            None,
            None,
            Box::new(|i| (i.tap_merkle_root, i.tap_internal_key) = (None, None)),
        ),
        (
            "another root",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| i.tap_merkle_root = Some(TapNodeHash::assume_hidden([1; 32]))),
        ),
        (
            "another internal key",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| i.tap_internal_key = honest.inputs[0].tap_internal_key),
        ),
        (
            "one more script",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| {
                let mut control = i.tap_scripts.keys().next().unwrap().clone();
                let branch = vec![TapNodeHash::assume_hidden([1; 32])];
                control.merkle_branch = branch.try_into().unwrap();
                i.tap_scripts
                    .insert(control, (ScriptBuf::new(), LeafVersion::TapScript));
                assert_eq!(i.tap_scripts.len(), 2);
            }),
        ),
        (
            "the script of another address",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| i.tap_scripts = honest.inputs[0].tap_scripts.clone()),
        ),
        (
            "another script in the place of ours",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| {
                let other = honest.inputs[0].tap_scripts.values().next().unwrap();
                *i.tap_scripts.values_mut().next().unwrap() = other.clone();
            }),
        ),
        (
            "a longer proof",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| {
                let branch = vec![TapNodeHash::assume_hidden([1; 32])];
                change_control(i, &|c| c.merkle_branch = branch.clone().try_into().unwrap())
            }),
        ),
        (
            "the other parity",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| {
                change_control(i, &|c| {
                    c.output_key_parity = match c.output_key_parity {
                        Parity::Even => Parity::Odd,
                        Parity::Odd => Parity::Even,
                    }
                })
            }),
        ),
        (
            "another leaf version",
            Some(DESCRIBED),
            Some(DESCRIBED),
            Box::new(|i| {
                let version = LeafVersion::from_consensus(0xc2).unwrap();
                i.tap_scripts.values_mut().next().unwrap().1 = version;
                change_control(i, &|c| c.leaf_version = version)
            }),
        ),
        (
            "no script",
            None,
            Some("Input 1 doesn't include its Taproot script"),
            Box::new(|i| i.tap_scripts.clear()),
        ),
        (
            "signed for the script",
            Some("Input 1 already has signatures for the script path"),
            None,
            Box::new(|i| i.tap_script_sigs = by_script.inputs[1].tap_script_sigs.clone()),
        ),
        (
            "signed by the key",
            None,
            Some(BY_KEY),
            Box::new(|i| i.tap_key_sig = by_key.inputs[1].tap_key_sig),
        ),
        (
            "a nonce",
            None,
            None,
            Box::new(|i| add_field(i, 0x1b, 66, &[])),
        ),
        (
            "a short nonce",
            Some(MALFORMED),
            Some(MALFORMED),
            Box::new(|i| add_field(i, 0x1b, 65, &[])),
        ),
        (
            "a partial signature",
            None,
            Some(BY_KEY),
            Box::new(|i| add_field(i, 0x1c, 32, &[])),
        ),
        (
            "a nonce for a script",
            Some(FOR_A_SCRIPT),
            Some(FOR_A_SCRIPT),
            Box::new(|i| add_field(i, 0x1b, 66, &[7; 32])),
        ),
        (
            "a partial signature for a script",
            Some(FOR_A_SCRIPT),
            Some(FOR_A_SCRIPT),
            Box::new(|i| add_field(i, 0x1c, 32, &[7; 32])),
        ),
    ];
    for (name, key_says, script_says, lie) in lies {
        let mut psbt = honest.clone();
        lie(&mut psbt.inputs[1]);
        for (path, says) in [(SpendPath::Key, key_says), (SpendPath::Script, script_says)] {
            for bytes in [psbt.serialize(), v2_for(&psbt, 0)?] {
                let mut request = SigningPsbt::from_bytes(&bytes)?;
                let before = request.serialize();
                let checked = request.check_musig2(&wallet, path, &secp).map(|_| ());
                let signed = sign_by(path, &mut request, &wallet, &secp).map(|_| ());
                for result in [checked, signed] {
                    let error = result.err().map(|e| e.to_string());
                    match (&error, says) {
                        (None, None) => {}
                        (Some(error), Some(says)) if error.contains(says) => {}
                        _ => panic!("{name}, {path:?}: expected {says:?}, got {error:?}"),
                    }
                }
                // Not even the honest input
                assert_eq!(request.serialize() == before, says.is_some(), "{name}");
            }
        }
    }

    // If Bitcoin Core signs first, its signatures for the script come with nonces for the key path
    let mut core_first = SigningPsbt::from_bytes(&honest.serialize())?;
    let signer = |i| musig2_of((2, 3), &[i], &secp);
    drop(core_first.start_musig2(&signer(0)?, &secp)?);
    assert_eq!(core_first.sign_musig2_script(&signer(0)?, &secp)?, 2);
    let core_first = core_first.as_psbt();
    for (bytes, version) in [(core_first.serialize(), 0), (v2_for(core_first, 3)?, 2)] {
        let mut request = SigningPsbt::from_bytes(&bytes)?;
        assert_eq!(request.version(), version);
        assert_eq!(request.sign_musig2_script(&signer(2)?, &secp)?, 2);
        let saved = SigningPsbt::from_bytes(&request.serialize())?;
        for (index, input) in saved.as_psbt().inputs.iter().enumerate() {
            let before = &core_first.inputs[index];
            assert_eq!(musig2_fields(saved.as_psbt(), index, 0x1b).len(), 1);
            assert_eq!(input.unknown, before.unknown);
            assert_eq!(input.tap_script_sigs.len(), 2);
            let mut kept = before.tap_script_sigs.iter();
            assert!(kept.all(|(key, sig)| input.tap_script_sigs.get(key) == Some(sig)));
        }
        assert!(verifies(saved.as_psbt().clone(), &secp));
    }

    // Bitcoin Core signs by the script together with its nonces, so the second round allows it
    let (first, rest) = (signer(0)?, musig2_of((2, 3), &[1, 2], &secp)?);
    for version in [0, 2] {
        let mut started = SigningPsbt::from_bytes(&honest.serialize())?;
        let ours = started.start_musig2(&first, &secp)?;
        let others = started.start_musig2(&rest, &secp)?;
        let mut with_scripts = started.as_psbt().clone();
        for (input, by_script) in with_scripts.inputs.iter_mut().zip(&by_script.inputs) {
            input.tap_script_sigs = by_script.tap_script_sigs.clone();
        }
        let bytes = match version {
            0 => with_scripts.serialize(),
            _ => v2_for(&with_scripts, 3)?,
        };
        let mut request = SigningPsbt::from_bytes(&bytes)?;
        assert_eq!(request.version(), version);
        // One round only adds partial signatures and the other one also the final signature
        for (ceremony, partial, complete) in [(ours, 1, 0), (others, 3, 2)] {
            assert_eq!(signed(ceremony.finish(&mut request, &secp)?), (2, complete));
            request = SigningPsbt::from_bytes(&request.serialize())?;
            assert_eq!(request.version(), version);
            for (index, input) in request.as_psbt().inputs.iter().enumerate() {
                let kept = &by_script.inputs[index].tap_script_sigs;
                assert_eq!((kept.len(), &input.tap_script_sigs), (3, kept));
                let made = musig2_fields(request.as_psbt(), index, 0x1c).len();
                assert_eq!((made, input.tap_key_sig.is_some()), (partial, complete > 0));
            }
        }
        assert!(verifies(request.as_psbt().clone(), &secp));
    }

    let watch_only = musig2_of((2, 3), &[], &secp)?;
    let mut request = SigningPsbt::from_bytes(&honest.serialize())?;
    let error = request.sign_musig2_script(&watch_only, &secp).unwrap_err();
    assert_eq!(error.to_string(), "No signer is loaded");
    // Without a script, even if no input is of the wallet
    let error = request.check_musig2(&musig2_of((2, 2), &[0], &secp)?, SpendPath::Script, &secp);
    let error = error.unwrap_err().to_string();
    assert!(error.contains("has no script to spend"), "{error}");
    Ok(())
}

/// Keys given as text may lack an origin. The signers are still found by the key itself.
#[test]
fn musig2_signers_match_keys_without_an_origin() -> anyhow::Result<()> {
    type Edit = fn(usize, String) -> String;
    let secp = get_secp(&mut rand::rng());
    let signers = SEEDS
        .iter()
        .map(|seed| wallet_of(seed, ScriptType::TaprootMusig2, &secp))
        .collect::<anyhow::Result<Vec<_>>>()?;
    // The multisig of the first two signers from edited keys, opened again with some signers
    let open = |required, edit: Edit, loaded: &[usize]| {
        let configuration = MultisigType::new(required, 2)?;
        let keys = |key: fn(&SingleSigWalletDescriptionV0) -> DescriptorPublicKey| {
            let keys = signers[..2].iter().enumerate();
            keys.map(|(i, s)| DescriptorPublicKey::from_str(&edit(i, key(s).to_string())))
                .collect::<Result<HashSet<_>, _>>()
        };
        let inputs = MultisigInputs {
            receiving_descriptors: keys(|s| s.receiving_multisig_public_descriptor())?,
            change_descriptors: keys(|s| s.change_multisig_public_descriptor())?,
            signers: vec![],
        };
        let (network, script_type) = (Network::Testnet, ScriptType::TaprootMusig2);
        let created = MultiSigWalletDescriptionV0::generate_from_dpks(
            inputs,
            configuration,
            network,
            script_type,
        )?;
        MultiSigWalletDescriptionV0::generate_from_ddpks(
            loaded.iter().map(|i| signers[*i].clone()).collect(),
            OutputDescriptor::from_str(&created.receiving_descriptor.to_string())?,
            OutputDescriptor::from_str(&created.change_descriptor.to_string())?,
            configuration,
            network,
            script_type,
        )
    };
    let all_bare: Edit = |_, key| key.split_once(']').unwrap().1.into();
    let one_bare: Edit = |i, key| {
        key[if i == 0 {
            key.find(']').unwrap() + 1
        } else {
            0
        }..]
            .into()
    };
    for (required, edit, origins) in [
        (2, all_bare, 0),
        (2, one_bare, 1),
        (1, all_bare, 0),
        (1, one_bare, 2),
    ] {
        let open = |loaded: &[usize]| open(required, edit, loaded);
        let mut unsigned = musig2_spend((required, 2), &secp)?;
        // The address 0 is found without any hint
        unsigned.inputs[0].tap_key_origins.clear();
        let unsigned = unsigned.serialize();
        let all = open(&[0, 1])?;
        let text = all.receiving_descriptor.to_string();
        assert_eq!(text.matches('[').count(), origins, "{text}");
        let mut psbt = SigningPsbt::from_bytes(&unsigned)?;
        assert_eq!(psbt.sign(&all, &secp)?, 2);
        assert!(verifies(psbt.as_psbt().clone(), &secp));

        let (first, second) = (open(&[0])?, open(&[1])?);
        let mut psbt = SigningPsbt::from_bytes(&unsigned)?;
        let of_first = psbt.start_musig2(&first, &secp)?;
        let of_second = psbt.start_musig2(&second, &secp)?;
        assert_eq!(signed(of_first.finish(&mut psbt, &secp)?), (2, 0));
        assert_eq!(signed(of_second.finish(&mut psbt, &secp)?), (2, 2));
        assert!(verifies(psbt.as_psbt().clone(), &secp));

        // Either signer is enough for the script
        for signer in [&first, &second] {
            let mut psbt = SigningPsbt::from_bytes(&unsigned)?;
            let made = psbt.sign_musig2_script(signer, &secp);
            if required == 2 {
                let error = made.unwrap_err().to_string();
                assert!(error.contains("has no script to spend"), "{error}");
            } else {
                assert_eq!(made?, 2);
                assert!(verifies(psbt.as_psbt().clone(), &secp));
            }
        }
    }
    let same: Edit = |_, key| key;
    let other_fingerprint: Edit = |_, key| format!("[00000001{}", &key[9..]);
    let other_account: Edit = |_, key| key.replacen("/0'/3']", "/1'/3']", 1);
    open(2, same, &[0, 1])?;
    for (edit, loaded) in [(all_bare, 2), (other_fingerprint, 0), (other_account, 0)] {
        open(2, edit, &[])?;
        let error = open(2, edit, &[loaded]).err().unwrap().to_string();
        assert!(error.contains("Wrong signer added"), "{error}");
    }
    Ok(())
}

#[test]
fn v2_rewrites_only_the_script_path_signatures_it_makes() -> anyhow::Result<()> {
    use bitcoin::hashes::Hash;
    let secp = get_secp(&mut rand::rng());
    let watch_only = multisig_of(ScriptType::Taproot, &[], &secp)?;
    let unsigned = two_coins_of(&watch_only.receiving_descriptor)?;
    let mut signed = SigningPsbt::from_bytes(&unsigned.serialize())?;
    assert_eq!(sign_with(&mut signed, &[0, 1], &secp)?, 4);
    // Every signature is already there with a forbidden 65th byte
    let mut psbt = unsigned.clone();
    for (input, signed) in psbt.inputs.iter_mut().zip(&signed.as_psbt().inputs) {
        for ((public_key, leaf), signature) in &signed.tap_script_sigs {
            let key = [public_key.serialize(), leaf.to_byte_array()].concat();
            let malformed = [&signature.to_vec()[..], &[0]].concat();
            let type_value = 0x14;
            input.unknown.insert(Key { type_value, key }, malformed);
        }
    }
    let mut v2 = SigningPsbt::from_bytes(&v2_for(&psbt, 0)?)?;
    assert_eq!(sign_with(&mut v2, &[0], &secp)?, 2);
    let bytes = v2.serialize();
    let count = |record: &[u8]| bytes.windows(record.len()).filter(|w| *w == record).count();
    let (mut ours, mut theirs) = (0, 0);
    let before = signed.as_psbt().inputs.iter();
    for (before, after) in before.zip(&v2.as_psbt().inputs) {
        for ((public_key, leaf), old) in &before.tap_script_sigs {
            let new = after.tap_script_sigs[&(*public_key, *leaf)].to_vec();
            let key = [
                &[65, 0x14],
                &public_key.serialize()[..],
                &leaf.to_byte_array(),
            ]
            .concat();
            let malformed = [&key, &[65][..], &old.to_vec(), &[0]].concat();
            let valid = [&key, &[64][..], &new].concat();
            assert_eq!(count(&key), 1);
            if new == old.to_vec() {
                theirs += count(&malformed);
            } else {
                ours += count(&valid);
            }
        }
    }
    assert_eq!((ours, theirs), (2, 2));
    Ok(())
}

#[test]
fn taproot_signs_only_scripts_proven_to_be_ours() -> anyhow::Result<()> {
    use bitcoin::{
        TapNodeHash, XOnlyPublicKey,
        hashes::Hash,
        opcodes::all::{OP_CHECKSIG, OP_CODESEPARATOR},
        taproot::{LeafVersion, TapLeafHash, TaprootBuilder},
    };
    let secp = get_secp(&mut rand::rng());
    let watch_only = multisig_of(ScriptType::Taproot, &[], &secp)?;
    let honest = two_coins_of(&watch_only.receiving_descriptor)?;
    let sign = |psbt: &Psbt| -> anyhow::Result<(usize, Psbt)> {
        let mut v0 = SigningPsbt::from_bytes(&psbt.serialize())?;
        let mut v2 = SigningPsbt::from_bytes(&v2_for(psbt, 0)?)?;
        let made = sign_with(&mut v0, &[0], &secp)?;
        assert_eq!(sign_with(&mut v2, &[0], &secp)?, made);
        Ok((made, v0.as_psbt().clone()))
    };
    let (made, signed) = sign(&honest)?;
    assert_eq!(made, 2);
    let (ours, leaf) = *signed.inputs[1].tap_script_sigs.keys().next().unwrap();
    let theirs = *honest.inputs[1]
        .tap_key_origins
        .iter()
        .find(|(key, (leaves, _))| **key != ours && !leaves.is_empty())
        .unwrap()
        .0;

    let change_control = |i: &mut Input, change: &dyn Fn(&mut bitcoin::taproot::ControlBlock)| {
        let (mut control, script) = i.tap_scripts.pop_first().unwrap();
        change(&mut control);
        i.tap_scripts.insert(control, script);
    };
    type Lie<'a> = (&'static str, Box<dyn Fn(&mut Input) + 'a>);
    let lies: [Lie; 6] = [
        (
            "a forged merkle proof",
            Box::new(|i| {
                change_control(i, &|control| {
                    control.merkle_branch = vec![TapNodeHash::all_zeros()].try_into().unwrap()
                })
            }),
        ),
        (
            "a forged internal key",
            Box::new(|i| {
                i.tap_internal_key = Some(ours);
                change_control(i, &|control| control.internal_key = ours)
            }),
        ),
        (
            "another internal key in the input",
            Box::new(|i| i.tap_internal_key = Some(ours)),
        ),
        ("no script", Box::new(|i| i.tap_scripts.clear())),
        (
            "no script for our key",
            Box::new(|i| i.tap_key_origins.get_mut(&ours).unwrap().0.clear()),
        ),
        (
            "another signer's key claimed as ours",
            Box::new(|i| {
                let origin = i.tap_key_origins.remove(&ours).unwrap();
                i.tap_key_origins.insert(theirs, origin);
            }),
        ),
    ];
    for (name, lie) in lies {
        let mut psbt = honest.clone();
        lie(&mut psbt.inputs[1]);
        let (made, signed) = sign(&psbt)?;
        assert_eq!(made, 1, "{name}");
        assert_eq!(signed_inputs(&signed), [true, false], "{name}");
    }

    // A forged script and a foreign key claimed as ours don't stop the real ones
    let mut psbt = honest.clone();
    let origins = &mut psbt.inputs[1].tap_key_origins;
    let origin = origins.get_mut(&ours).unwrap();
    origin.0 = vec![TapLeafHash::all_zeros(), leaf, leaf];
    let origin = origin.clone();
    origins.insert(theirs, origin);
    let (made, signed) = sign(&psbt)?;
    assert_eq!(made, 2);
    assert_eq!(signed.inputs[1].tap_script_sigs.len(), 1);

    // Real coins with other scripts, all named in our key's origin
    let signer = wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?;
    let nums = honest.inputs[1].tap_internal_key.unwrap();
    let check = |key: XOnlyPublicKey| {
        ScriptBuf::builder()
            .push_x_only_key(&key)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    };
    let tapscript = LeafVersion::TapScript;
    let two_checks =
        ScriptBuf::from_bytes([check(theirs).as_bytes(), check(ours).as_bytes()].concat());
    let truncated = ScriptBuf::from_bytes([check(ours).as_bytes(), &[32, 1]].concat());
    let separated = |before: &[u8], after: &[u8]| {
        ScriptBuf::from_bytes([before, &[OP_CODESEPARATOR.to_u8()], after].concat())
    };
    let separator_first = separated(&[], check(ours).as_bytes());
    let separator_last = separated(check(ours).as_bytes(), &[]);
    // As the data of a push it's no opcode
    let separator_pushed = separated(&[1], &[&[0x75], check(ours).as_bytes()].concat());
    // Our key's bytes inside a longer push aren't a use of the key
    let hidden = [&[33, 32], &ours.serialize()[..], &[0xac]].concat();
    for (name, internal, leaves, expected) in [
        ("ours", nums, vec![(check(ours), tapscript)], 1),
        (
            "both ours",
            nums,
            vec![(check(ours), tapscript), (two_checks, tapscript)],
            2,
        ),
        (
            "an unknown leaf version",
            nums,
            vec![(check(ours), LeafVersion::from_consensus(0xc2)?)],
            0,
        ),
        ("a truncated push", nums, vec![(truncated, tapscript)], 0),
        (
            "OP_CODESEPARATOR before the check",
            nums,
            vec![(separator_first, tapscript)],
            0,
        ),
        (
            "OP_CODESEPARATOR after the check",
            nums,
            vec![(separator_last, tapscript)],
            0,
        ),
        (
            "the byte of OP_CODESEPARATOR as data",
            nums,
            vec![(separator_pushed, tapscript)],
            1,
        ),
        (
            "our key only as data",
            nums,
            vec![(ScriptBuf::from_bytes(hidden), tapscript)],
            0,
        ),
        // Only the script path was asked for, so the key path stays unsigned
        ("ours twice", ours, vec![(check(ours), tapscript)], 1),
    ] {
        let mut psbt = honest.clone();
        let mut builder = TaprootBuilder::new();
        for leaf in &leaves {
            builder = builder.add_leaf_with_ver(leaves.len() as u8 - 1, leaf.0.clone(), leaf.1)?;
        }
        let spend_info = builder.finalize(&secp, internal).unwrap();
        let input = &mut psbt.inputs[1];
        let previous = input.non_witness_utxo.as_mut().unwrap();
        previous.output[0].script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
        psbt.unsigned_tx.input[1].previous_output.txid = previous.compute_txid();
        input.witness_utxo = Some(previous.output[0].clone());
        input.tap_internal_key = Some(internal);
        input.tap_merkle_root = spend_info.merkle_root();
        input.tap_scripts = leaves
            .iter()
            .map(|leaf| (spend_info.control_block(leaf).unwrap(), leaf.clone()))
            .collect();
        let hashes = leaves
            .iter()
            .map(|(script, version)| TapLeafHash::from_script(script, *version));
        let origin = &input.tap_key_origins[&ours].1;
        input.tap_key_origins = [(ours, (hashes.collect(), origin.clone()))].into();
        // They aren't the multisig's own script, so only the signer's own wallet signs them
        assert_eq!(sign(&psbt)?.0, 1, "{name}");
        let mut signed = psbt.clone();
        let made = signer.sign_psbt(&mut signed, &secp)?;
        assert_eq!(made, 1 + expected, "{name}");
        assert_eq!(signed.inputs[1].tap_script_sigs.len(), expected, "{name}");
        assert_eq!(signed.inputs[1].tap_key_sig, None, "{name}");
    }
    Ok(())
}

#[test]
fn taproot_and_segwit_inputs_need_every_previous_transaction() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let segwit = wallet(SEEDS[0], &secp)?;
    let taproot = two_coins(&wallet_of(SEEDS[0], ScriptType::Taproot, &secp)?, &secp)?;
    let mut mixed = two_coins(&segwit, &secp)?;
    mixed.unsigned_tx.input[1] = taproot.unsigned_tx.input[1].clone();
    mixed.inputs[1] = taproot.inputs[1].clone();
    for index in 0..2 {
        let mut psbt = mixed.clone();
        psbt.inputs[index].non_witness_utxo = None;
        let input = format!("Input {index} (");
        let problem = "doesn't include its full previous transaction";
        assert_refused(&mut psbt, &segwit, &secp, &[&input, problem]);
    }
    // One seed owns both inputs, and each gets the kind of signature it needs
    assert_eq!(segwit.sign_psbt(&mut mixed, &secp)?, 2);
    assert_eq!(mixed.inputs[0].partial_sigs.len(), 1);
    assert!(mixed.inputs[1].tap_key_sig.is_some());
    assert!(verifies(mixed, &secp));
    Ok(())
}

// Each session claims that the other input is worth nothing, so both would show a fee of 0.1 BTC.
// The signatures for the honest inputs are valid together in a transaction that pays 1.1 BTC.
#[test]
fn test_refuses_both_sessions_of_the_fee_attack() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let wallet = wallet(SEEDS[0], &secp)?;
    let honest = two_coins(&wallet, &secp)?;
    for lied_about in [1, 0] {
        let mut psbt = honest.clone();
        psbt.inputs[lied_about].witness_utxo.as_mut().unwrap().value = Amount::ZERO;
        let input = format!("Input {lied_about} (");
        assert_refused(&mut psbt, &wallet, &secp, &[&input, "claims an amount of"]);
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

/// Outputs to: change 5; change 150 and 151, with key origins; change 152, without one; the
/// receiving address 3 and a stranger, both with the key origins of real change addresses.
fn change_candidates(
    change: &OutputDescriptor,
    receiving: &OutputDescriptor,
) -> anyhow::Result<Psbt> {
    let script = |d: &OutputDescriptor, index| -> anyhow::Result<ScriptBuf> {
        Ok(d.at_derivation_index(index)?.script_pubkey())
    };
    let scripts = [
        script(change, 5)?,
        script(change, 150)?,
        script(change, 151)?,
        script(change, 152)?,
        script(receiving, 3)?,
        foreign_script(1),
    ];
    let outputs = scripts.into_iter().map(|s| (s, 1000)).collect();
    let mut psbt = spend(vec![(foreign_script(2), 10_000)], outputs)?;
    for (output, index) in [(1, 150), (2, 151)] {
        psbt.update_output_with_descriptor(output, &change.at_derivation_index(index)?)?;
    }
    for (liar, honest) in [(4, 1), (5, 2)] {
        psbt.outputs[liar] = psbt.outputs[honest].clone();
    }
    Ok(psbt)
}

const PROVEN: [Option<u32>; 6] = [Some(5), Some(150), Some(151), None, None, None];

#[test]
fn test_singlesig_change_is_proven_by_derivation() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    for script_type in [ScriptType::SegwitNative, ScriptType::Taproot] {
        let wallet = wallet_of(SEEDS[0], script_type, &secp)?;
        let mut psbt = change_candidates(
            &wallet.change_singlesig_output_descriptor()?.into(),
            &wallet.receiving_singlesig_output_descriptor()?.into(),
        )?;
        let account = wallet.get_singlesig_pub_fingerprint();
        for (output, path) in [(2, "1/151"), (5, "1/151")] {
            let output = &mut psbt.outputs[output];
            let taproot = output.tap_key_origins.values_mut().map(|(_, o)| o);
            let origins: Vec<_> = output
                .bip32_derivation
                .values_mut()
                .chain(taproot)
                .collect();
            assert_eq!(origins.len(), 1);
            for origin in origins {
                assert_eq!(origin.0, wallet.master_fingerprint);
                *origin = (account, DerivationPath::from_str(path)?);
            }
        }
        assert_eq!(wallet.find_change_indexes(&psbt, &secp)?, PROVEN);
    }
    Ok(())
}

#[test]
fn test_multisig_change_is_proven_by_derivation() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    for (script_type, origins) in [
        (ScriptType::SegwitNative, 3),
        (ScriptType::Taproot, 4),
        (ScriptType::TaprootMusig2, 1),
        (ScriptType::TaprootMusig2, 4),
    ] {
        let multisig = match (script_type, origins) {
            (ScriptType::TaprootMusig2, 1) => musig2_of((3, 3), &[], &secp)?,
            _ => multisig_of(script_type, &[], &secp)?,
        };
        let mut psbt =
            change_candidates(&multisig.change_descriptor, &multisig.receiving_descriptor)?;
        // Every cosigner has an origin in the change outputs, and so does the aggregate key of
        // MuSig2, which is alone if there is no script
        let output = &psbt.outputs[1];
        assert_eq!(
            output.bip32_derivation.len() + output.tap_key_origins.len(),
            origins,
            "{script_type}"
        );
        assert_eq!(multisig.find_change_indexes(&psbt, &secp)?, PROVEN);
        if script_type == ScriptType::TaprootMusig2 && origins > 1 {
            // Either kind of origin is enough
            for (output, of_script) in [(1, false), (2, true)] {
                let origins = &mut psbt.outputs[output].tap_key_origins;
                origins.retain(|_, (leaves, _)| leaves.is_empty() != of_script);
                assert_eq!(origins.len(), if of_script { 3 } else { 1 });
            }
            assert_eq!(multisig.find_change_indexes(&psbt, &secp)?, PROVEN);
        }
        // A signer alone knows neither the other keys nor how many are required
        let signer = wallet_of(SEEDS[0], script_type, &secp)?;
        assert_eq!(signer.find_change_indexes(&psbt, &secp)?, [None; 6]);
    }
    Ok(())
}

/// Someone replaced the key of the third signer, but only for the change.
#[test]
fn change_of_other_signers_is_refused_or_never_shown() -> anyhow::Result<()> {
    type Wallet = MultiSigWalletDescriptionV0;
    let secp = get_secp(&mut rand::rng());
    let loaded = wallet(SEEDS[0], &secp)?;
    let real = multisig_of(ScriptType::SegwitNative, &[], &secp)?;
    let [replaced, theirs] = [
        SEEDS[2],
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    ]
    .map(|seed| wallet(seed, &secp).map(|w| w.change_multisig_public_descriptor()));
    let (replaced, theirs) = (replaced?.to_string(), theirs?.to_string());
    let change = real
        .change_descriptor
        .to_string()
        .replace(&replaced, &theirs);
    let change = OutputDescriptor::from_str(change.split('#').next().unwrap())?;
    let psbt = change_candidates(&change, &real.receiving_descriptor)?;
    let open = |open: fn(_, _, _, _, _, _) -> anyhow::Result<Wallet>| {
        open(
            vec![loaded.clone()],
            real.receiving_descriptor.clone(),
            change.clone(),
            real.configuration,
            real.network,
            real.script_type,
        )
    };
    let says = "don't have the same signers";
    let refused = open(Wallet::generate_from_ddpks).err().unwrap();
    assert!(refused.to_string().contains(says));
    // An encrypted file of an earlier version still opens
    let reopened = open(Wallet::reopen_from_ddpks)?;
    assert!(reopened.cosigner_problem().unwrap().contains(says));
    assert!(reopened.has_different_signers());
    assert_eq!(reopened.find_change_indexes(&psbt, &secp)?, [None; 6]);
    Ok(())
}

/// Earlier versions created SegWit multisigs with keys like these, and could sign with the others.
/// The public info of any multisig can also have other paths, which hide the change.
#[test]
fn multisigs_with_refused_keys_still_open_and_sign() -> anyhow::Result<()> {
    type Wallet = MultiSigWalletDescriptionV0;
    let secp = get_secp(&mut rand::rng());
    let (segwit, taproot) = (ScriptType::SegwitNative, ScriptType::Taproot);
    // The paths of the keys of the other two signers, where C is the account of the last one
    for (script_type, receiving, change, says, knows_its_change) in [
        (
            segwit,
            ["B/0/*", "C"],
            ["B/1/*", "C"],
            "is the same for",
            false,
        ),
        (
            taproot,
            ["B/0/*", "C"],
            ["B/1/*", "C"],
            "is the same for",
            false,
        ),
        (
            segwit,
            ["B/0/*", "MAINNET/0/*"],
            ["B/1/*", "MAINNET/1/*"],
            "has the coin type 0'",
            true,
        ),
        (
            segwit,
            ["B/0/*", "C/0/*"],
            ["B/1/*", "C/7/*"],
            "doesn't end with /1/*",
            false,
        ),
        (
            taproot,
            ["B/0/*", "C/0/*"],
            ["B/1/*", "C/7/*"],
            "doesn't end with /1/*",
            false,
        ),
        (
            segwit,
            ["B/0/*", "C/5/0/*"],
            ["B/1/*", "C/6/1/*"],
            "differ in more than the last step",
            false,
        ),
        // One signer with two branches of the same key
        (
            segwit,
            ["C/0/0/*", "C/1/0/*"],
            ["C/0/1/*", "C/1/1/*"],
            "doesn't end with",
            true,
        ),
    ] {
        let real = multisig_of(script_type, &[], &secp)?;
        let signer = wallet_of(SEEDS[0], script_type, &secp)?;
        let [second, account] = [SEEDS[1], SEEDS[2]].map(|seed| {
            let signer = wallet_of(seed, script_type, &secp).unwrap();
            let key = signer.receiving_multisig_public_descriptor().to_string();
            key.strip_suffix("/0/*").unwrap().to_owned()
        });
        let mainnet = account.replace("/48'/1'/", "/48'/0'/");
        let edited = |descriptor: &OutputDescriptor, branch, to: [&str; 2]| {
            let [to_second, to_last] = to.map(|key| match key.split_at(1) {
                ("B", path) => format!("{second}{path}"),
                ("C", path) => format!("{account}{path}"),
                _ => key.replace("MAINNET", &mainnet),
            });
            let text = descriptor.to_string();
            let text = text.replace(&format!("{account}/{branch}/*"), &to_last);
            let text = text.replace(&format!("{second}/{branch}/*"), &to_second);
            OutputDescriptor::from_str(text.split('#').next().unwrap())
        };
        let receiving = edited(&real.receiving_descriptor, 0, receiving)?;
        let change = edited(&real.change_descriptor, 1, change)?;
        let open = |open: fn(_, _, _, _, _, _) -> anyhow::Result<Wallet>| {
            open(
                vec![signer.clone()],
                receiving.clone(),
                change.clone(),
                real.configuration,
                real.network,
                real.script_type,
            )
        };
        let refused = open(Wallet::generate_from_ddpks).err().unwrap();
        assert!(refused.to_string().contains(says), "{says}: {refused}");
        let wallet = open(Wallet::reopen_from_ddpks)?;
        assert!(!wallet.has_different_signers(), "{says}");
        assert_eq!(wallet.cosigner_problem().is_none(), knows_its_change);
        let mut psbt = spend_from(
            &[(&receiving, 0)],
            (change.at_derivation_index(0)?.script_pubkey(), 1000),
        )?;
        let found = wallet.find_change_indexes(&psbt, &secp)?;
        assert_eq!(found, [knows_its_change.then_some(0)], "{says}");
        assert_eq!(wallet.sign_psbt(&mut psbt, &secp)?, 1, "{says}");
    }
    Ok(())
}

#[test]
fn bip370_vectors() -> anyhow::Result<()> {
    for line in include_str!("fixtures/bip370.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let (expected, input) = line.split_once('\t').unwrap();
        let parsed = SigningPsbt::from_bytes(input.as_bytes());
        if let Ok(locktime) = expected.parse::<u32>() {
            let parsed = parsed?;
            assert_eq!(parsed.version(), 2);
            assert_eq!(
                parsed.as_psbt().unsigned_tx.lock_time.to_consensus_u32(),
                locktime
            );
        } else {
            let error = parsed.err().expect("invalid BIP 370 vector accepted");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
        }
    }
    Ok(())
}

#[test]
fn v2_round_trip_preserves_other_signer_and_metadata() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let ours = wallet(SEEDS[0], &secp)?;
    let theirs = wallet(SEEDS[1], &secp)?;
    let mut psbt = spend(
        vec![
            (
                ours.derive_receiving_address(0, &secp)?.script_pubkey(),
                1000,
            ),
            (
                theirs.derive_receiving_address(0, &secp)?.script_pubkey(),
                1000,
            ),
        ],
        vec![(
            ours.derive_change_addresses(0, 1, &secp)?[0]
                .address
                .script_pubkey(),
            1800,
        )],
    )?;
    psbt.unsigned_tx.version = Version::ONE;
    psbt.unsigned_tx.lock_time = LockTime::from_height(500)?;
    psbt.unsigned_tx.input[1].sequence = Sequence(42);
    for (index, signer) in [&ours, &theirs].into_iter().enumerate() {
        psbt.update_input_with_descriptor(
            index,
            &signer
                .receiving_singlesig_output_descriptor()?
                .at_derivation_index(0)?,
        )?;
    }
    psbt.update_output_with_descriptor(
        0,
        &ours
            .change_singlesig_output_descriptor()?
            .at_derivation_index(0)?,
    )?;
    assert!(theirs.sign_psbt(&mut psbt, &secp)? > 0);
    psbt.unknown.insert(
        Key {
            type_value: 0xfd,
            key: vec![0xfd, 0x00, 0xab],
        },
        vec![31],
    );
    psbt.inputs[0].proprietary.insert(
        ProprietaryKey {
            prefix: b"fk".to_vec(),
            subtype: 9,
            key: vec![4],
        },
        vec![32],
    );
    psbt.outputs[0].unknown.insert(
        Key {
            type_value: 0x7f,
            key: vec![8],
        },
        vec![33],
    );

    let mut v2 = SigningPsbt::from_bytes(&v2_for(&psbt, 0xff)?)?;
    assert_eq!(v2.as_psbt().unsigned_tx, psbt.unsigned_tx);
    assert_eq!(ours.find_change_indexes(v2.as_psbt(), &secp)?, [Some(0)]);
    assert!(v2.sign(&ours, &secp)? > 0);
    assert!(ours.sign_psbt(&mut psbt, &secp)? > 0);
    let signed = v2.serialize();
    for pair in [
        &[1, 6, 1, 0xfc][..],
        &[4, 0xfd, 0xfd, 0, 0xab, 1, 31],
        &[6, 0xfc, 2, b'f', b'k', 9, 4, 1, 32],
        &[2, 0x7f, 8, 1, 33],
    ] {
        assert!(signed.windows(pair.len()).any(|w| w == pair), "{pair:?}");
    }
    let reread = SigningPsbt::from_bytes(&signed)?;
    assert_eq!(reread.as_psbt().unsigned_tx, psbt.unsigned_tx);
    for (actual, expected) in reread.as_psbt().inputs.iter().zip(&psbt.inputs) {
        assert_eq!(actual.partial_sigs, expected.partial_sigs);
        assert_eq!(actual.bip32_derivation, expected.bip32_derivation);
    }
    assert_eq!(
        reread.as_psbt().outputs[0].bip32_derivation,
        psbt.outputs[0].bip32_derivation
    );
    Ok(())
}

#[test]
fn v2_rejects_malformed_maps() -> anyhow::Result<()> {
    let mut base = spend(
        vec![(foreign_script(1), 1000)],
        vec![(foreign_script(2), 900)],
    )?;
    let valid = v2_for(&base, 0)?;
    for (offset, bytes, error) in [
        (5, &[1, 0xfb, 4, 2, 0, 0, 0][..], "duplicate PSBT key"),
        (5, &[3, 0xfd, 2, 0, 0], "invalid CompactSize key type"),
        (valid.len(), &[0], "extra data"),
    ] {
        let mut invalid = valid.clone();
        invalid.splice(offset..offset, bytes.iter().copied());
        let failure = SigningPsbt::from_bytes(&invalid)
            .err()
            .expect("malformed PSBT accepted");
        assert!(format!("{failure:#}").contains(error), "{failure:#}");
    }
    let mut invalid = valid;
    invalid.pop();
    assert!(SigningPsbt::from_bytes(&invalid).is_err());
    let secp = get_secp(&mut rand::rng());
    let root = Xpriv::new_master(Network::Testnet, &[1; 32])?;
    let xpub = Xpub::from_priv(&secp, &root);
    base.xpub.insert(xpub, (xpub.fingerprint(), "1".parse()?));
    let error = SigningPsbt::from_bytes(&v2_for(&base, 0)?)
        .err()
        .expect("mismatched key origin accepted");
    assert!(
        error.to_string().contains("depth does not match"),
        "{error}"
    );
    Ok(())
}

#[test]
fn v0_refuses_what_other_readers_would_take_differently() -> anyhow::Result<()> {
    let base = spend(
        vec![(foreign_script(1), 1000)],
        vec![(foreign_script(2), 900)],
    )?;
    let error = |bytes: &[u8]| match SigningPsbt::from_bytes(bytes) {
        Ok(_) => "accepted".into(),
        Err(e) => format!("{e:#}"),
    };
    assert_eq!(error(&base.serialize()), "accepted");
    let longer = error(&[&base.serialize()[..], &[0]].concat());
    assert!(longer.contains("extra data"), "{longer}");
    let field = |type_value| {
        let key = Key {
            type_value,
            key: vec![],
        };
        (key, vec![1])
    };
    let [mut global, mut input, mut output] = [base.clone(), base.clone(), base];
    global.unknown.extend([field(0x04)]);
    input.inputs[0].unknown.extend([field(0x12)]);
    output.outputs[0].unknown.extend([field(0x03)]);
    for psbt in [global, input, output] {
        let mixed = error(&psbt.serialize());
        assert!(mixed.contains("is only for version 2"), "{mixed}");
    }
    Ok(())
}

#[path = "psbt_review/fuzz.rs"]
mod fuzz;
#[path = "psbt_review/oracle.rs"]
mod oracle;
