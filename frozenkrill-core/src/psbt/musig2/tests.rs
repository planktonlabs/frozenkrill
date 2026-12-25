use bitcoin::bip32::ChildNumber;

use super::*;
use crate::{musig2::AggregateKey, random_generation_utils::get_secp};

const AGGREGATE: &str = "030b58e337aa4d3852a8c29387c42408d8cfbe3a613a5e397e0a9f01a5fb7107d4";

/// Verifies the partial signatures of an input and compares their aggregate with its signature.
/// Returns how many partial signatures it has.
fn check_signatures(psbt: &Psbt, key: SpendKey, secp: &Secp256k1<All>) -> anyhow::Result<usize> {
    let prevouts = spent_outputs(psbt).context("a spent output is missing")?;
    let (sighash_type, message) = message(psbt, &prevouts, 0, None)?;
    assert_eq!(key.script_pubkey(), prevouts[0].script_pubkey);
    let input = OwnedInput {
        index: 0,
        path: [ChildNumber::from(0); 2],
        script: None,
        aggregate: AGGREGATE.parse()?,
        key,
        sighash_type,
        message,
    };
    input.check(&psbt.inputs[0], secp)?;
    let Ok(sessions) = sessions(std::slice::from_ref(&input), &[vec![]], psbt) else {
        let nonces = psbt.inputs[0].unknown.keys();
        assert_eq!(nonces.filter(|k| k.type_value == PUBLIC_NONCE).count(), 0);
        return Ok(0);
    };
    let (session, signatures) = &sessions[0];
    if !signatures.is_empty() {
        // This verifies it, and the vector without tweaks has nothing to compare it with
        let signature = session.aggregate(signatures, secp)?;
        let expected = psbt.inputs[0].tap_key_sig.map(|s| s.signature);
        let tweaked = input.key.output_key() != input.aggregate;
        assert_eq!(expected, tweaked.then_some(signature));
    }
    Ok(signatures.len())
}

/// The same for the aggregate key in a script, which only this test signs for
fn check_script_signatures(
    psbt: &Psbt,
    key: &SpendKey,
    secp: &Secp256k1<All>,
) -> anyhow::Result<usize> {
    let input = &psbt.inputs[0];
    let (script, version) = input.tap_scripts.values().next().context("no script")?;
    let leaf = taproot::TapLeafHash::from_script(script, *version);
    let prevouts = spent_outputs(psbt).context("a spent output is missing")?;
    let message = SighashCache::new(&psbt.unsigned_tx).taproot_script_spend_signature_hash(
        0,
        &Prevouts::All(&prevouts),
        leaf,
        TapSighashType::Default,
    )?;
    let of_type = |type_value| {
        let fields = input.unknown.iter();
        fields
            .filter(move |(field, _)| field.type_value == type_value)
            .map(|(field, value)| {
                assert_eq!(field.key[33..66], key.output_key().serialize());
                assert_eq!(field.key[66..], leaf.to_byte_array());
                (public_key(&field.key[..33]).unwrap(), value.as_slice())
            })
    };
    let nonces: BTreeMap<_, _> = of_type(PUBLIC_NONCE)
        .map(|(p, nonce)| {
            (
                p,
                PublicNonce::from_byte_array(nonce.try_into().unwrap()).unwrap(),
            )
        })
        .collect();
    if nonces.is_empty() {
        return Ok(0);
    }
    let session = key.session(nonces, message.to_byte_array())?;
    let signatures: BTreeMap<_, _> = of_type(PARTIAL_SIGNATURE)
        .map(|(p, s)| {
            (
                p,
                PartialSignature::from_byte_array(s.try_into().unwrap()).unwrap(),
            )
        })
        .collect();
    if !signatures.is_empty() {
        let signed = (key.output_key().x_only_public_key().0, leaf);
        let expected = input.tap_script_sigs[&signed].signature;
        assert_eq!(session.aggregate(&signatures, secp)?, expected);
    }
    Ok(signatures.len())
}

#[test]
fn bip373_vectors() -> anyhow::Result<()> {
    let secp = get_secp(&mut rand::rng());
    let (mut spends, mut others, mut invalid) = (Vec::new(), 0, 0);
    for line in include_str!("../../../tests/fixtures/bip373.tsv")
        .lines()
        .skip(1)
    {
        let [kind, case, psbt] = line.split('\t').collect::<Vec<_>>()[..] else {
            bail!("not a vector: {line}");
        };
        let psbt = SigningPsbt::from_bytes(psbt.as_bytes())
            .with_context(|| case.to_owned())?
            .psbt;
        let checked = check_fields(&psbt);
        if kind == "invalid" {
            let error = checked.expect_err(case).to_string();
            assert!(error.contains("invalid MuSig2 field"), "{case}: {error}");
            invalid += 1;
            continue;
        }
        checked.with_context(|| case.to_owned())?;
        let in_inputs = participants(&psbt.inputs[0].unknown, PARTICIPANTS);
        let in_outputs = psbt.outputs.iter();
        let in_outputs = in_outputs.flat_map(|o| participants(&o.unknown, OUTPUT_PARTICIPANTS));
        let found = in_inputs
            .chain(in_outputs)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let [(aggregate, participants)] = &found[..] else {
            bail!("{case}: {} aggregate keys", found.len());
        };
        let key = AggregateKey::new(participants.clone())?;
        assert_eq!(key.public_key(), *aggregate, "{case}");
        assert_eq!(aggregate.to_string(), AGGREGATE);
        assert_eq!(key.participants(), participants, "{case}");
        if case.starts_with("Receiving") {
            others += 1;
            continue;
        }
        let signatures = if case.contains("key in a script") {
            check_script_signatures(&psbt, &key.untweaked(), &secp)
        } else if case.contains("output key is a") {
            check_signatures(&psbt, key.untweaked(), &secp)
        } else {
            // The derivation path of the internal key is the only hint of the PSBT
            let internal = psbt.inputs[0].tap_internal_key.context("no internal key")?;
            let (_, (_, path)) = &psbt.inputs[0].tap_key_origins[&internal];
            let path: &[ChildNumber] = path.as_ref();
            assert_eq!(path.is_empty(), !case.contains("derived"), "{case}");
            check_signatures(&psbt, key.spend_key(path, None, &secp)?, &secp)
        };
        spends.push(signatures.with_context(|| case.to_owned())?);
    }
    // Of the four kinds of spend, each before the nonces, with them, and signed
    assert_eq!(spends, [0, 0, 3].repeat(4));
    assert_eq!((others, invalid), (2, 10));
    Ok(())
}
