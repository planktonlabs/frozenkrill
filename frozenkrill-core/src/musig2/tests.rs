use bitcoin::{
    secp256k1::{Message, SecretKey},
    taproot::TaprootBuilder,
};
use pretty_assertions::assert_eq;
use serde_json::Value;

use upstream::ffi::CPtr;

use super::*;

fn vectors(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

macro_rules! bip327 {
    ($name:literal) => {
        vectors(include_str!(concat!(
            "../../tests/fixtures/bip327/",
            $name,
            ".json"
        )))
    };
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

/// The items of `table` at the indexes that a test case lists
fn picked<'a>(table: &'a Value, indexes: &'a Value) -> impl Iterator<Item = &'a Value> {
    list(indexes)
        .iter()
        .map(|i| &table[i.as_u64().unwrap() as usize])
}

fn bytes<const N: usize>(value: &Value) -> [u8; N] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn is_32_bytes(value: &Value) -> bool {
    value.as_str().is_none_or(|v| v.len() == 64)
}

fn public_key(value: &Value) -> Result<PublicKey, bitcoin::secp256k1::Error> {
    PublicKey::from_slice(&bytes::<33>(value))
}

fn public_keys(table: &Value, indexes: &Value) -> Result<Vec<PublicKey>, String> {
    picked(table, indexes)
        .map(|k| public_key(k).map_err(|e| e.to_string()))
        .collect()
}

fn public_nonces(table: &Value, indexes: &Value) -> Result<Vec<PublicNonce>, musig::ParseError> {
    picked(table, indexes)
        .map(|n| PublicNonce::from_byte_array(&bytes(n)))
        .collect()
}

/// Aggregates in the listed order and applies the tweaks of a test case
fn tweaked(data: &Value, case: &Value) -> Result<musig::KeyAggCache, String> {
    let mut cache = aggregate(&public_keys(&data["pubkeys"], &case["key_indices"])?);
    let Some(x_only) = case.get("is_xonly") else {
        return Ok(cache);
    };
    for (tweak, x_only) in picked(&data["tweaks"], &case["tweak_indices"]).zip(list(x_only)) {
        let tweak = scalar(bytes(tweak)).map_err(|e| e.to_string())?;
        if x_only.as_bool().unwrap() {
            cache.pubkey_xonly_tweak_add(&tweak)
        } else {
            cache.pubkey_ec_tweak_add(&tweak)
        }
        .map_err(|e| e.to_string())?;
    }
    Ok(cache)
}

fn aggregate_nonce(nonces: &[PublicNonce]) -> musig::AggregatedNonce {
    musig::AggregatedNonce::new(&nonces.iter().collect::<Vec<_>>())
}

/// The 64 bytes in which libsecp256k1 keeps a public key
fn raw(key: &upstream::PublicKey) -> [u8; 64] {
    // SAFETY: the pointer comes from a live reference
    unsafe { *key.as_c_ptr() }.underlying_bytes()
}

/// A secret nonce in libsecp256k1's layout: a magic, two scalars and the public key
fn secret_nonce(value: &Value) -> [u8; 132] {
    let nonce: [u8; 97] = bytes(value);
    let key = upstream::PublicKey::from_byte_array_compressed(nonce[64..].try_into().unwrap());
    let mut raw_nonce = [0; 132];
    raw_nonce[..4].copy_from_slice(&[0x22, 0x0e, 0xdc, 0xf1]);
    raw_nonce[4..68].copy_from_slice(&nonce[..64]);
    raw_nonce[68..].copy_from_slice(&raw(&key.unwrap()));
    raw_nonce
}

fn vector_signer(data: &Value) -> Signer {
    Signer(upstream::Keypair::from_secret_bytes(bytes(&data["sk"])).unwrap())
}

#[test]
fn bip327_key_sort() {
    let data = bip327!("key_sort");
    let keys = |name: &str| -> Vec<_> {
        let keys = list(&data[name]).iter();
        keys.map(|k| public_key(k).unwrap()).collect()
    };
    let aggregate = AggregateKey::new(keys("pubkeys")).unwrap();
    assert_eq!(aggregate.participants(), keys("sorted_pubkeys"));
}

#[test]
fn bip327_key_agg() {
    let data = bip327!("key_agg");
    for case in list(&data["valid_test_cases"]) {
        let cache = tweaked(&data, case).unwrap();
        let expected: [u8; 32] = bytes(&case["expected"]);
        assert_eq!(cache.agg_pk().to_byte_array(), expected);
    }
    for case in list(&data["error_test_cases"]) {
        assert!(tweaked(&data, case).is_err(), "{case}");
    }
}

#[test]
fn bip327_nonce_gen() {
    let data = bip327!("nonce_gen");
    // libsecp256k1 only takes messages of 32 bytes, which leaves out two cases
    let (cases, others): (Vec<_>, Vec<_>) = list(&data["test_cases"])
        .iter()
        .partition(|c| is_32_bytes(&c["msg"]));
    assert_eq!((cases.len(), others.len()), (2, 2));
    for case in cases {
        let optional = |name: &str| (!case[name].is_null()).then(|| bytes::<32>(&case[name]));
        let key = upstream::PublicKey::from_byte_array_compressed(bytes(&case["pk"])).unwrap();
        // The vectors have an aggregate key without its participants, so it has to
        // be written in the cache, after the 4 bytes of the magic
        let cache = optional("aggpk").map(|x| {
            let x = upstream::XOnlyPublicKey::from_byte_array(x).unwrap();
            let aggregate = x.public_key(upstream::Parity::Even);
            let mut cache = musig::KeyAggCache::new(&[&key]);
            // SAFETY: the cache has 197 bytes
            unsafe {
                let start = cache.as_mut_ptr().cast::<u8>().add(4);
                start.copy_from_nonoverlapping(raw(&aggregate).as_ptr(), 64);
            }
            cache
        });
        let (secret, public) = musig::new_nonce_pair(
            musig::SessionSecretRand::assume_uniformly_random(bytes(&case["rand_"])),
            cache.as_ref(),
            optional("sk").map(|sk| upstream::SecretKey::from_secret_bytes(sk).unwrap()),
            key,
            optional("msg").as_ref(),
            optional("extra_in"),
        );
        let expected = secret_nonce(&case["expected_secnonce"]);
        assert_eq!(secret.dangerous_into_bytes(), expected);
        let expected: [u8; 66] = bytes(&case["expected_pubnonce"]);
        assert_eq!(public.serialize(), expected);
    }
}

#[test]
fn bip327_nonce_agg() {
    let data = bip327!("nonce_agg");
    for case in list(&data["valid_test_cases"]) {
        let nonces = public_nonces(&data["pnonces"], &case["pnonce_indices"]).unwrap();
        let expected: [u8; 66] = bytes(&case["expected"]);
        assert_eq!(aggregate_nonce(&nonces).serialize(), expected);
    }
    for case in list(&data["error_test_cases"]) {
        let nonces = public_nonces(&data["pnonces"], &case["pnonce_indices"]);
        assert!(nonces.is_err(), "{case}");
    }
}

/// Signs a case of `sign_verify` or `tweak` and verifies the signature
fn check_signature(data: &Value, case: &Value, secret: &Value, aggregated: &Value, msg: &Value) {
    let cache = tweaked(data, case).unwrap();
    let nonces = public_nonces(&data["pnonces"], &case["nonce_indices"]).unwrap();
    let aggregated: [u8; 66] = bytes(aggregated);
    assert_eq!(aggregate_nonce(&nonces).serialize(), aggregated);
    let nonce = musig::AggregatedNonce::from_byte_array(&aggregated).unwrap();
    let session = musig::Session::new(&cache, nonce, &bytes(msg));
    let secret = musig::SecretNonce::dangerous_from_bytes(secret_nonce(secret));
    let signer = vector_signer(data);
    let signature = session.partial_sign(secret, &signer.0, &cache);
    let expected: [u8; 32] = bytes(&case["expected"]);
    assert_eq!(signature.serialize(), expected);
    let nonce = &nonces[case["signer_index"].as_u64().unwrap() as usize];
    assert!(session.partial_verify(&cache, &signature, nonce, signer.0.public_key()));
}

#[test]
fn bip327_sign_verify() {
    let data = bip327!("sign_verify");
    let message = |case: &Value| data["msgs"][case["msg_index"].as_u64().unwrap() as usize].clone();
    let nonce = |i: &Value| {
        let nonce = &data["aggnonces"][i.as_u64().unwrap() as usize];
        musig::AggregatedNonce::from_byte_array(&bytes(nonce))
    };
    // As above, two of the messages don't have 32 bytes
    let (cases, others): (Vec<_>, Vec<_>) = list(&data["valid_test_cases"])
        .iter()
        .partition(|c| is_32_bytes(&message(c)));
    assert_eq!((cases.len(), others.len()), (4, 2));
    for case in cases {
        let aggregated = &data["aggnonces"][case["aggnonce_index"].as_u64().unwrap() as usize];
        let secret = &data["secnonces"][0];
        check_signature(&data, case, secret, aggregated, &message(case));
    }
    for case in list(&data["sign_error_test_cases"]) {
        let cache = tweaked(&data, case);
        let nonce = nonce(&case["aggnonce_index"]);
        match case["comment"].as_str().unwrap() {
            // `SpendKey::generate_nonce` refuses it
            comment if comment.starts_with("The signers pubkey is not in the list") => {}
            // libsecp256k1 aborts the process, which a test can't survive.
            // `Session::sign` consumes the nonce, so it can't get a used one.
            comment if comment.starts_with("Secnonce is invalid") => {}
            _ => assert!(cache.is_err() || nonce.is_err(), "{case}"),
        }
    }
    for case in list(&data["verify_fail_test_cases"]) {
        let Ok(signature) = PartialSignature::from_byte_array(&bytes(&case["sig"])) else {
            assert!(case["comment"] == "Signature exceeds group size");
            continue;
        };
        let cache = tweaked(&data, case).unwrap();
        let nonces = public_nonces(&data["pnonces"], &case["nonce_indices"]).unwrap();
        let session = musig::Session::new(&cache, aggregate_nonce(&nonces), &bytes(&message(case)));
        let i = case["signer_index"].as_u64().unwrap() as usize;
        let key = public_keys(&data["pubkeys"], &case["key_indices"]).unwrap()[i];
        assert!(!session.partial_verify(&cache, &signature, &nonces[i], to_upstream(&key)));
    }
    for case in list(&data["verify_error_test_cases"]) {
        let nonces = public_nonces(&data["pnonces"], &case["nonce_indices"]);
        assert!(tweaked(&data, case).is_err() || nonces.is_err(), "{case}");
    }
}

#[test]
fn bip327_tweak() {
    let data = bip327!("tweak");
    for case in list(&data["valid_test_cases"]) {
        check_signature(
            &data,
            case,
            &data["secnonce"],
            &data["aggnonce"],
            &data["msg"],
        );
    }
    for case in list(&data["error_test_cases"]) {
        assert!(tweaked(&data, case).is_err(), "{case}");
    }
}

#[test]
fn bip327_sig_agg() {
    let data = bip327!("sig_agg");
    let message: [u8; 32] = bytes(&data["msg"]);
    let signatures = |case: &Value| -> Result<Vec<_>, _> {
        picked(&data["psigs"], &case["psig_indices"])
            .map(|s| PartialSignature::from_byte_array(&bytes(s)))
            .collect()
    };
    for case in list(&data["valid_test_cases"]) {
        let cache = tweaked(&data, case).unwrap();
        let nonces = public_nonces(&data["pnonces"], &case["nonce_indices"]).unwrap();
        let nonce = aggregate_nonce(&nonces);
        assert_eq!(nonce.serialize(), bytes::<66>(&case["aggnonce"]));
        let session = musig::Session::new(&cache, nonce, &message);
        let signatures = signatures(case).unwrap();
        let signature = session
            .partial_sig_agg(&signatures.iter().collect::<Vec<_>>())
            .verify(&cache.agg_pk(), &message)
            .unwrap();
        assert_eq!(signature.as_ref(), &bytes::<64>(&case["expected"]));
    }
    for case in list(&data["error_test_cases"]) {
        assert!(signatures(case).is_err(), "{case}");
    }
}

#[test]
fn bip328_synthetic_xpub() {
    let data = vectors(include_str!("../../tests/fixtures/bip328.json"));
    for case in list(&data) {
        let participants: Vec<_> = list(&case["keys"])
            .iter()
            .map(|k| public_key(k).unwrap())
            .collect();
        let key = AggregateKey {
            cache: aggregate(&participants),
            participants,
        };
        assert_eq!(key.public_key().to_string(), case["aggregate_pubkey"]);
        assert_eq!(key.xpub(NetworkKind::Main).to_string(), case["xpub"]);
    }
}

fn signers(n: u8) -> (AggregateKey, Vec<Keypair>) {
    let secp = Secp256k1::new();
    let keys: Vec<_> = (1..=n)
        .map(|i| SecretKey::from_slice(&[i; 32]).unwrap().keypair(&secp))
        .collect();
    let key = AggregateKey::new(keys.iter().map(Keypair::public_key).collect()).unwrap();
    (key, keys)
}

fn first_address(key: &AggregateKey, merkle_root: Option<TapNodeHash>) -> SpendKey {
    let path = [ChildNumber::from(0), ChildNumber::from(7)];
    key.spend_key(&path, merkle_root, &Secp256k1::new())
        .unwrap()
}

#[test]
fn all_the_participants_sign_for_a_derived_output() {
    let secp = Secp256k1::new();
    for (n, script) in [(2, None), (3, None), (5, None), (2, Some(1)), (3, Some(2))] {
        let (aggregate, keys) = signers(n);
        let script = script.map(|byte| ScriptBuf::from_bytes(vec![0x50 + byte]));
        let internal = first_address(&aggregate, None).internal_key();
        // The output of rust-bitcoin for the same scripts
        let tree = match &script {
            None => TaprootBuilder::new(),
            Some(script) => TaprootBuilder::new().add_leaf(0, script.clone()).unwrap(),
        };
        let tree = tree.finalize(&secp, internal).unwrap();
        let key = first_address(&aggregate, tree.merkle_root());
        assert_eq!(key.internal_key(), internal);
        assert_eq!(key.merkle_root().is_some(), script.is_some());
        let expected = tree.output_key();
        assert_eq!(key.script_pubkey(), ScriptBuf::new_p2tr_tweaked(expected));
        let secrets: Vec<_> = keys
            .iter()
            .map(|k| key.generate_nonce(k, [9; 32]).unwrap())
            .collect();
        let nonces: BTreeMap<_, _> = secrets.iter().map(|s| (s.signer(), s.public())).collect();
        let session = key.session(nonces, [9; 32]).unwrap();
        let mut signatures: BTreeMap<_, _> = secrets
            .into_iter()
            .zip(&keys)
            .map(|(nonce, k)| (k.public_key(), session.sign(nonce, k).unwrap()))
            .collect();
        let signature = session.aggregate(&signatures, &secp).unwrap();
        let output = key.output_key().x_only_public_key().0;
        let message = Message::from_digest([9; 32]);
        secp.verify_schnorr(&signature, &message, &output).unwrap();
        if script.is_some() {
            // Without the script the same signers have another key
            let other = first_address(&aggregate, None).output_key();
            let other = other.x_only_public_key().0;
            assert!(secp.verify_schnorr(&signature, &message, &other).is_err());
        }

        // Another participant's signature isn't mistaken for this one's
        let first = signatures[&keys[0].public_key()];
        signatures.insert(keys[1].public_key(), first);
        let error = session.aggregate(&signatures, &secp).unwrap_err();
        assert!(error.to_string().contains("is invalid"), "{error}");
        signatures.remove(&keys[1].public_key());
        let error = session.aggregate(&signatures, &secp).unwrap_err();
        assert!(error.to_string().contains("is missing"), "{error}");
    }
}

#[test]
fn a_nonce_only_signs_what_it_was_generated_for() {
    let (aggregate, keys) = signers(2);
    let key = first_address(&aggregate, None);
    let other_key = aggregate
        .spend_key(&[ChildNumber::from(1)], None, &Secp256k1::new())
        .unwrap();
    let with_script = first_address(&aggregate, Some(TapNodeHash::assume_hidden([1; 32])));
    let nonce = |signer: usize| key.generate_nonce(&keys[signer], [9; 32]).unwrap();
    let nonces = |a: &SecretNonce, b: &SecretNonce| {
        BTreeMap::from([(a.signer(), a.public()), (b.signer(), b.public())])
    };
    let refused = |session: &Session, nonce, signer| {
        let error = session.sign(nonce, signer).unwrap_err();
        assert!(error.to_string().contains("something else"), "{error}");
    };

    let (a, b) = (nonce(0), nonce(1));
    let all = nonces(&a, &b);
    refused(&key.session(all.clone(), [8; 32]).unwrap(), a, &keys[0]);
    refused(
        &other_key.session(all.clone(), [9; 32]).unwrap(),
        b,
        &keys[1],
    );
    let (a, b) = (nonce(0), nonce(1));
    let all = nonces(&a, &b);
    refused(&with_script.session(all, [9; 32]).unwrap(), a, &keys[0]);
    let (a, b) = (nonce(0), nonce(1));
    let session = key.session(nonces(&a, &b), [9; 32]).unwrap();
    refused(&session, a, &keys[1]);
    // Same signer, message and key, but the others have seen another nonce
    refused(&session, nonce(1), &keys[1]);
    session.sign(b, &keys[1]).unwrap();
}

/// A signer who sees the nonce of another one can choose its own so that they cancel out. BIP 327 goes
/// on with an aggregate at infinity, and the signature of the one who cheated is what fails.
#[test]
fn nonces_that_cancel_out_are_harmless() {
    let secp = Secp256k1::new();
    let (aggregate, keys) = signers(2);
    let key = first_address(&aggregate, None);
    let nonce = key.generate_nonce(&keys[0], [9; 32]).unwrap();
    let mut negated = nonce.public().serialize();
    negated[0] ^= 1;
    negated[33] ^= 1;
    let negated = PublicNonce::from_byte_array(&negated).unwrap();
    let sum = aggregate_nonce(&[nonce.public(), negated]);
    assert_eq!(sum.serialize(), [0; 66]);
    let nonces = BTreeMap::from([
        (nonce.signer(), nonce.public()),
        (keys[1].public_key(), negated),
    ]);
    let session = key.session(nonces, [9; 32]).unwrap();
    let signature = session.sign(nonce, &keys[0]).unwrap();
    let signatures = keys.iter().map(|k| (k.public_key(), signature)).collect();
    let error = session.aggregate(&signatures, &secp).unwrap_err();
    let cheater = keys[1].public_key().to_string();
    assert!(error.to_string().contains(&cheater), "{error}");
}

#[test]
fn every_nonce_is_new_and_only_for_participants() {
    let (aggregate, keys) = signers(2);
    let key = first_address(&aggregate, None);
    let nonces: Vec<_> = (0..2)
        .map(|_| key.generate_nonce(&keys[0], [9; 32]).unwrap())
        .collect();
    assert_ne!(nonces[0].public(), nonces[1].public());

    let (_, others) = signers(3);
    let foreign = key.generate_nonce(&others[2], [9; 32]);
    assert!(foreign.err().unwrap().to_string().contains("participant"));

    let mut public = BTreeMap::from([(nonces[0].signer(), nonces[0].public())]);
    let missing = key.session(public.clone(), [9; 32]).err().unwrap();
    assert!(missing.to_string().contains("is missing"), "{missing}");
    public.insert(keys[1].public_key(), nonces[1].public());
    public.insert(others[2].public_key(), nonces[1].public());
    let extra = key.session(public, [9; 32]).err().unwrap();
    assert!(extra.to_string().contains("isn't a participant"), "{extra}");
}

/// BIP 327 allows the same key twice, and its vectors have such aggregates, but the wallets don't
#[test]
fn repeated_participants_have_no_session() {
    let (_, keys) = signers(2);
    let [a, b] = [0, 1].map(|i| keys[i].public_key());
    let key = first_address(&AggregateKey::new(vec![a, b, a]).unwrap(), None);
    let nonces = keys.iter().map(|k| {
        let nonce = key.generate_nonce(k, [9; 32]).unwrap();
        (nonce.signer(), nonce.public())
    });
    let error = key.session(nonces.collect(), [9; 32]).err().unwrap();
    assert!(error.to_string().contains("is repeated"), "{error}");
}

/// This doesn't compile if a secret nonce could be copied or printed: the
/// path to `check` is then ambiguous.
#[test]
fn a_secret_nonce_cannot_be_copied_or_printed() {
    trait Ambiguous<A> {
        fn check() {}
    }
    struct Copies;
    struct Prints;
    struct Shows;
    impl<T> Ambiguous<()> for T {}
    impl<T: Clone> Ambiguous<Copies> for T {}
    impl<T: std::fmt::Debug> Ambiguous<Prints> for T {}
    impl<T: serde::Serialize> Ambiguous<Shows> for T {}
    <SecretNonce as Ambiguous<_>>::check();
    // Signing takes the nonce itself, not a reference to it
    let _: fn(&Session<'static>, SecretNonce, &Keypair) -> anyhow::Result<PartialSignature> =
        Session::sign;
}
