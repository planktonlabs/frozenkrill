//! Opens a wallet with nothing but what docs/technical.md says, and with other libraries.
use std::io::Read;

use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Aead};

const DOCUMENT: &str = include_str!("../../docs/technical.md");
const WALLET: &[u8] = include_bytes!("fixtures/wallets/v0.1.0-singlesig");
const KEYFILE: &[u8] = include_bytes!("fixtures/wallets/keyfile.txt");
const PASSWORD: &[u8] = b"frozenkrill public test password";

/// The value of a field in the table of the test vector.
fn documented(field: &str) -> &'static str {
    let row = DOCUMENT.split_once(&format!("\n| {field} | ")).unwrap().1;
    let value = row.split(" |\n").next().unwrap();
    value.trim_matches(['`', ')']).rsplit('`').next().unwrap()
}

fn decrypt(key: &[u8], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.try_into().unwrap());
    cipher.decrypt(nonce.try_into().unwrap(), data).unwrap()
}

#[test]
fn the_documented_test_vector_is_right() {
    let (nonce, salt, header, ciphertext) = (
        &WALLET[..24],
        &WALLET[24..40],
        &WALLET[40..120],
        &WALLET[120..],
    );
    assert_eq!(hex::encode(nonce), documented("nonce"));
    assert_eq!(hex::encode(salt), documented("salt"));

    // The values below are those that the text, the table and the script have
    for value in [
        "`frozenkrill public test password`",
        "`frozenkrill public test keyfile`",
        "with the context `frozenkrill keyfiles derivation`",
        "context = \"frozenkrill keyfiles derivation\"",
        "| easy | 42 | 262144 KiB |",
        "\"easy\": (42, 262144)",
    ] {
        assert!(DOCUMENT.contains(value), "{value}");
    }
    assert_eq!(KEYFILE, b"frozenkrill public test keyfile");
    let context = "frozenkrill keyfiles derivation";
    let hash = blake3::derive_key(context, &[KEYFILE, PASSWORD, salt].concat());
    let params = argon2::Params::new(262144, 42, 1, None).unwrap();
    let mut key = [0; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(&[&hash, PASSWORD].concat(), salt, &mut key)
        .unwrap();
    assert_eq!(hex::encode(key), documented("derived header key"));

    let header = decrypt(&key, nonce, header);
    let (key, nonce) = (&header[..32], &header[32..56]);
    assert_eq!(hex::encode(key), documented("key in the header"));
    assert_eq!(hex::encode(nonce), documented("nonce in the header"));
    assert_eq!(hex::encode(&header[56..60]), documented("version"));
    assert_eq!(hex::encode(&header[60..]), documented("length"));
    let length = u32::from_le_bytes(header[60..].try_into().unwrap()) as usize;

    let mut json = String::new();
    flate2::read::ZlibDecoder::new(&decrypt(key, nonce, &ciphertext[..length])[..])
        .read_to_string(&mut json)
        .unwrap();
    for value in ["seed phrase", "first address"].map(documented) {
        assert!(json.contains(&format!("\"{value}\"")), "{value}");
    }
}
