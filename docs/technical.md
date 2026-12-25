# Technical details

The encrypted wallet file layout is:
- nonce: 24 bytes,
- salt: 16 bytes,
- encrypted_header: 80 bytes,
- ciphertext: variable length,

The header key is derived by `argon2id` according to the `difficulty` parameters using as input the `user password` concatenated with the `salt` field. If keyfiles are used, a set of hashes will be deterministically calculated and concatenated to the other inputs. For details see the [key_derivation.rs](../frozenkrill-core/src/key_derivation.rs) file.

Using [XChaCha20-Poly1305](https://en.wikipedia.org/wiki/ChaCha20-Poly1305#XChaCha20-Poly1305_%E2%80%93_extended_nonce_variant) and the `nonce` field the `encrypted_header` header is encrypted/decrypted using above derived header key.

Once decrypted, the header layout is:
- key: 32 bytes,
- nonce: 24 bytes,
- version: 4 bytes,
- length: 4 bytes,

The `key` encrypts/decrypts the first `length` bytes of `ciphertext` using the header `nonce` and `XChaCha20-Poly1305`.

Once decrypted we have two options depending on `version`:
- for version = 0, a gzipped json containing exactly what's in show in the `show-secrets` command.
- for version = 1 to 4, a compact wallet: 1 and 2 are Native SegWit wallets on mainnet and testnet, 3 and 4 are Taproot ones. A singlesig wallet is just the seed entropy. A multisig wallet is gzipped and has the number of required signatures, the total number of keys, the public keys of the receiving addresses and those of the change addresses. The descriptors are rebuilt from them

By default we use [libsodium](https://doc.libsodium.org/)'s implementation of `argon2id` and `XChaCha20-Poly1305`, but there are tests cross-checking alternative libraries. So they can easily be used in future releases if necessary.

## Taproot multisig

A k-of-n Taproot multisig has the descriptors `tr(H,sortedmulti_a(k,...))` for receiving and change addresses, with the keys at `m/48'/0'/0'/3'` (`m/48'/1'/0'/3'` on testnet). [BIP 48](https://github.com/bitcoin/bips/blob/master/bip-0048.mediawiki) defines only the SegWit script types `1'` and `2'`, so `3'` for Taproot is an extension of it and other wallets may use another path.

- `H` is `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, the point that [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) suggests as an internal key without a known private key. It's the hash of the curve's generator, so anyone can check that nobody chose it. The key path is therefore unusable, and only the script can spend.
- The script is the only one in the tree: `sortedmulti_a` of [BIP 387](https://github.com/bitcoin/bips/blob/master/bip-0387.mediawiki), which sorts the 32-byte public keys of each address and requires exactly k signatures.

A wallet with any other internal key, more scripts, another script, or another number of keys or signatures is refused, because it could be spent in ways that the configuration doesn't show. The test suite compares the addresses and descriptor checksums with Bitcoin Core's.

The library behind frozenkrill's descriptors has `multi_a`, but not `sortedmulti_a`. The [output_descriptor.rs](../frozenkrill-core/src/output_descriptor.rs) file adds it by sorting the keys of each address before building the script. The binary descriptor codec in [encoding/wallet.rs](../frozenkrill-core/src/encoding/wallet.rs) writes such a descriptor with the tag 5. Wallet files don't use that codec: they hold the descriptor as text or, if compact, only the keys.

## Signing with a multisig

An opened multisig signs an input only if it derives the script of the spent output itself, on its receiving or change branch. A signer's seed also controls its own accounts and its keys in other multisigs, and the PSBT says which key paths to use, so without this check a PSBT could get a signature for those coins. The PSBT's key origins only suggest which address indexes to try, and the first 100 of each branch are compared if none of them matches.

Before signing with a Taproot script, frozenkrill also checks that:
- it's a BIP 342 script (leaf version `0xc0`) with the hash that the PSBT asks to sign,
- its control block leads to the output being spent, and has the input's internal key if the PSBT gives one,
- it can be decoded and pushes the signer's 32-byte public key,
- it doesn't have `OP_CODESEPARATOR`, which changes what a signature must cover.

## About padding

The ciphertext is padded to a minimum value to avoid exposing the json size and thus avoiding exposing some information about the secrets.

Also by default random bytes are added (see `--min-additional-padding-bytes` and `--max-additional-padding-bytes` on `singlesig-generate` and `multisig-generate`) to make the file size unpredictable.

Note that this layout makes it perfectly possible to write the encrypted wallet directly to a block device (like a SD card).