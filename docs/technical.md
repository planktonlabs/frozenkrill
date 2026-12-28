# Technical details

The encrypted wallet file layout is:
- nonce: 24 bytes,
- salt: 16 bytes,
- encrypted_header: 80 bytes,
- ciphertext: variable length,

The header key is derived by `argon2id` (version `0x13`, parallelism 1, no secret or associated data, 32 bytes of output) from the password as UTF-8 bytes and the `salt` field. The `difficulty` sets its cost:

| Difficulty | Iterations | Memory |
|---|---|---|
| easy | 42 | 262144 KiB |
| normal | 210 | 524288 KiB |
| hard | 930 | 1048576 KiB |
| veryhard | 5500 | 2097152 KiB |

If keyfiles are used, each of them is hashed with [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) in its key derivation mode, with the context `frozenkrill keyfiles derivation`. The input is the content of the keyfile, then the password, then the salt. The 32-byte hashes are sorted and concatenated, the password is appended to them, and `argon2id` gets the result instead of the password. The names and the order of the keyfiles don't matter. A directory stands for all the files in it and in its subdirectories. The code is in [key_derivation.rs](../frozenkrill-core/src/key_derivation.rs).

The `encrypted_header` is encrypted with the derived header key and the `nonce` field, using [XChaCha20-Poly1305](https://en.wikipedia.org/wiki/ChaCha20-Poly1305#XChaCha20-Poly1305_%E2%80%93_extended_nonce_variant) without associated data. The last 16 bytes are the authentication tag.

Once decrypted, the header layout is:
- key: 32 bytes,
- nonce: 24 bytes,
- version: 4 bytes, an unsigned little-endian integer,
- length: 4 bytes, an unsigned little-endian integer,

The `key` encrypts/decrypts the first `length` bytes of `ciphertext` in the same way, with the `nonce` of the header. They include the tag of 16 bytes, and all bytes after them are random padding. Compact files have no padding, so their size tells the length of the seed or the number of keys of a multisig.

Once decrypted we have two options depending on `version`:
- for version = 0, a json compressed with zlib ([RFC 1950](https://www.rfc-editor.org/rfc/rfc1950), not gzip) containing exactly what's shown in the `show-secrets` command.
- for version = 1 to 6, a compact wallet: 1 and 2 are Native SegWit wallets on mainnet and testnet, 3 and 4 are Taproot ones, 5 and 6 are MuSig2 multisigs, with or without a script. A singlesig wallet is just the seed entropy, not compressed. A multisig wallet is compressed with zlib and described below.

### Compact multisig

Its numbers are written like the CompactSize of Bitcoin's transactions: one byte up to 252, and otherwise the byte `fd`, `fe` or `ff` and then 2, 4 or 8 little-endian bytes. It has the number of required signatures, the total number of keys, the number 2, all the keys of the receiving addresses and all those of the change addresses. The order of the keys has no meaning. The descriptors are rebuilt from them: `wsh(sortedmulti(...))` for the versions 1 and 2, and those of the sections below for the others. Each key has:
- the number 1 for an extended public key, or 0 for a raw one,
- its origin: the number 0 if there is none, or else the number 1, the 4 bytes of the master key's fingerprint and a path,
- if it's extended: the 78 bytes of [BIP 32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) without the checksum, the path after the key (0 for receiving or 1 for change), and the number 1 for the final `/*`,
- if it's raw: the number 0 and the 33 bytes of the public key, or the numbers 1 and 32 and the 32 bytes of an x-only one.

Versions up to 0.2.0-rc9 could also make a multisig with a single address, whose keys don't end with `/*`. In its compact file the path after the key is empty, which is the number 0, and another 0 instead of the 1 says that there is no `/*`.

A path is the number of its steps and then each step, with 2147483648 added to the hardened ones. The code is in [encoding/wallet.rs](../frozenkrill-core/src/encoding/wallet.rs).

### Test vector

[v0.1.0-singlesig](../frozenkrill-core/tests/fixtures/wallets/v0.1.0-singlesig) is a testnet wallet made by version 0.1.0 with the difficulty easy, the password `frozenkrill public test password` and one keyfile with the text `frozenkrill public test keyfile`, without a line break. Never use it for real coins. It has these values, and the test suite checks them with other libraries than the program's:

| Field | Value |
|---|---|
| nonce | `500c91055fdbaa443f485919c519553e331d8ff565797dc7` |
| salt | `3da0ea7a6b42dd5c6df01c7d347ae920` |
| derived header key | `6cb8079e1997ef6041652f5c029ea94aa2be7536738839f2b8805d90ff4275a3` |
| key in the header | `13758607c6246100c9ddf39d6806a3ea4adcdb4e6005bd8de203930f46d52456` |
| nonce in the header | `1999d26198f362fbb3687b91e8fb56add9309369314f19a1` |
| version | `0` (`00000000`) |
| length | `860` (`5c030000`) |
| seed phrase | `cart imitate apple floor shy follow raw addict bulk govern buzz popular assault tank prize ethics category spin market used chalk pyramid extend huge` |
| first address | `tb1q2gw4mghge4gn34l95t40emy6q46sqavm5x4pa5` |

### Opening a wallet without frozenkrill

This Python script needs the packages `pynacl` and `blake3`, and `mnemonic` for a compact singlesig wallet. It shows the secrets of a wallet, so run it only on an offline computer. Its arguments are the difficulty, the wallet and the keyfiles. For a compact wallet it prints the version and the [BIP 39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) seed phrase, or the bytes of a multisig in hexadecimal.

```python
import sys, zlib
from getpass import getpass
from blake3 import blake3
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt
from nacl.pwhash.argon2id import kdf

ITERATIONS, MEMORY_KIB = {
    "easy": (42, 262144), "normal": (210, 524288),
    "hard": (930, 1048576), "veryhard": (5500, 2097152),
}[sys.argv[1]]
file = open(sys.argv[2], "rb").read()
keyfiles = [open(path, "rb").read() for path in sys.argv[3:]]
password = getpass().encode()

nonce, salt, header, ciphertext = file[:24], file[24:40], file[40:120], file[120:]
context = "frozenkrill keyfiles derivation"
hashes = sorted(blake3(k + password + salt, derive_key_context=context).digest() for k in keyfiles)
key = kdf(32, b"".join(hashes) + password, salt, ITERATIONS, MEMORY_KIB * 1024)
header = decrypt(header, None, nonce, key)
key, nonce = header[:32], header[32:56]
version, length = (int.from_bytes(header[i : i + 4], "little") for i in (56, 60))
data = decrypt(ciphertext[:length], None, nonce, key)
if version == 0:
    print(version, zlib.decompress(data).decode())
elif len(data) <= 32:
    from mnemonic import Mnemonic
    print(version, Mnemonic("english").to_mnemonic(data))
else:
    print(version, zlib.decompress(data).hex())
```

### Libraries

By default we use [libsodium](https://doc.libsodium.org/)'s implementation of `argon2id` and `XChaCha20-Poly1305`, but there are tests cross-checking alternative libraries. So they can easily be used in future releases if necessary.

## Taproot multisig

A k-of-n Taproot multisig has the descriptors `tr(H,sortedmulti_a(k,...))` for receiving and change addresses, with the keys at `m/48'/0'/0'/3'` (`m/48'/1'/0'/3'` on testnet). [BIP 48](https://github.com/bitcoin/bips/blob/master/bip-0048.mediawiki) defines only the SegWit script types `1'` and `2'`, so `3'` for Taproot is an extension of it and other wallets may use another path.

- `H` is `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`, the point that [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) suggests as an internal key without a known private key. It's the hash of the curve's generator, so anyone can check that nobody chose it. The key path is therefore unusable, and only the script can spend.
- The script is the only one in the tree: `sortedmulti_a` of [BIP 387](https://github.com/bitcoin/bips/blob/master/bip-0387.mediawiki), which sorts the 32-byte public keys of each address and requires exactly k signatures.

A wallet with any other internal key, more scripts, another script, or another number of keys or signatures is refused, because it could be spent in ways that the configuration doesn't show. The test suite compares the addresses and descriptor checksums with Bitcoin Core's.

The library behind frozenkrill's descriptors has `multi_a`, but not `sortedmulti_a`. The [output_descriptor.rs](../frozenkrill-core/src/output_descriptor.rs) file adds it by sorting the keys of each address before building the script. The binary descriptor codec in [encoding/wallet.rs](../frozenkrill-core/src/encoding/wallet.rs) writes such a descriptor with the tag 5. Wallet files don't use that codec: they hold the descriptor as text or, if compact, only the keys.

## MuSig2 multisig

If all the n signers are required, a MuSig2 multisig has the descriptors `tr(musig(...)/0/*)` for receiving addresses and `tr(musig(...)/1/*)` for change ([BIP 390](https://github.com/bitcoin/bips/blob/master/bip-0390.mediawiki)), with the same keys at `m/48'/0'/0'/3'` as the multisig above. An address is derived in these steps:

1. The public keys of the signers' accounts are sorted and aggregated ([BIP 327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)). Their order in the descriptor doesn't matter.
2. The aggregate becomes an extended key with a fixed chain code ([BIP 328](https://github.com/bitcoin/bips/blob/master/bip-0328.mediawiki)), from which the branch and the index are derived.
3. The result is the internal key of a Taproot output without scripts.

If only k of the n signers are required, the multisig is a hybrid of this one and the previous: `tr(musig(K1,...,Kn)/0/*,sortedmulti_a(k,K1/0/*,...,Kn/0/*))`, and the same with `/1/*` for change. The addresses are derived in the same way, but the output also commits to that script, which is the only one in the tree. All the signers spend with a MuSig2 signature, whose key is tweaked by the hash of the script, and any k of them with the script.

Only these forms are accepted: no other scripts, no other steps after `musig(...)`, and no steps or raw keys inside it. The keys in `sortedmulti_a` must be those in `musig`, with the same origins and in the same order, on the same branch. The script must require fewer signatures than keys, and both descriptors as many as the configuration of the wallet says, so that nobody else and no smaller group of signers can spend. The binary descriptor codec writes the form without a script with the tag 6. That of a hybrid is the tag 7, the branch, k, n and the n account keys, each only once. It refuses a k that isn't between 1 and n - 1, so each descriptor has a single encoding.

All the operations with private keys and nonces are those of [libsecp256k1](https://github.com/bitcoin-core/secp256k1), in a newer version than the one for the other signatures. [musig2.rs](../frozenkrill-core/src/musig2.rs) wraps them, so that signing takes the secret nonce away from the caller. The type of a secret nonce can't be copied, printed or serialized. Erasing it is best effort: the program keeps it in a single allocation that is erased when it's dropped, also if the ceremony is abandoned, but the library takes and returns nonces by value, and copies that those calls or the compiler leave on the stack can't be guaranteed to be erased. A program that is killed erases nothing. The operating system can still copy the memory of a program to the disk, by swapping or hibernating, so [disable that](./security.md).

[psbt/musig2.rs](../frozenkrill-core/src/psbt/musig2.rs) makes the two rounds with the fields of [BIP 373](https://github.com/bitcoin/bips/blob/master/bip-0373.mediawiki), in PSBT versions 0 and 2:
- The first round makes a new nonce for each input and loaded signer, from the generators of the program and of the operating system, the private key, the aggregate key and the message to sign. It adds the public nonces to the PSBT.
- The second round needs the same transaction, spent outputs, sighash types and own public nonces as the first. An absent sighash type and an explicit `SIGHASH_DEFAULT` compare equal. In both rounds, the participants (field `0x1a`), the internal key (`tap_internal_key`) and the script tree (`tap_merkle_root` and `tap_scripts`) of the wallet's inputs are checked against the wallet whenever the PSBT has them. If any of this is different, or a `0x1a` is malformed, the ceremony ends, the nonces are erased and a new one has to start.
- It also needs a public nonce (`0x1b`) of every signer in every input of the wallet. If one of another signer is missing or malformed, or a partial signature (`0x1c`) of another signer is malformed or invalid, or one of them is for a script, nothing is signed and the ceremony stays open for another file.
- Then it makes its own partial signatures and verifies them. If those of all the others are there, it also makes the final signature and verifies it.
- In a PSBT version 2, the flags that allow changes to the transaction are cleared by the signatures, not by the nonces.

The same file signs for the script of a hybrid, in one round:
- The PSBT must have the script and its control block. Each of the scripts that it gives must be the one that the wallet derives for the address, with leaf version `0xc0` and a control block that has the wallet's internal key, no other branches and leads to the output being spent.
- The keys that sign come from the opened signers and the address, not from the origins in the PSBT. So it also works for keys without an origin.
- Each signature (`0x14`) is verified before any of them is added, and clears the flags of a PSBT version 2 that allow changes.

`multisig-open` doesn't sign a hybrid in both ways at once:
- The script path refuses inputs with a final or partial signature of the wallet's key, or with any nonce or partial signature of that key for a script. It leaves structurally valid public nonces (`0x1b`, checked for BIP 373 lengths and header public keys) for the key path as they are, also in a PSBT version 2: they sign nothing, and Bitcoin Core always adds them together with its signatures for the script.
- The first round of the key path refuses inputs with signatures for the script (`0x14`).
- The second round accepts them, since Bitcoin Core adds them together with its nonces. It keeps them in the PSBT for other programs, but neither verifies nor uses them to sign by the key path.

`singlesig-open` doesn't know the wallet, so it has none of these rules.

## Signing with a multisig

An opened multisig signs an input only if it derives the script of the spent output itself, on its receiving or change branch. A signer's seed also controls its own accounts and its keys in other multisigs, and the PSBT says which key paths to use, so without this check a PSBT could get a signature for those coins. The PSBT's key origins only suggest which address indexes to try, and the first 100 of each branch are compared if none of them matches.

The participants, the internal key and the script tree that a PSBT gives for a coin of a MuSig2 multisig must be those of the wallet, otherwise nothing is signed. Nonces and partial signatures of the coin's key for a script are refused too, since no script of the wallet has that key.

Before signing with a Taproot script, frozenkrill also checks that:
- it's a BIP 342 script (leaf version `0xc0`) with the hash that the PSBT asks to sign,
- its control block leads to the output being spent, and has the input's internal key if the PSBT gives one,
- it can be decoded and pushes the signer's 32-byte public key,
- it doesn't have `OP_CODESEPARATOR`, which changes what a signature must cover.

## About padding

The ciphertext is padded to a minimum value to avoid exposing the json size and thus avoiding exposing some information about the secrets.

Also by default random bytes are added (see `--min-additional-padding-bytes` and `--max-additional-padding-bytes` on `singlesig-generate` and `multisig-generate`) to make the file size unpredictable.

Note that this layout makes it perfectly possible to write the encrypted wallet directly to a block device (like a SD card). Only the first 64 MiB of a file or device are read to open it.
