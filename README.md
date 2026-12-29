# frozenkrill 🧊🦐
A minimalist Bitcoin wallet focused on cold storage

Loved both by whales 🐋 and small fish 🐟

## ⚠️ WARNING: this software should be considered beta, proceed with caution

# Features
- Brute-force/dictionary attack protection through [argon2id](https://en.wikipedia.org/wiki/Argon2) (for the [key derivation algorithm](https://en.wikipedia.org/wiki/Key_derivation_function)) with a __paranoid__ tuning
  - Minimum 20 seconds/512MB of RAM to derive a key using a modern CPU on default `--difficulty normal`, up to 40 minutes/2GB RAM on `--difficulty veryhard`
- Safe [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) seed generation with the option for the user to **input 12/24 words** (complete seed) or **11/23 words** (automatic generation of the last word/checksum)
- Also implements the following wallet standards:
  -  [BIP-84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP-86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) (Taproot) for singlesig
  -  [BIP-48](https://github.com/bitcoin/bips/blob/master/bip-0048.mediawiki) paths for multisig: its script type `2'` for SegWit, and `3'` for Taproot (a script, [MuSig2](./docs/usage.md#musig2-multisig) or both), which BIP-48 doesn't define
  -  [Output Descriptors](https://github.com/bitcoin/bitcoin/blob/master/doc/descriptors.md) for future-proof compatibility
- Support for any number of [keyfiles](./docs/keyfiles.md), including large ones
- Single, lightweight binary with reduced dependencies
- Simple CLI-interface that makes it easy to do safe operations and hard to make unsafe ones
  - Including a password strength checker based on [Dropbox's one](https://github.com/dropbox/zxcvbn)
- Encrypted files are small and look like random data, there are no headers or magic numbers, making it easier to hide them
- Tries to be future-proof by using algorithms with multiple open-source implementations in many languages

More details on [technical details section](./docs/technical.md)

# What is a cold storage wallet?
A cold storage wallet is used to receive and store bitcoins without an internet connection. If the wallet is manipulated (created or read) in a safe environment, like a trusted offline computer running an ephemeral (no disk installation), minimalist, open-source Unix distribution (Linux/BSD), it's almost impossible to leak the private keys (seed phrases/mnemonics). Therefore, it's a safe way to _hodl_ bitcoins in the long term.

# Self custody
> 99% of people holding crypto on their own will end up losing it

_-- Old Chinese curse_

Being able to secure the keys of a wallet without losing it is the most challenging aspect of Bitcoin from a user's perspective. If it's too easy to retrieve the keys, then anyone can do it, therefore the funds will be stolen. If it's too hard, then even the owner may eventually be unable to do it, causing the funds to be lost.

`frozenkrill` tries to improve the "retrievability" of bitcoin keys by creating an encrypted file that can be backed up to any digital medium securely.

# How frozenkrill works?
frozenkrill is a simple executable that:
1) Generates a strongly encrypted file containing the standard [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) seeds
2) Generates the receiving addresses/xpub from these seeds (and other useful parameters like derivation paths)
3) Signs supported PSBTs using the encrypted wallet

If a [keyfile](./docs/keyfiles.md) and a strong password are used, coupled with the builtin brute force protections, it's possible to save the wallet file in relatively unsafe storage system (like cloud providers, email or with friends).

It isn't about using `frozenkrill` _or_ a hardware wallet: the idea is to combine both, and ideally frozenkrill would run inside a hardware wallet. See [frozenkrill vs hardware wallets](./docs/hw.md), [what keyfiles are](./docs/keyfiles.md) and the [duress wallet (aka plausible deniability aka decoy wallet)](./docs/duress.md).

# Installation
The recommended way is to download and boot [our minimalist Alpine distribution](https://github.com/planktonlabs/bootable-frozenkrill) without an internet connection on a computer you trust. For more security considerations, see [this document](./docs/security.md)

Alternatively download the source code or Linux binary on [GitHub Releases](https://github.com/planktonlabs/frozenkrill/releases) and verify its signature as described in [Release.md](./Release.md)

To build from source, install [Nix](https://nixos.org/download/) and run this from the source directory:

```shell
$ nix --extra-experimental-features 'nix-command flakes' develop -c cargo build --release --locked
```

On x86_64 Linux, `.cargo/config.toml` selects the static `x86_64-unknown-linux-musl` target. Run `target/x86_64-unknown-linux-musl/release/frozenkrill --help` to check the build. On aarch64 Linux and macOS, the Nix shell selects the native target and the binary is at `target/<rust-target>/release/frozenkrill`. See [Release.md](./Release.md) for details.

Without Nix, install Rust with [rustup](https://rustup.rs/) and pass your native target. For example, `cargo build --release --locked --target x86_64-unknown-linux-gnu` produces `target/x86_64-unknown-linux-gnu/release/frozenkrill`. Put the binary on your `PATH` for the examples below, or invoke it by its path.

To run the unit and integration tests, replace `cargo build --release --locked` in the Nix command with `cargo test --release --workspace`. Without Nix, run `cargo test --release --workspace` with the same `--target` used to build.

## Other ways of installing
[https://github.com/planktonlabs/frozenkrill](https://github.com/planktonlabs/frozenkrill) and [https://github.com/planktonlabs/bootable-frozenkrill](https://github.com/planktonlabs/bootable-frozenkrill) are the only official repositories. There are no other official installation alternatives. **Don't trust binaries in package managers or found anywhere else on Internet**. In future official packages _may_ be added to some Linux/BSD distributions if it makes sense (e.g [Tails](https://tails.boum.org/))

### Does it run on Windows, MacOS, Android/iOS, etc?
`frozenkrill` isn't a general purpose software wallet: it's focused on a very specific use case, a secure way to generate private keys that can be stored in digital mediums. [It's an alternative to current-gen hardware wallets for some users](./docs/hw.md). For PC users, our [ISO image](https://github.com/planktonlabs/bootable-frozenkrill) should be good enough to everyone (if it's not, [open an issue](https://github.com/planktonlabs/bootable-frozenkrill/issues) describing your use case so we can improve it). Regarding smartphones, supporting an open-source Android distribution focused on security (e.g [GrapheneOS](https://grapheneos.org/)) is an interesting possibility, but completely untested. It may run on other operating systems, but in this case a hardware wallet will probably be a better solution.

# Quick-start in interactive mode
Just type `frozenkrill interactive` and choose the options.

(note: `difficulty easy` is used in these examples just for demonstration purposes, better leave it at the default `normal` level in real world usage)

**The wallets, seed phrases and keys in these recordings and in all the examples are public. Never send funds to them.**

## Generating a wallet
![generate wallet](./docs/images/generate_single_interactive.gif)

## Generating QR code to receive payments
![qr code generate](./docs/images/show_qr_code_interactive.gif)

## Signing a PSBT
![sign psbt](./docs/images/sign_psbt_interactive.gif)

## Show the secrets
This will show the **seed phrase** and the private key (**xpriv**). Should be used only on special circumstances. The above method of signing a PSBT is the recommended way to make a transaction.

![show secrets](./docs/images/show_secrets_interactive.gif)

# CLI examples
More walkthroughs (Taproot, multisig, MuSig2, batch generation, seed recovery, duress wallets) are in [docs/usage.md](./docs/usage.md).

**⚠️ Multisig interoperability with other wallets is incomplete and requires further testing.**

## Generate a wallet with a keyfile
```shell
$ frozenkrill singlesig-generate --keyfile cuteimage.jpg mywallet
```
The [keyfile](./docs/keyfiles.md) is optional but recommended. The generated **encrypted wallet file** is `mywallet`. This file should be **backed up to multiple places**. **If you lose it, you lose any balance on your wallet**. `mywallet_pub.json` holds the receiving addresses (default: 100), the xpub and other public information. Fund only an address generated by your own wallet.

## Signing a PSBT (Partially Signed Bitcoin Transaction)
Using another wallet (like electrum) to generate a PSBT (`wallet_1-00aacc123.psbt` here), then we can load the encrypted wallet to sign it:

```shell
$ frozenkrill singlesig-open mywallet --keyfile cuteimage.jpg sign-psbt wallet_1-00aacc123.psbt
```

This generates `wallet_1-00aacc123_signed.psbt`, which you can load in a wallet connected to a Bitcoin node to broadcast it.

Before you confirm, frozenkrill shows the coin of every input, every output, the fee and how much you sign for in total. Only outputs matching the wallet's change branch are labelled **Change**, with their index. An unusually high index deserves a second look. All other outputs, including unrecognised change, are labelled **Output**. See [the full walkthrough](./docs/usage.md#signing-a-psbt-partially-signed-bitcoin-transaction) or [try it with a public example wallet](./docs/examples/README.md).

### Full previous transactions are required
Every input of the PSBT must include its full previous transaction (`non_witness_utxo` in [BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)), otherwise frozenkrill refuses to sign. Without it, whoever created the PSBT could lie about the input amounts, show you a small fee and have you pay a huge one. Only PSBTs whose inputs are all Taproot can leave them out. [Which wallets include them](./docs/usage.md#full-previous-transactions-are-required).

# Contributions/Donations
All testing and feedback is welcome, see below for contact information.

If contributing with code, please take into account the [roadmap](./docs/roadmap.md) if it's a new feature. If in doubt, open an issue before.

The required `test` check covers formatting, Clippy, application unit tests, and all core tests on pull requests and in the merge queue.
Full GNU and musl builds, CLI tests, ARM suites, and security audits run as non-required checks on PRs and pushes to `master`;
oracle fuzzing runs on PRs and daily.

If you want to make a donation, you can get a lightning invoice or bitcoin address at [https://ln.galtland.network/](https://ln.galtland.network/), you can also send to our lightning address `donations@galtland.network` using any [lnurl supporting wallet](https://github.com/lnurl/luds)

# Contact
You can open an [issue on github](https://github.com/planktonlabs/frozenkrill/issues) or send an email to the main author Data Retriever: dr AT galtland DOT io

# License
frozenkrill is distributed under the terms of both the MIT license and the Apache License (Version 2.0).

See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT) for details.

# Documentation

- Command-line walkthroughs for generation, signing, multisig, seed recovery and duress wallets. [Usage](./docs/usage.md)
- Sign a PSBT with a public example wallet and compare the result. [Example files](./docs/examples/README.md)
- Signing guarantees, limits and reproducible checks. [Proofs](./docs/proofs.md)
- Using frozenkrill safely. [Security](./docs/security.md)
- Choosing and using keyfiles. [Keyfiles](./docs/keyfiles.md)
- Duress and decoy wallets. [Duress](./docs/duress.md)
- How frozenkrill fits alongside hardware wallets. [Hardware wallets](./docs/hw.md)
- File format, key derivation and encryption. [Technical details](./docs/technical.md)
- Short- and long-term goals. [Roadmap](./docs/roadmap.md)
- Building releases and verifying signatures. [Release](./Release.md)
