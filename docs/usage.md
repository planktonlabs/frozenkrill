# Using frozenkrill from the command line

These walkthroughs show the main commands. For the interactive mode, installation and an overview, see the
[README](../README.md).

**Every wallet, seed phrase, key and address shown on this page is a public example. Never send funds to them.**

## Generate a wallet with a keyfile
```shell
$ frozenkrill singlesig-generate --keyfile cuteimage.jpg mywallet
```
This example uses [keyfiles](./keyfiles.md), the parameter is optional but recommended. It can be called multiple times and also reference directories (that will be transversed recursively), like `--keyfile file1.txt --keyfile file2.jpg --keyfile secretfolder`

The generated **encrypted wallet file** is `mywallet`. This file should be **backed up to multiple places**. **If you lose it, you lose any balance on your wallet**.

The `mywallet_pub.json` will be the file containing the receiving addresses, public keys and other information. I can be generated again if needed with the command `frozenkrill singlesig-open mywallet --keyfile cuteimage.jpg export-public-info`.

Let's take a look at it:
```shell
$ head -n 21 mywallet_pub.json 
{
  "version": 0,
  "sigtype": "singlesig",
  "master_fingerprint": "84577e03",
  "singlesig_xpub": "zpub6rerbAfYxT86ZiHXkVYcJJLMFZzy5MF1gLmjuDFNxwN3NPZEC5PesEhzm5AYY7TJixkEAeFrNFRWEyRKLN9jLtNLeZkk2YchzaPkyL7eXqw",
  "singlesig_derivation_path": "84'/0'/0'",
  "multisig_xpub": "Zpub75EVv3vodU4dLT8VaR4eworLZJY1gnKyE1thSST7oQNMvPheFPLNfZhj9em55PyMtcju8A3DzTP3n8HCwgK7JbLJ6KKZf22f4Lw9ouMS2C2",
  "multisig_derivation_path": "48'/0'/0'/2'",
  "singlesig_receiving_output_descriptor": "wpkh([84577e03/84'/0'/0']xpub6CzKyqKif638s7uJ5myMt89Ludi5C7G1r7jJLRTcCvcHGBvmgm4Xd7PiifFNYJ9TugWcfh4jSviQUQCBtyKhkR18utMtriyjT8GUCAqCaC7/0/*)#x703tmpk",
  "singlesig_change_output_descriptor": "wpkh([84577e03/84'/0'/0']xpub6CzKyqKif638s7uJ5myMt89Ludi5C7G1r7jJLRTcCvcHGBvmgm4Xd7PiifFNYJ9TugWcfh4jSviQUQCBtyKhkR18utMtriyjT8GUCAqCaC7/1/*)#h22skw3w",
  "script_type": "segwit-native",
  "network": "bitcoin",
  "receiving_addresses": [
    {
      "address": "bc1qrmyaygpejj2kczmuxc29g4mtust8058xz5tuay",
      "derivation_path": "84'/0'/0'/0/0"
    },
    {
      "address": "bc1q5shm02hkpexm6mwt695t5hmmsc7lkd4rl0af2n",
      "derivation_path": "84'/0'/0'/0/1"
    },

```

The `singlesig_xpub` can be used to generate any address if imported in another wallet. But this isn't necessary as we have already generate many receiving addresses (default: 100). So you can just pick an address and send bitcoins to it.

## Signing a PSBT (Partially Signed Bitcoin Transaction)
Using another wallet (like electrum) to generate a PSBT (`wallet_1-00aacc123.psbt` here), then we can load the encrypted wallet to sign it:

```shell
$ frozenkrill singlesig-open mywallet --keyfile cuteimage.jpg sign-psbt wallet_1-00aacc123.psbt
```

This will generate `wallet_1-00aacc123_signed.psbt`. Which can be loaded again on a wallet connected to a bitcoin node to be broadcasted.

Before you confirm, frozenkrill shows every output and the fee. Only outputs whose address it derives itself are labelled **Change**, along with their index, whatever the PSBT says. An unusually high index deserves a second look. Any output without a matching script on the wallet's change branch appears as **Output**, including unrecognised change.

### Full previous transactions are required
Every input of the PSBT must include its full previous transaction (`non_witness_utxo` in [BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)), otherwise frozenkrill refuses to sign. Without it, whoever created the PSBT could lie about the input amounts, show you a small fee and have you pay a huge one.

Frozenkrill reads PSBT versions 0 and 2 in binary or base64 and saves a binary file in the same PSBT version. Electrum includes full previous transactions for segwit v0 inputs when available. Sparrow's file export keeps them when present, though some hardware wallet profiles and QR exports omit them. Bitcoin Core's wallet can add previous transactions it knows. Since Core 26, `utxoupdatepsbt` can fetch them from the mempool or, with `-txindex`, the blockchain.

To try signing with a public example wallet, see [the example files](./examples/README.md).

## Generating 3 wallets in a batch, each one containing a 12 word seed phrase
```shell
$ frozenkrill singlesig-batch-generate-export --wallets-quantity 3 --use-12-words
```
For instance this generates:
```shell
$ ls
wallet_1xyk7ma3kh6d5z9x  wallet_1xyk7ma3kh6d5z9x_pub.json  wallet_a195x70g4vr5pme2  wallet_a195x70g4vr5pme2_pub.json  wallet_rhwwncr0959z2zfn  wallet_rhwwncr0959z2zfn_pub.json
```

## Generating a 2-of-3 multisig

### ⚠️ WARNING: although the current multisig implementation is fully functional if used as shown, __interoperability with other wallets is incomplete and requires further testing__

For instance using the above output:
```
$ frozenkrill multisig-generate --encrypted-wallet-output-file ms 2-of-3 wallet_*.json
or
$ frozenkrill multisig-generate --encrypted-wallet-output-file ms 2-of-3 wallet_1xyk7ma3kh6d5z9x wallet_a195x70g4vr5pme2 wallet_rhwwncr0959z2zfn
```

This generates the encrypted `ms` and the plaintext `ms_pub.json`

```shell
$ head -n 15 ms_pub.json 
{
  "version": 0,
  "sigtype": "2-of-3",
  "network": "bitcoin",
  "receiving_output_descriptor": "wsh(sortedmulti(2,[1c2b4725/48'/0'/0'/2']xpub6Dp8hC2nCxMi8E8LwP8Wd2KzTnoe7PE8eRXt411uwvNqvwxYCGRiAxZvu4GRQQmXisb5PvUmERsehSPCU7SJAJDYri3BB3q9YzymHs4idPS/0/*,[88c3e90a/48'/0'/0'/2']xpub6DrbCDR2BEyrc9yFqvwb1rUPamk9ULmn9RSFBykKxWu3Ryh7bYoFAM9vhGiZ7fgVSSu2MB4UzUGvkreuVuH19rwAcZ4skxVb9R5PzXn1dMu/0/*,[a0342720/48'/0'/0'/2']xpub6Er6q7NDEyU4Z4KRZFMqh5R5vWbQXhnL4PhCpkXMW1CVq4N7VdccEX2RoTuAZXTmVqaTirR4JcmnDkEASVwetHZkisiqmhjmKBUd6KndpcC/0/*))#vcntmeq2",
  "change_output_descriptor": "wsh(sortedmulti(2,[1c2b4725/48'/0'/0'/2']xpub6Dp8hC2nCxMi8E8LwP8Wd2KzTnoe7PE8eRXt411uwvNqvwxYCGRiAxZvu4GRQQmXisb5PvUmERsehSPCU7SJAJDYri3BB3q9YzymHs4idPS/1/*,[88c3e90a/48'/0'/0'/2']xpub6DrbCDR2BEyrc9yFqvwb1rUPamk9ULmn9RSFBykKxWu3Ryh7bYoFAM9vhGiZ7fgVSSu2MB4UzUGvkreuVuH19rwAcZ4skxVb9R5PzXn1dMu/1/*,[a0342720/48'/0'/0'/2']xpub6Er6q7NDEyU4Z4KRZFMqh5R5vWbQXhnL4PhCpkXMW1CVq4N7VdccEX2RoTuAZXTmVqaTirR4JcmnDkEASVwetHZkisiqmhjmKBUd6KndpcC/1/*))#fdc39lsz",
  "receiving_addresses": [
    {
      "address": "bc1q9h4r8pk4p6ufsaaqpk5w09h7fr983nf9pcef6vfqcujawge2m3ssaqs7dp",
      "index": 0
    },
    {
      "address": "bc1qjykfx8d9jse8f8gmu63r5n5gw95nx0yrur5y2exszsq4k64jc07szyr27h",
      "index": 1
    },
```

## Signing a multisig PSBT
Supposing a PSBT `wallet_1-00ded6dd.psbt` generated by some wallet, then we can sign it using one or more signers plus the multisig wallet information:
```shell
$ frozenkrill multisig-open ms -i wallet_1xyk7ma3kh6d5z9x sign-psbt wallet_1-00ded6dd.psbt
```

This will generate `wallet_1-00ded6dd_signed.psbt`, which can be loaded on other wallets for additional signatures and eventually be broadcasted to the network.

A signer opened alone with `singlesig-open` can sign too, but it doesn't know the other keys, so it shows the multisig's change as **Output**. Use `multisig-open` to have the change recognized.

## Recovering the seed phrase

It's unecessary to get the seed phrase because:
1) To receive bitcoins, just use a receiving address (generated on the public info json file, through the xpub information or using the `show-receiving-qr-code` command)
2) To send the coins, just load the xpub in a wallet connected to a bitcoin node and generate a PSBT (as defined by [BIP 174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki)) then use the `sign-psbt` command

But if for any reason you want to get the seed, it's possible.

Based on the above example, the command would be:
```shell
$ frozenkrill singlesig-open mywallet --keyfile cuteimage.jpg show-secrets
Error: This operation will expose secrets in plaintext, run the command again adding the --acknowledge-dangerous-operation flag if you know what you're doing
```

`frozenkrill` will correctly warn the user that this is a dangerous operation. So you should only show your seed if you know what you are doing.

Running again acknowledging the risk:
```shell
$ frozenkrill singlesig-open mywallet --keyfile cuteimage.jpg show-secrets --acknowledge-dangerous-operation
✔ Password · ********
 > Using difficulty = Normal (min 20-40s, 512MB of RAM)
 > The above time is an estimate for modern cpus
 > It may take much longer on some platforms
 > This is our main protection against brute force attacks
●●●●●● Key derivation finished in 37s                                                                                                                                                                                              

{
  "version": 0,
  "sigtype": "singlesig",
  "seed_phrase": "purity mail tortoise horn fog dinner start nominee dust genre feature fault mind nurse verify ceiling own horn omit blue lamp garden artefact crash",
  "master_fingerprint": "84577e03",
  "singlesig_xpriv": "zprvAdfWBf8f85ZoMED4eU1bwAPchYAUftXAK7r96pqmQbq4VbE5eY5QKSPWuowHd69Z6oXcJBv7GXm2vYqGqFMybgC6akWgEmVLQrx2jVV4dFR",
  "singlesig_xpub": "zpub6rerbAfYxT86ZiHXkVYcJJLMFZzy5MF1gLmjuDFNxwN3NPZEC5PesEhzm5AYY7TJixkEAeFrNFRWEyRKLN9jLtNLeZkk2YchzaPkyL7eXqw",
  "singlesig_derivation_path": "84'/0'/0'",
  "multisig_xpriv": "ZprvArF9WYPuo6WL7y42UPXeafuc1GhXHKc7rny6e43WF4qP3bNVhr287mPFJNjjMh16wxYHhTPrwjbnFWWRYiMmVRdQHLbcHK5jLW9VKxR7hUT",
  "multisig_xpub": "Zpub75EVv3vodU4dLT8VaR4eworLZJY1gnKyE1thSST7oQNMvPheFPLNfZhj9em55PyMtcju8A3DzTP3n8HCwgK7JbLJ6KKZf22f4Lw9ouMS2C2",
  "multisig_derivation_path": "48'/0'/0'/2'",
  "singlesig_first_address": "bc1qrmyaygpejj2kczmuxc29g4mtust8058xz5tuay",
  "singlesig_receiving_output_descriptor": "wpkh([84577e03/84'/0'/0']xpub6CzKyqKif638s7uJ5myMt89Ludi5C7G1r7jJLRTcCvcHGBvmgm4Xd7PiifFNYJ9TugWcfh4jSviQUQCBtyKhkR18utMtriyjT8GUCAqCaC7/0/*)#x703tmpk",
  "singlesig_change_output_descriptor": "wpkh([84577e03/84'/0'/0']xpub6CzKyqKif638s7uJ5myMt89Ludi5C7G1r7jJLRTcCvcHGBvmgm4Xd7PiifFNYJ9TugWcfh4jSviQUQCBtyKhkR18utMtriyjT8GUCAqCaC7/1/*)#h22skw3w",
  "network": "bitcoin",
  "script_type": "segwit-native"
}

```

## Creating a duress wallet

(for context [read this section](./duress.md#duress-wallet-aka-plausible-deniability-aka-decoy-wallet))

The duress wallet is just a flag that can be used while generating the wallet or when opening it later. When this flag is used a **seed phrase password** is asked according to BIP-39 which changes the private/public keys derivation and consequently the receiving addresses.

```shell
$ frozenkrill --disable-internet-check singlesig-open mywallet --enable-duress-wallet --keyfile cuteimage.jpg export-public-info mywallet2
✔ Password · ********
✔ Enter a non duress seed password · ********
●●●●●● Key derivation finished in 36s                                                                                 We will ask again for the non duress password
If you forget or misstype it your funds will be lost
So let's double check it
✔ Enter the non duress seed password again · ********
 > Exported public info to "mywallet2"
 > First generated address: bc1qtm70qpd2h0v7kyaga72tq2nnmmjj5zcjerqq0c
 > Exported non duress public info to "mywallet2_non_duress.json"
 > First non duress generated address: bc1qs0kf5pf8ftfu2pzyd70sl9vl3885459znalqy2
```
So in this example because the wallet has been opened with `--enable-duress-wallet` an additional password was asked and two public infos have been exported:
```shell
$ cat mywallet2|jq .singlesig_xpub
"zpub6qzoLmUCYhL9M2hAuNvZWmegwPPXkXJatmxx25A69pujSxe3vfscfwMG3AofguYToFhqekS22xP1bGTsumoSJZtTu4JheRuVe7VcdySX3DF"
$ cat mywallet2_non_duress.json|jq .singlesig_xpub
"zpub6r4FFhAWorFqerUcK46gzyofErVbUoewDePJ5RAxVudc8poLnsZvGcznrCzR1TPrjMConxxJcDzUs2Fxdts392YfKaPNo2iQ7Nq1f5VeNMm"
```

The first one has been generated with an empty seed phrase password and is a good candidate for a decoy wallet, while the second one uses the "non duress seed password" and is a little bit more secure and thus a better candidate to receive higher amounts.

Note that this password is different from the encrypted wallet password and the most significant difference is that there is no way to be sure it's the "correct" password.

When you type a wrong encrypted wallet password it will fail and tell you so. When you type a wrong non duress seed password it will just generate a different private/public key. This feature is what makes it both useful and **dangerous**. **If unsure, don't use this feature**
