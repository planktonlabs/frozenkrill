# Try it with the example files

These files let you try [signing a PSBT](../usage.md#signing-a-psbt-partially-signed-bitcoin-transaction)
with a public wallet.

**This testnet wallet and its password are public. Never send funds to it.**
The [unsigned PSBT](./unsigned.psbt) includes a fabricated previous
transaction that no node would accept, so it can never be spent. The [public wallet info](./public.json) and the
[signed PSBT](./signed.psbt) are included for comparison.

With the release binary on your `PATH`, run this command from the repository
root. Enter `Public-Frozenkrill-Example-42!` at both password prompts. Use
`--disable-internet-check` only with this public example.

```sh
frozenkrill --disable-internet-check singlesig-open --difficulty easy \
  docs/examples/wallet.fk sign-psbt docs/examples/unsigned.psbt example-signed.psbt
```

Before you confirm, frozenkrill shows the coin that you sign for, a payment, the
change back to the example wallet, the fee and the total that you sign for:

```
- Input 0 that you sign: tb1qdnerkw5tr60fvhj5y2w7jqlutw3306hy6jre67: 0.00100000 BTC
- 0: Output tb1qysjzgfpyysjzgfpyysjzgfpyysjzgfpynu3cgm (p2wpkh): 0.00060000 BTC
- 1: Change (index 0) tb1qr9jw8taqt4ytdgswj4z0m7elkp62zc8hkzzw88 (p2wpkh): 0.00039000 BTC
Fee: 0.00001000 BTC (1000 sats)
In total you sign for 0.00100000 BTC (1 of 1 inputs). 0.00039000 BTC comes back as change
```

Confirm to write `example-signed.psbt` with one signature.

With a local Testnet4 node and `jq`, you can decode and compare the files
offline. `decodepsbt` takes base64, so encode the binary PSBTs first.

```sh
bitcoin-cli -testnet4 decodepsbt "$(base64 < docs/examples/unsigned.psbt | tr -d '\n')" > unsigned.json &&
bitcoin-cli -testnet4 decodepsbt "$(base64 < example-signed.psbt | tr -d '\n')" > signed.json &&
jq -es 'length == 2
  and (.[0] == (.[1] | del(.inputs[0].partial_signatures)))
  and (.[1].inputs[0].partial_signatures | length == 1)' unsigned.json signed.json
```

The check prints `true` when the decoded files, including the unsigned
transaction in `.tx`, differ only by one partial signature in the signed file.
To check the bundled signed PSBT, use `docs/examples/signed.psbt` in place of
`example-signed.psbt`.

This bundled example uses a Native SegWit singlesig wallet. For Taproot
(`--script-type taproot`), MuSig2 (`--script-type taproot-musig2`), and hybrid
k-of-n multisig walkthroughs, see [docs/usage.md](../usage.md).
