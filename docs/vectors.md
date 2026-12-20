# The vectors, and where they come from

The rule this repository follows: a test may compare the library against a
published vector, or against an independent implementation named in the file. It
may not compare the library against itself.

## Shipped with the package

`hdw selftest` runs these against the installed wheel, so a broken release is
visible without a git checkout.

| File | Source | What it pins |
| --- | --- | --- |
| `hdw/vectors/bip39-english.json` | `trezor/python-mnemonic` `vectors.json`, the reference implementation BIP-39 links to | 24 phrases: entropy, words, seed with passphrase `TREZOR`, and the BIP-32 master xprv of that seed |
| `hdw/vectors/bip32.json` | BIP-32 "Test Vectors", vectors 1-4 and 5 | 17 chains of xprv/xpub at increasing depth, and the 16 extended keys that must be rejected |
| `hdw/vectors/slip10-ed25519.json` | SLIP-0010, "Test vector 1 and 2 for ed25519" | private key, chain code, public key and parent fingerprint at six depths each |

Two details in the files are worth knowing, because both are easy to get wrong:

* SLIP-0010 lists the **parent's** fingerprint next to each chain, not the node's
  own. The self-check compares `node.parent_fingerprint`, not `node.fingerprint`.
* BIP-32's vectors 3 and 4 exist to catch leading-zero bugs: a scalar that starts
  with `0x00` must be written as 32 bytes, not trimmed.

## In the test suite only

| File | Source | What it pins |
| --- | --- | --- |
| `tests/vectors/known-addresses.json` | Two phrases, six chains; cross-checked against `bip_utils` 2.x | the address encodings end to end |
| `tests/test_addresses.py` (`EIP55`) | the test list in EIP-55 itself | mixed-case checksums, including the all-lower and all-upper cases |
| `tests/test_bech32.py` | BIP-173's valid and invalid segwit address lists | checksum behaviour, and refusal of version-1 (bech32m) addresses |
| `tests/test_base58.py` | the Bitcoin wiki's Base58 examples | alphabet, leading zeros, checksum |
| `tests/test_signing.py` (`PINNED`) | signatures produced here, checked once against independent code | the message formats |

## The signature formats, and how they were checked

Deterministic signatures make a strong check possible: two correct
implementations of the same scheme produce the *same* bytes.

* **Bitcoin signed message.** The signature for `hello from hd-wallet-lab` with
  the test phrase's first Bitcoin key was verified by
  `python-bitcoinlib`'s `VerifyMessage`, which implements the same format
  independently. The signature bytes differ from that library's own output only
  because it uses a random nonce; both verify.
* **EIP-191.** `eth-account`'s `Account.sign_message(encode_defunct(text=...))`
  produced a **byte-identical** signature, because both use RFC 6979 nonces.
* **Ed25519.** Any correct EdDSA implementation produces the same 64 bytes; the
  test suite also verifies through `cryptography`, which is the library the
  derivation uses, and the SLIP-0010 vectors pin the key material.

Those cross-checks were run at development time with `bip_utils`,
`python-bitcoinlib` and `eth-account`. None of them is a dependency of this
package or of its test suite; the results are pinned as literal values, with the
provenance recorded next to them.

## Reproducing a vector check by hand

```console
$ hdw derive --mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" \
    --chain btc --path "m/0'/1/2'/2/1000000000" --json
```

The `xprv` and `xpub` in that output should equal the last chain of BIP-32 test
vector 1, which is also what `hdw selftest` asserts.
