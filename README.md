Educational. Unaudited. Never use real seeds or secrets with this tool.

<p align="center">
  <img src="docs/assets/banner.svg" alt="hd-wallet-lab: one BIP-39 phrase, two curves, six addresses" width="100%">
</p>

<p align="center">
  <a href="https://github.com/simomistralii/hd-wallet-lab/actions/workflows/ci.yml"><img alt="tests" src="https://github.com/simomistralii/hd-wallet-lab/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/simomistralii/hd-wallet-lab/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/simomistralii/hd-wallet-lab/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="https://pypi.org/project/hd-wallet-lab/"><img alt="PyPI" src="https://img.shields.io/pypi/v/hd-wallet-lab"></a>
  <a href="https://pypi.org/project/hd-wallet-lab/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/hd-wallet-lab"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Checked against BIP-39, BIP-32, SLIP-0010, BIP-84, BIP-49" src="https://img.shields.io/badge/checked%20against-BIP--39%20%C2%B7%20BIP--32%20%C2%B7%20SLIP--0010%20%C2%B7%20BIP--84%20%C2%B7%20BIP--49-informational">
  <img alt="Typed" src="https://img.shields.io/badge/typing-mypy%20clean-2a6db2">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#performance">Performance</a> ·
  <a href="#what-the-vectors-prove">Vectors</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#using-it-safely">Using it safely</a>
</p>

# hd-wallet-lab

One BIP-39 mnemonic in, addresses and signatures out, for Bitcoin, Ethereum,
Solana and Cosmos. The point is the path between the two: the derivation
standard every wallet shares, written so you can read it next to the specs.

```console
$ hdw addresses
chain       path               address
----------  -----------------  ---------------------------------------------
btc         m/44'/0'/0'/0/0    1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA
btc-p2sh    m/49'/0'/0'/0/0    37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf
btc-segwit  m/84'/0'/0'/0/0    bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
cosmos      m/44'/118'/0'/0/0  cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4
eth         m/44'/60'/0'/0/0   0x9858EfFD232B4033E47d90003D41EC34EcaEda94
sol         m/44'/501'/0'/0'   HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk
```

Those are the keys of the BIP-39 test phrase (`abandon ... about`), which is why
they are safe to print: everyone has them, so nobody's funds are behind them.

| | |
| --- | --- |
| **Chains** | Bitcoin (P2PKH, P2SH-P2WPKH, P2WPKH), Ethereum, Solana, Cosmos, plus any you register |
| **Curves** | secp256k1 through BIP-32, ed25519 through SLIP-0010 |
| **Referee** | the published BIP-39, BIP-32, SLIP-0010, BIP-84, BIP-49, EIP-55 and BIP-173 vectors |
| **Size** | the library is under 2,000 lines of Python; the curve arithmetic and hashes come from maintained libraries |
| **Runs on** | Python 3.10 to 3.13, tested in CI on each |

## What this is, and what it is not

A wallet is three layers: a seed, a tree of keys derived from it, and an address
per chain. This lab implements the middle and the last, and nothing else. It is
the same machinery every wallet runs, in under 2,000 lines you can audit in an
evening, with the official test vectors as the referee.

It is **not** a wallet. There is no storage, no encryption at rest, no network,
no transaction building, no keystore file, no hardware wallet, and no protection
against a compromised machine. `docs/threat-model.md` lists what that rules out.

## Install

```console
$ pip install hd-wallet-lab
```

Python 3.10 or newer. Three dependencies, all for primitives this repository does
not implement: `coincurve` (libsecp256k1), `cryptography` (ed25519), and
`pycryptodome` (Keccak-256 and RIPEMD-160).

## Quick start

Derive the default address of every registered chain:

```console
$ hdw addresses --chain eth --json
[
  {
    "chain": "eth",
    "path": "m/44'/60'/0'/0/0",
    "address": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
    "public_key": "37b0bb7a8288d38ed49a524b5dc98cff3eb5ca824c9f9dc0dfdb3d9cd600f299a6179912b7451c09896c4098eca7ce6b2e58330672795e847c4d6af44e024230"
  }
]
```

Sign a message, then check the signature:

```console
$ hdw sign --chain eth --message "hello from hd-wallet-lab"
chain      eth
address    0x9858EfFD232B4033E47d90003D41EC34EcaEda94
message    hello from hd-wallet-lab
signature  0xc7a646bc88a48b77ac9d06e0bb1f3f91d1d76502c674fee413af7b405fe97d6b4c5bf5317ae591e9020712bb023ecb00d84aeba6e010e668883e2901a0c655ff1b
recovery   0

$ hdw verify --chain eth \
    --address 0x9858EfFD232B4033E47d90003D41EC34EcaEda94 \
    --message "hello from hd-wallet-lab" \
    --signature 0xc7a646bc88a48b77ac9d06e0bb1f3f91d1d76502c674fee413af7b405fe97d6b4c5bf5317ae591e9020712bb023ecb00d84aeba6e010e668883e2901a0c655ff1b
valid
```

In Python:

```python
from hdw import Wallet

wallet = Wallet(
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)
for key in wallet.addresses():
    print(f"{key.chain:11} {key.path:18} {key.address}")
```

```
btc         m/44'/0'/0'/0/0    1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA
btc-p2sh    m/49'/0'/0'/0/0    37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf
btc-segwit  m/84'/0'/0'/0/0    bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
cosmos      m/44'/118'/0'/0/0  cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4
eth         m/44'/60'/0'/0/0   0x9858EfFD232B4033E47d90003D41EC34EcaEda94
sol         m/44'/501'/0'/0'   HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk
```

Run the shipped vectors against the installed package:

```console
$ hdw selftest
ok   BIP-39: 24 English vectors, entropy to words and back
ok   BIP-39: 24 seeds with passphrase 'TREZOR'
ok   BIP-39: 24 master xprv from that seed
ok   BIP-32: 17 xprv/xpub chains from 4 seeds
ok   BIP-32: a non-hardened child from an xpub matches the private path
ok   BIP-32: 16 invalid extended keys rejected
ok   SLIP-0010 ed25519: 12 private keys
ok   SLIP-0010 ed25519: 12 chain codes
ok   SLIP-0010 ed25519: 12 public keys
ok   SLIP-0010 ed25519: 12 parent fingerprints

10/10 checks passed
```

## How it works

```mermaid
flowchart LR
    M["12-24 words<br/>(BIP-39)"] -->|"PBKDF2-HMAC-SHA512<br/>2048 rounds, + passphrase"| S["64-byte seed"]
    S -->|"HMAC-SHA512<br/>key 'Bitcoin seed'"| K["secp256k1 master<br/>(BIP-32)"]
    S -->|"HMAC-SHA512<br/>key 'ed25519 seed'"| E["ed25519 master<br/>(SLIP-0010)"]
    K -->|"m/44'/0'/0'/0/0"| B1["1... P2PKH"]
    K -->|"m/49'/0'/0'/0/0"| B2["3... P2SH-P2WPKH"]
    K -->|"m/84'/0'/0'/0/0"| B3["bc1q... P2WPKH"]
    K -->|"m/44'/60'/0'/0/0"| ETH["0x... EIP-55"]
    K -->|"m/44'/118'/0'/0/0"| ATOM["cosmos1... bech32"]
    E -->|"m/44'/501'/0'/0'<br/>hardened only"| SOL["base58 public key"]
```

Every box below is a real key in the tree for the test phrase, labelled with its
fingerprint, and every address at the end of a row is what `hdw` derives. The
picture is drawn by `tools/figures.py` from the library itself, and a test fails if
it drifts from the code.

<p align="center">
  <img src="docs/assets/derivation-tree.svg" alt="The six default derivation paths for the BIP-39 test phrase, with the fingerprint of every node and the resulting addresses" width="100%">
</p>

<details>
<summary><b>The five modules</b></summary>

| Module | Standard | What it does |
| --- | --- | --- |
| `hdw.bip39` | BIP-39 | entropy to words (with checksum), words to the 64-byte seed (PBKDF2-HMAC-SHA512, 2048 rounds, optional passphrase) |
| `hdw.bip32` | BIP-32 | secp256k1 tree: master key, hardened and non-hardened children, xprv/xpub, fingerprints |
| `hdw.slip10` | SLIP-0010 | ed25519 tree: hardened-only derivation, which is the whole difference |
| `hdw.addresses` | BIP-44, BIP-49, BIP-84, EIP-55, BIP-173, SLIP-0044 | P2PKH, P2SH-P2WPKH, P2WPKH, Ethereum hex, Solana base58, Cosmos bech32 |
| `hdw.signing` | Bitcoin signed message, EIP-191, EdDSA | sign and verify, with the recovery-based formats each chain uses |

</details>

<details>
<summary><b>The two curves, in one paragraph each</b></summary>

**secp256k1** is a short Weierstrass curve: `y² = x³ + 7` over a 256-bit prime
field, with a base point `G` of prime order `n`. A private key is a number
`k` in `1..n-1`; the public key is `k·G`, a point, serialised as 33 bytes when
compressed. Bitcoin and Ethereum both use it, which is why the same derivation
code serves both.

**Ed25519** is a twisted Edwards curve over `2²⁵⁵ - 19`. A private key is 32
bytes of seed material; the public key is `SHA-512(seed)` clamped and multiplied
by the base point, so the public key is a *hash* of the private key rather than a
scalar multiple of it. Solana uses it, and that single fact changes the
derivation standard: BIP-32's non-hardened step needs to add a tweak to a public
key, and EdDSA has no such operation.

`docs/derivation.md` goes through both in more detail, including why the
hardened bit exists and what it costs you.

</details>

<details>
<summary><b>Why Solana derives differently</b></summary>

Three differences, and each has a reason:

1. **Hardened only.** SLIP-0010 on ed25519 requires every index to be hardened.
   There is no xpub to hand a watch-only service, because there is no way to walk
   the tree from a public key.
2. **No hashing in the address.** A Solana address is the base58 of the 32-byte
   public key. A Bitcoin address is HASH160 of the key, so it hides the key; a
   Solana address does not.
3. **A shorter path.** Solana's documented path is `m/44'/501'/0'/0'`, with no
   change/index leaf. Some wallets append a fifth hardened level
   (`m/44'/501'/0'/0'/0'`), which produces a different address from the same
   phrase. This lab uses the four-level path and prints the path with every
   address so the difference is visible.

</details>

<details>
<summary><b>Adding a chain</b></summary>

A chain is a curve, a path, a key format, an address function and a signing
scheme. Cosmos is in the repository as the worked example:

```python
from hdw import Chain, register_chain
from hdw.addresses import cosmos_address

register_chain(
    Chain(
        name="osmo",
        curve="secp256k1",
        default_path="m/44'/118'/0'/0/0",
        key_format="compressed",
        address=lambda key: cosmos_address(key, hrp="osmo"),
        scheme="sha256-recoverable",
        summary="Osmosis, same key as Cosmos under a different bech32 prefix",
    )
)
```

`hdw addresses` now prints an `osmo1...` address for the same key.
`docs/adding-a-chain.md` has two more examples, one of which changes a Base58
version byte instead of a bech32 prefix.

</details>

## Performance

<!-- bench:start -->
From twelve words to all six addresses takes **4.07 ms**, and **1.48 ms** of that (36%) is PBKDF2 running its 2048 rounds. That cost is on purpose: BIP-39 stretches the phrase so that every guess at a phrase or passphrase pays it too. Walking a chain's whole default path takes 341 µs on secp256k1 and 225 µs on ed25519, and checking a signature takes 72.0 µs to 121 µs.

Measured by `tools/bench.py` (median of 9 runs) with Python 3.13.18 on Intel(R) Xeon(R) Processor @ 2.10GHz, Linux x86_64, on 2026-12-20. Your numbers will differ; the proportions are the lesson.
<!-- bench:end -->

<p align="center">
  <img src="docs/assets/bench.svg" alt="Median time per operation on a log scale, from tools/bench.py" width="88%">
</p>

## What the vectors prove

Every number below comes from a published vector, not from this code's own
output. `hdw selftest` runs the BIP-39, BIP-32 and SLIP-0010 rows against the
installed package; the test suite runs all of them.

| Source | What it pins down |
| --- | --- |
| BIP-39 reference vectors (24 English phrases) | entropy to words, checksum, seed with passphrase `TREZOR`, and the master xprv of that seed |
| BIP-32 test vectors 1-4 (17 chains) | xprv and xpub at every depth, including the leading-zero cases |
| BIP-32 test vector 5 (16 keys) | every malformed extended key the spec says to reject |
| SLIP-0010 ed25519 vectors 1-2 (12 nodes) | private key, chain code, public key and parent fingerprint at each depth |
| EIP-55 test list (8 addresses) | the mixed-case checksum, including the all-lower and all-upper cases |
| BIP-173 vectors (3 valid, 11 invalid) | bech32 checksums, and the addresses this module must refuse |
| Two published phrases, five chains | address encodings, cross-checked against `bip_utils` |
| BIP-84 test vectors (root, account, 3 leaves) | zprv/zpub at the root and account, WIF private key, public key and `bc1q...` address at `0/0`, `0/1` and `1/0` |
| BIP-49 test vector (testnet) | uprv/upub at the root and account, private and public key, redeem script and `2...` P2SH address |

`docs/vectors.md` names each file and what it is for, including the two
independent implementations used to check the signature formats.

## Testing

```console
$ pip install -e ".[dev]"
$ pytest -q
$ ruff check hdw tests examples tools
$ mypy hdw
```

The suite runs the shipped vectors, the CLI as a subprocess, and the examples in
this README. `tests/test_e2e.py` is the end-to-end layer: every test starts a
fresh process in an empty directory outside the checkout and drives the installed
`hdw` the way a user does. It covers the BIP-84 and BIP-49 published keys and
addresses, each way of passing a phrase (`--mnemonic`, `--mnemonic-file`,
`--stdin`, `--passphrase`), a sign and verify round trip on every chain with a
changed message, a different signer and a damaged signature, nineteen kinds of
bad input that must exit with status 2 and a one-line error, and the code in this
README and in `docs/adding-a-chain.md`.

CI runs all of it on Python 3.10 through 3.13, builds the wheel, installs it into
a clean environment, runs `hdw selftest` from the wheel, and then runs the
end-to-end suite against that wheel from outside the checkout, failing if the
tests imported the source tree by mistake. `tests/test_figures.py` redraws every
figure on this page and fails if a committed one no longer matches the code. CodeQL scans the code and the
workflows, and Dependabot keeps the dependencies and actions current.

## Documentation

| Read | For |
| --- | --- |
| [`docs/derivation.md`](docs/derivation.md) | the two curves, the hardened bit, and every address formula in one table |
| [`docs/adding-a-chain.md`](docs/adding-a-chain.md) | registering a chain, with three worked examples that the tests run |
| [`docs/vectors.md`](docs/vectors.md) | where each vector file comes from and what it pins down |
| [`docs/threat-model.md`](docs/threat-model.md) | what this lab defends against, and the much longer list of what it does not |
| [`examples/walkthrough.py`](examples/walkthrough.py) | one phrase to a signature, printing every intermediate value |
| [`tools/bench.py`](tools/bench.py), [`tools/figures.py`](tools/figures.py) | the timings and the figures on this page, and how to regenerate them |
| [`CHANGELOG.md`](CHANGELOG.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md) | what changed, how to help, how to report a problem |

## Using it safely

The CLI accepts `--mnemonic` for convenience, but anything you type there lands
in your shell history. Use `--stdin` or `--mnemonic-file` for a phrase that is
not a published test vector, and never use a phrase that holds value: this code
is unaudited, and the phrase is the wallet.

## Licence

MIT. See `LICENSE`.
