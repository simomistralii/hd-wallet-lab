# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## Unreleased

### Fixed

- `--mnemonic ""` (for example `--mnemonic "$PHRASE"` with an empty variable) now
  fails with exit status 2. It used to fall back to the public test phrase and
  print that phrase's addresses with exit status 0.
- Derivation paths accept ASCII digits only. `str.isdigit()` also accepted digits
  from other scripts, so `m/٤٤'` silently derived `m/44'`, and a superscript such
  as `²` raised a bare `ValueError` instead of a `PathError`.
- A Bitcoin signed message whose header byte claims an uncompressed key is now
  reported as invalid for the `btc-segwit` and `btc-p2sh` chains. It used to
  raise `AddressError`, because a SegWit address cannot be built from an
  uncompressed key.
- The `p2pkh_address` docstring gave Litecoin's version byte as 0x05; it is 0x30.

### Added

- `tests/test_e2e.py`: end-to-end tests that drive the installed `hdw` from
  outside the checkout. They check the BIP-84 and BIP-49 published keys and
  addresses, every way of passing a phrase, sign and verify with three kinds of
  forgery on every chain, bad input, and the documented examples.
- `tools/bench.py` times every step from phrase to address and writes
  `docs/assets/bench.json`; `tools/figures.py` draws the README's animated
  banner, the derivation-tree diagram and the timing chart from the library and
  that file, and writes the README's performance paragraph. `tests/test_figures.py`
  fails if a committed figure or number no longer matches the code.
- README front page: banner, badge row, section links, an at-a-glance table, the
  generated figures, folded reference sections and a documentation map.
- CI runs that suite against the built wheel, with a guard that fails if the
  tests imported the source tree instead; adds CodeQL, Dependabot, issue forms
  and a pull request template.

## 0.1.0 (2026-12-20)

First release: the five modules, plus Cosmos as the worked example of adding a
chain.

### Added

- **BIP-39** (`hdw.bip39`): entropy to mnemonic with checksum, mnemonic back to
  entropy, and the 64-byte seed through PBKDF2-HMAC-SHA512 (2048 rounds,
  optional passphrase, NFKD-normalised).
- **BIP-32** (`hdw.bip32`): secp256k1 master keys from a seed, hardened and
  non-hardened child derivation, public derivation from an xpub, fingerprints,
  and xprv/xpub serialisation with every malformed-key case from the spec
  rejected.
- **SLIP-0010** (`hdw.slip10`): ed25519 derivation, hardened only, with the
  parent-fingerprint convention the vectors use.
- **Addresses** (`hdw.addresses`): Bitcoin P2PKH, P2SH-P2WPKH and P2WPKH, Ethereum with
  EIP-55 checksums, Solana base58, Cosmos bech32, and a `p2pkh_address` helper
  for chains that only change the version byte.
- **Signing** (`hdw.signing`): Bitcoin signed messages (base64, header byte,
  recoverable), EIP-191 `personal_sign`, raw EdDSA for Solana, and secp256k1
  over SHA-256 with a recovery id for Cosmos. Signatures are deterministic.
- **Chain registry** (`hdw.chains`): `btc`, `btc-p2sh`, `btc-segwit`, `eth`, `sol` and
  `cosmos`, with `register_chain` for adding more.
- **CLI** (`hdw`): `chains`, `mnemonic`, `addresses`, `derive`, `xpub`, `sign`,
  `verify`, `selftest`, all with `--json`.
- **Vectors**: the official BIP-39, BIP-32 and SLIP-0010 vectors ship inside the
  package, so `hdw selftest` can prove an installed wheel.
- Documentation: `docs/derivation.md`, `docs/adding-a-chain.md`,
  `docs/vectors.md`, `docs/threat-model.md`.
