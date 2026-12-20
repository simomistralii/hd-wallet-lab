# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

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
