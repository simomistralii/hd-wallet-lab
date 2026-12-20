"""The vectors, run against the shipped package.

``hdw selftest`` calls this, and so do the tests. The point is that an installed
wheel can prove it still derives the keys the standards say it should, without a
git checkout, and that the proof runs the same code path the library uses.

Every vector file names its source. Nothing here compares the library to itself:
the expected values are the published ones.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources

from . import bip32, bip39, slip10
from .errors import HDWalletError


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str = ""


def _load(name: str) -> dict:
    text = resources.files("hdw").joinpath(f"vectors/{name}").read_text("utf-8")
    return json.loads(text)


def _bip39_checks() -> list[Check]:
    data = _load("bip39-english.json")
    passphrase = data["passphrase"]
    entropy_ok = seed_ok = master_ok = True
    detail = ""
    for vector in data["vectors"]:
        entropy = bytes.fromhex(vector["entropy"])
        if bip39.entropy_to_mnemonic(entropy) != vector["mnemonic"]:
            entropy_ok = False
            detail = f"entropy {vector['entropy']} did not produce the published words"
        if bip39.mnemonic_to_entropy(vector["mnemonic"]).hex() != vector["entropy"]:
            entropy_ok = False
            detail = f"mnemonic for entropy {vector['entropy']} did not decode back"
        seed = bip39.to_seed(vector["mnemonic"], passphrase)
        if seed.hex() != vector["seed"]:
            seed_ok = False
            detail = f"seed mismatch at entropy {vector['entropy']}"
        if bip32.ExtendedKey.from_seed(seed).xprv() != vector["xprv"]:
            master_ok = False
            detail = f"master xprv mismatch at entropy {vector['entropy']}"
    count = len(data["vectors"])
    return [
        Check(f"BIP-39: {count} English vectors, entropy to words and back", entropy_ok, detail),
        Check(f"BIP-39: {count} seeds with passphrase {passphrase!r}", seed_ok, detail),
        Check(f"BIP-39: {count} master xprv from that seed", master_ok, detail),
    ]


def _bip32_checks() -> list[Check]:
    data = _load("bip32.json")
    derived_ok = public_ok = True
    detail = ""
    count = 0
    for vector in data["vectors"]:
        master = bip32.ExtendedKey.from_seed(bytes.fromhex(vector["seed"]))
        for chain in vector["chains"]:
            count += 1
            node = master.derive_path(chain["path"])
            if node.xprv() != chain["xprv"]:
                derived_ok = False
                detail = f"{vector['name']} {chain['path']}: xprv mismatch"
            if node.xpub() != chain["xpub"]:
                derived_ok = False
                detail = f"{vector['name']} {chain['path']}: xpub mismatch"
            if not chain["path"].endswith("'"):
                parts = chain["path"].split("/")
                parent = master.derive_path("/".join(parts[:-1])) if len(parts) > 2 else master
                last = parts[-1]
                if last.isdigit():
                    from_public = bip32.ExtendedKey.parse(parent.xpub()).child(int(last))
                    if from_public.xpub() != chain["xpub"]:
                        public_ok = False
                        detail = f"{vector['name']} {chain['path']}: public derivation mismatch"
    failed = []
    for case in data["invalid"]:
        try:
            bip32.ExtendedKey.parse(case["key"])
        except HDWalletError:
            continue
        else:
            failed.append(case["reason"])
    return [
        Check(f"BIP-32: {count} xprv/xpub chains from 4 seeds", derived_ok, detail),
        Check(
            "BIP-32: a non-hardened child from an xpub matches the private path", public_ok, detail
        ),
        Check(
            f"BIP-32: {len(data['invalid'])} invalid extended keys rejected",
            not failed,
            ", ".join(failed),
        ),
    ]


def _slip10_checks() -> list[Check]:
    data = _load("slip10-ed25519.json")
    private_ok = chain_code_ok = public_ok = parent_ok = True
    detail = ""
    count = 0
    for vector in data["vectors"]:
        master = slip10.Ed25519Node.from_seed(bytes.fromhex(vector["seed"]))
        for chain in vector["chains"]:
            count += 1
            node = master.derive_path(chain["path"])
            if node.private_key.hex() != chain["private"]:
                private_ok = False
                detail = f"{vector['name']} {chain['path']}: private key mismatch"
            if node.chain_code.hex() != chain["chain_code"]:
                chain_code_ok = False
                detail = f"{vector['name']} {chain['path']}: chain code mismatch"
            if node.public_key_hex() != chain["public"]:
                public_ok = False
                detail = f"{vector['name']} {chain['path']}: public key mismatch"
            if node.parent_fingerprint.hex() != chain["fingerprint"]:
                parent_ok = False
                detail = f"{vector['name']} {chain['path']}: parent fingerprint mismatch"
    return [
        Check(f"SLIP-0010 ed25519: {count} private keys", private_ok, detail),
        Check(f"SLIP-0010 ed25519: {count} chain codes", chain_code_ok, detail),
        Check(f"SLIP-0010 ed25519: {count} public keys", public_ok, detail),
        Check(f"SLIP-0010 ed25519: {count} parent fingerprints", parent_ok, detail),
    ]


def run() -> list[Check]:
    return _bip39_checks() + _bip32_checks() + _slip10_checks()
