"""The Wallet object: caching, the private-key switch, and the ed25519 xpub rule."""

from __future__ import annotations

import pytest

from hdw import Wallet
from hdw.errors import HDWalletError

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)


def test_master_nodes_are_cached() -> None:
    wallet = Wallet(MNEMONIC)
    assert wallet.secp256k1_master() is wallet.secp256k1_master()
    assert wallet.ed25519_master() is wallet.ed25519_master()


def test_seed_hex_is_the_seed() -> None:
    wallet = Wallet(MNEMONIC)
    assert wallet.seed_hex == wallet.seed.hex()
    assert len(wallet.seed_hex) == 128


def test_random_wallet_is_valid() -> None:
    wallet = Wallet.random(256)
    assert len(wallet.mnemonic.split()) == 24
    assert wallet.derived("eth").address.startswith("0x")


def test_whitespace_in_the_mnemonic_is_normalised() -> None:
    assert Wallet("  " + MNEMONIC.replace(" ", "  ") + "\n").seed == Wallet(MNEMONIC).seed


def test_private_keys_are_opt_in() -> None:
    wallet = Wallet(MNEMONIC)
    assert wallet.derived("btc").private_key is None
    assert len(wallet.derived("btc", include_private=True).private_key or "") == 64
    assert wallet.derived("sol", include_private=True).private_key is not None


def test_extended_keys_are_opt_in() -> None:
    wallet = Wallet(MNEMONIC)
    assert wallet.derived("btc").xpub is None
    item = wallet.derived("btc", include_extended=True)
    assert item.xpub and item.xpub.startswith("xpub")
    assert item.xprv and item.xprv.startswith("xprv")


def test_ed25519_has_no_extended_keys() -> None:
    wallet = Wallet(MNEMONIC)
    item = wallet.derived("sol", include_extended=True)
    assert item.xpub is None and item.xprv is None
    with pytest.raises(HDWalletError, match="hardened-only"):
        wallet.xpub("sol")


def test_xpub_matches_the_private_path() -> None:
    wallet = Wallet(MNEMONIC)
    account = wallet.derived("btc", "m/44'/0'/0'", include_extended=True)
    assert wallet.xpub("btc", "m/44'/0'/0'") == account.xpub


def test_derived_key_dict_shape() -> None:
    wallet = Wallet(MNEMONIC)
    plain = wallet.derived("eth").as_dict()
    assert set(plain) == {"chain", "path", "address", "public_key"}
    full = wallet.derived("eth", include_private=True, include_extended=True).as_dict()
    assert {"private_key", "xprv", "xpub"} <= set(full)


def test_verify_is_exposed_on_the_wallet() -> None:
    wallet = Wallet(MNEMONIC)
    signature = wallet.sign("cosmos", "hello")
    assert wallet.verify("cosmos", signature.address, "hello", signature.signature)
