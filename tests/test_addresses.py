"""Address encodings: known addresses, EIP-55, and the ways an encoding can fail."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hdw import Wallet, addresses, base58, bech32
from hdw.errors import AddressError
from hdw.hashing import hash160

KNOWN = json.loads((Path(__file__).parent / "vectors" / "known-addresses.json").read_text())

# Every address in EIP-55's own test list, including the all-lowercase and
# all-uppercase ones.
EIP55 = [
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
    "0xde709f2102306220921060314715629080e2fb77",
    "0x27b1fdb04752bbc536007a920d24acb045561c26",
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
]


@pytest.mark.parametrize("name", sorted(KNOWN["phrases"]))
def test_known_addresses_per_chain(name: str) -> None:
    phrase = KNOWN["phrases"][name]
    wallet = Wallet(phrase["mnemonic"])
    derived = {item.chain: item.address for item in wallet.addresses()}
    assert derived == phrase["addresses"]


@pytest.mark.parametrize("text", EIP55)
def test_eip55_checksum_vectors(text: str) -> None:
    raw = bytes.fromhex(text[2:])
    assert addresses.to_checksum_address(raw) == text


def test_eip55_rejects_a_wrong_length() -> None:
    with pytest.raises(AddressError, match="20 bytes"):
        addresses.to_checksum_address(bytes(19))


def test_ethereum_address_accepts_compressed_and_uncompressed() -> None:
    wallet = Wallet(KNOWN["phrases"]["bip39-abandon-about"]["mnemonic"])
    compressed = bytes.fromhex(wallet.derived("btc").public_key)
    uncompressed = addresses.decompress(compressed)
    assert addresses.ethereum_address(compressed) == addresses.ethereum_address(uncompressed)
    assert addresses.ethereum_address(uncompressed[1:]) == addresses.ethereum_address(uncompressed)


def test_bitcoin_legacy_and_segwit_differ_but_share_the_hash() -> None:
    wallet = Wallet(KNOWN["phrases"]["bip39-abandon-about"]["mnemonic"])
    key = bytes.fromhex(wallet.derived("btc").public_key)
    legacy = addresses.bitcoin_p2pkh(key)
    segwit = addresses.bitcoin_p2wpkh(key)
    assert legacy != segwit
    _, program = bech32.decode_segwit_address("bc", segwit)
    assert program == base58.b58decode_check(legacy)[1:]


def test_p2sh_wraps_the_same_hash_as_native_segwit() -> None:
    wallet = Wallet(KNOWN["phrases"]["bip39-abandon-about"]["mnemonic"])
    key = bytes.fromhex(wallet.derived("btc").public_key)
    script = addresses.p2wpkh_redeem_script(key)
    assert script[:2] == b"\x00\x14" and len(script) == 22
    wrapped = addresses.bitcoin_p2sh_p2wpkh(key)
    assert wrapped.startswith("3")
    _, program = bech32.decode_segwit_address("bc", addresses.bitcoin_p2wpkh(key))
    assert script[2:] == program
    assert base58.b58decode_check(wrapped)[1:] == hash160(script)


def test_p2sh_uses_a_different_version_byte() -> None:
    wallet = Wallet(KNOWN["phrases"]["bip39-abandon-about"]["mnemonic"])
    key = bytes.fromhex(wallet.derived("btc").public_key)
    script = addresses.p2wpkh_redeem_script(key)
    assert addresses.p2sh_address(script, 0x05).startswith("3")
    assert base58.b58decode_check(addresses.p2sh_address(script, 0x05))[0] == 0x05
    with pytest.raises(AddressError, match="version byte"):
        addresses.p2sh_address(script, 300)


def test_solana_address_is_the_public_key() -> None:
    wallet = Wallet(KNOWN["phrases"]["bip39-abandon-about"]["mnemonic"])
    item = wallet.derived("sol")
    assert base58.b58decode(item.address).hex() == item.public_key


def test_cosmos_prefix_is_the_only_difference() -> None:
    wallet = Wallet(KNOWN["phrases"]["bip39-abandon-about"]["mnemonic"])
    key = bytes.fromhex(wallet.derived("cosmos").public_key)
    cosmos = addresses.cosmos_address(key)
    osmosis = addresses.cosmos_address(key, hrp="osmo")
    assert cosmos.startswith("cosmos1") and osmosis.startswith("osmo1")
    _, cosmos_data = bech32.bech32_decode(cosmos)
    _, osmosis_data = bech32.bech32_decode(osmosis)
    assert cosmos_data == osmosis_data


def test_public_key_lengths_are_checked() -> None:
    with pytest.raises(AddressError):
        addresses.bitcoin_p2pkh(bytes(32))
    with pytest.raises(AddressError):
        addresses.solana_address(bytes(31))
    with pytest.raises(AddressError):
        addresses.ethereum_address(bytes(10))


def test_uncompressed_key_must_start_with_04() -> None:
    with pytest.raises(AddressError, match="0x04"):
        addresses.ethereum_address(b"\x05" + bytes(64))
