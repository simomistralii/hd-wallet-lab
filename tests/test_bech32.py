"""Bech32 against the BIP-173 vectors, including the addresses we must refuse."""

from __future__ import annotations

import pytest

from hdw import bech32
from hdw.errors import AddressError

# (address, scriptPubKey) from BIP-173's "valid segwit addresses" list.
VALID_V0 = [
    (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "bc",
        "751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        "tb",
        "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    ),
    (
        "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
        "tb",
        "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
]

# BIP-173's invalid list, plus the version-1 addresses this module refuses on purpose.
INVALID = [
    "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
    "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",
    "bc1rw5uspcuh",
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
    "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
    "bc1gmk9yu",
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
    "BC1SW50QA3JX3S",
]


@pytest.mark.parametrize("address,hrp,program", VALID_V0)
def test_decodes_bip173_v0_addresses(address: str, hrp: str, program: str) -> None:
    version, decoded = bech32.decode_segwit_address(hrp, address)
    assert version == 0
    assert decoded.hex() == program


@pytest.mark.parametrize("address,hrp,program", VALID_V0)
def test_re_encodes_to_the_same_address(address: str, hrp: str, program: str) -> None:
    assert bech32.encode_segwit_address(hrp, 0, bytes.fromhex(program)) == address.lower()


@pytest.mark.parametrize("address", INVALID)
def test_rejects_invalid_addresses(address: str) -> None:
    with pytest.raises(AddressError):
        bech32.decode_segwit_address("bc", address)


def test_wrong_prefix_is_an_error() -> None:
    with pytest.raises(AddressError, match="prefix"):
        bech32.decode_segwit_address("tb", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")


def test_version_one_is_refused_with_a_reason() -> None:
    with pytest.raises(AddressError, match="bech32m"):
        bech32.encode_segwit_address("bc", 1, bytes(32))


def test_wrong_program_length_is_refused() -> None:
    with pytest.raises(AddressError, match="20 or 32"):
        bech32.encode_segwit_address("bc", 0, bytes(21))
