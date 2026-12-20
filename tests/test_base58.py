"""Base58 against the examples on the Bitcoin wiki and its own edge cases."""

from __future__ import annotations

import pytest

from hdw import base58
from hdw.errors import AddressError

# From https://en.bitcoin.it/wiki/Base58Check_encoding and the Bitcoin test suite.
VECTORS = [
    ("61", "2g"),
    ("626262", "a3gV"),
    ("636363", "aPEr"),
    ("73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"),
    ("00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"),
    ("516b6fcd0f", "ABnLTmg"),
    ("bf4f89001e670274dd", "3SEo3LWLoPntC"),
    ("572e4794", "3EFU7m"),
    ("ecac89cad93923c02321", "EJDM8drfXA6uyA"),
    ("10c8511e", "Rt5zm"),
    ("00000000000000000000", "1111111111"),
]


@pytest.mark.parametrize("raw,text", VECTORS)
def test_encode_and_decode(raw: str, text: str) -> None:
    assert base58.b58encode(bytes.fromhex(raw)) == text
    assert base58.b58decode(text).hex() == raw


def test_leading_zeros_become_ones() -> None:
    assert base58.b58encode(b"\x00\x00\x01") == "112"
    assert base58.b58decode("112") == b"\x00\x00\x01"


def test_checksum_round_trip() -> None:
    payload = bytes.fromhex("00") + bytes(range(20))
    text = base58.b58encode_check(payload)
    assert base58.b58decode_check(text) == payload


def test_checksum_typo_is_caught() -> None:
    text = base58.b58encode_check(b"\x00" + bytes(range(20)))
    broken = text[:-1] + ("2" if text[-1] != "2" else "3")
    with pytest.raises(AddressError, match="checksum"):
        base58.b58decode_check(broken)


def test_rejects_characters_outside_the_alphabet() -> None:
    for bad in ("0", "O", "I", "l", "a b"):
        with pytest.raises(AddressError):
            base58.b58decode(bad)


def test_empty_input() -> None:
    assert base58.b58encode(b"") == ""
    with pytest.raises(AddressError):
        base58.b58decode("")


def test_rejects_empty_and_short_payloads() -> None:
    with pytest.raises(AddressError):
        base58.b58decode("")
    with pytest.raises(AddressError):
        base58.b58decode_check("1111")
