"""Bech32, the checksummed base-32 encoding SegWit addresses use (BIP-173).

The interesting property is the checksum: BIP-173 chose a BCH code that detects
any error affecting up to four characters, and it commits to the human-readable
part too, so ``bc1`` cannot be swapped for another prefix without the checksum
failing.

Only witness version 0 is encoded here. Version 1 and later use bech32m
(BIP-350) with a different checksum constant; this module refuses them rather
than producing a string that would not be spendable.
"""

from __future__ import annotations

from .errors import AddressError

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHARSET_INDEX = {char: value for value, char in enumerate(CHARSET)}
BECH32_CONST = 1


def _polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                checksum ^= generator[i]
    return checksum


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _create_checksum(hrp: str, data: list[int], const: int = BECH32_CONST) -> list[int]:
    values = _hrp_expand(hrp) + data
    polymod = _polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: list[int], const: int = BECH32_CONST) -> str:
    combined = data + _create_checksum(hrp, data, const)
    return hrp + "1" + "".join(CHARSET[value] for value in combined)


def bech32_decode(text: str) -> tuple[str, list[int]]:
    """Split a Bech32 string into its prefix and 5-bit data, checksum verified."""
    if any(ord(char) < 33 or ord(char) > 126 for char in text):
        raise AddressError("Bech32 string contains a character outside the printable range")
    if text.lower() != text and text.upper() != text:
        raise AddressError("Bech32 string mixes upper and lower case")
    lowered = text.lower()
    separator = lowered.rfind("1")
    if separator < 1 or separator + 7 > len(lowered) or len(lowered) > 90:
        raise AddressError("Bech32 string has no valid separator position")
    hrp = lowered[:separator]
    try:
        data = [_CHARSET_INDEX[char] for char in lowered[separator + 1 :]]
    except KeyError:
        raise AddressError("Bech32 string contains a character outside its alphabet") from None
    if _polymod(_hrp_expand(hrp) + data) != BECH32_CONST:
        raise AddressError("Bech32 checksum mismatch")
    return hrp, data[:-6]


def convertbits(
    data: list[int] | bytes, from_bits: int, to_bits: int, pad: bool = True
) -> list[int]:
    """Regroup a bit stream, as Bech32 needs to move between bytes and 5-bit groups."""
    acc = 0
    bits = 0
    result: list[int] = []
    max_value = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            raise AddressError("value does not fit in the source bit width")
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((acc >> bits) & max_value)
    if pad:
        if bits:
            result.append((acc << (to_bits - bits)) & max_value)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & max_value):
        raise AddressError("invalid padding in Bech32 data")
    return result


def encode_segwit_address(hrp: str, witness_version: int, witness_program: bytes) -> str:
    if witness_version != 0:
        raise AddressError("only witness version 0 is bech32; version 1+ uses bech32m")
    if len(witness_program) not in (20, 32):
        raise AddressError("a version 0 witness program is 20 or 32 bytes")
    data = [witness_version] + convertbits(witness_program, 8, 5)
    return bech32_encode(hrp, data)


def decode_segwit_address(expected_hrp: str, address: str) -> tuple[int, bytes]:
    hrp, data = bech32_decode(address)
    if hrp != expected_hrp:
        raise AddressError(f"address prefix is {hrp!r}, expected {expected_hrp!r}")
    if not data:
        raise AddressError("empty witness program")
    version = data[0]
    program = bytes(convertbits(data[1:], 5, 8, pad=False))
    if version != 0:
        raise AddressError("only witness version 0 is bech32; version 1+ uses bech32m")
    if len(program) not in (20, 32):
        raise AddressError("a version 0 witness program is 20 or 32 bytes")
    return version, program
