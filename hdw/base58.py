"""Base58 and Base58Check.

Base58 is the alphabet Bitcoin popularised: the 62 alphanumerics minus the four
characters that get misread on paper and on screen (``0``, ``O``, ``I``, ``l``).
It is a positional encoding, big-endian, with no padding: leading zero *bytes*
are instead written as leading ``1`` characters, which is why a Bitcoin address
can start with a run of ones.

Base58Check appends the first four bytes of SHA-256 applied twice, so a payload
carries its own typo check. Bitcoin addresses (version byte 0x00) and extended
keys (xprv/xpub) both use it.
"""

from __future__ import annotations

from .errors import AddressError
from .hashing import double_sha256

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {char: value for value, char in enumerate(ALPHABET)}


def b58encode(raw: bytes) -> str:
    """Encode bytes as Base58, preserving leading zero bytes as leading ``1``s."""
    number = int.from_bytes(raw, "big")
    out: list[str] = []
    while number:
        number, remainder = divmod(number, 58)
        out.append(ALPHABET[remainder])
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58decode(text: str) -> bytes:
    """Decode Base58, restoring one leading zero byte per leading ``1``."""
    if not text:
        raise AddressError("empty Base58 string")
    number = 0
    for char in text:
        try:
            digit = _INDEX[char]
        except KeyError:
            raise AddressError(f"{char!r} is not in the Base58 alphabet") from None
        number = number * 58 + digit
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + body


def b58encode_check(payload: bytes) -> str:
    return b58encode(payload + double_sha256(payload)[:4])


def b58decode_check(text: str) -> bytes:
    raw = b58decode(text)
    if len(raw) < 5:
        raise AddressError("Base58Check payload is too short to hold a checksum")
    payload, checksum = raw[:-4], raw[-4:]
    if double_sha256(payload)[:4] != checksum:
        raise AddressError("Base58Check checksum mismatch")
    return payload
