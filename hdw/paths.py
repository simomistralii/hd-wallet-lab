"""Derivation paths: the ``m/44'/0'/0'/0/0`` grammar, and nothing more.

BIP-32 numbers children with a 32-bit index. Setting the top bit (0x80000000)
marks a *hardened* index, written with a trailing apostrophe or ``h`` in the
usual notation. Hardened children can only be derived from the private key, so
an xpub cannot produce them; that is the whole point of the distinction, and it
is why a watch-only wallet stops at the last hardened step.

This module deliberately refuses to guess. A path that does not start at ``m``,
that has an empty segment, or whose index does not fit in 31 bits is an error,
because silently accepting it would derive a different key than the user meant.
"""

from __future__ import annotations

from .errors import PathError

HARDENED = 0x80000000
MAX_INDEX = HARDENED - 1
_HARDENED_MARKERS = ("'", "h", "H")


def parse_path(path: str) -> list[int]:
    """Turn ``m/44'/60'/0'/0/0`` into ``[0x8000002c, 0x8000003c, 0x80000000, 0, 0]``."""
    text = path.strip()
    if text in ("m", "M", "m/", "M/"):
        return []
    parts = text.split("/")
    if parts[0] not in ("m", "M"):
        raise PathError(f"path {path!r} must start at m (or M), not {parts[0]!r}")
    indexes: list[int] = []
    for position, part in enumerate(parts[1:], start=1):
        if not part:
            raise PathError(f"path {path!r} has an empty segment at position {position}")
        hardened = part[-1] in _HARDENED_MARKERS
        digits = part[:-1] if hardened else part
        # ASCII only: str.isdigit() also accepts digits from other scripts ("٤٤")
        # and superscripts ("²"), which would silently derive, or crash in int().
        if not (digits.isascii() and digits.isdigit()):
            raise PathError(f"segment {part!r} of path {path!r} is not a number")
        value = int(digits)
        if value > MAX_INDEX:
            raise PathError(f"index {value} in path {path!r} exceeds 2**31 - 1")
        indexes.append(value + HARDENED if hardened else value)
    return indexes


def format_path(indexes: list[int]) -> str:
    """The inverse of :func:`parse_path`, so a derived key can print where it came from."""
    parts = ["m"]
    for index in indexes:
        if index >= HARDENED:
            parts.append(f"{index - HARDENED}'")
        else:
            parts.append(str(index))
    return "/".join(parts)


def is_hardened(index: int) -> bool:
    return index >= HARDENED
