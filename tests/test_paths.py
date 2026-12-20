"""The path grammar: what it accepts, what it refuses, and that it round-trips."""

from __future__ import annotations

import pytest

from hdw.errors import PathError
from hdw.paths import HARDENED, format_path, is_hardened, parse_path


def test_hardened_and_not() -> None:
    assert parse_path("m/44'/60'/0'/0/0") == [
        44 + HARDENED,
        60 + HARDENED,
        HARDENED,
        0,
        0,
    ]


@pytest.mark.parametrize("marker", ["'", "h", "H"])
def test_all_hardened_markers_agree(marker: str) -> None:
    assert parse_path(f"m/44{marker}") == parse_path("m/44'")


@pytest.mark.parametrize("path", ["m", "M", "m/", "M/"])
def test_the_root(path: str) -> None:
    assert parse_path(path) == []


def test_round_trip() -> None:
    for path in ("m", "m/0", "m/44'/60'/0'/0/0", "m/2147483647'/2147483647"):
        assert format_path(parse_path(path)) == path


def test_is_hardened() -> None:
    assert is_hardened(HARDENED) is True
    assert is_hardened(HARDENED - 1) is False


@pytest.mark.parametrize(
    "path,reason",
    [
        ("0/1", "must start at m"),
        ("m//0", "empty segment"),
        ("m/abc", "not a number"),
        ("m/2147483648", "exceeds"),
        ("m/-1", "not a number"),
        ("m/1.5", "not a number"),
    ],
)
def test_refusals(path: str, reason: str) -> None:
    with pytest.raises(PathError, match=reason):
        parse_path(path)
