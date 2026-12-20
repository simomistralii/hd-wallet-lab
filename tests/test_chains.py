"""Every registered chain must derive, print and be reachable from the CLI."""

from __future__ import annotations

import pytest

from hdw import Chain, chain_names, get_chain, register_chain
from hdw.chains import CHAINS
from hdw.errors import ChainError
from hdw.paths import parse_path


@pytest.mark.parametrize("name", chain_names())
def test_default_path_parses(name: str) -> None:
    chain = get_chain(name)
    assert parse_path(chain.default_path)


@pytest.mark.parametrize("name", chain_names())
def test_chain_derives_an_address(wallet, name: str) -> None:
    item = wallet.derived(name)
    assert item.address
    assert item.path == get_chain(name).default_path
    assert item.public_key


@pytest.mark.parametrize("name", chain_names())
def test_scheme_is_known(name: str) -> None:
    assert get_chain(name).scheme in {
        "bitcoin-message",
        "eip191",
        "sha256-recoverable",
        "ed25519-raw",
    }


def test_unknown_chain_lists_the_known_ones() -> None:
    with pytest.raises(ChainError, match="known chains"):
        get_chain("doge")


def test_duplicate_registration_is_refused() -> None:
    with pytest.raises(ChainError, match="already registered"):
        register_chain(get_chain("btc"))


def test_unknown_curve_is_refused() -> None:
    with pytest.raises(ChainError, match="unknown curve"):
        register_chain(
            Chain(
                name="bad-curve",
                curve="p521",
                default_path="m/0",
                key_format="compressed",
                address=lambda key: "x",
                scheme="eip191",
                summary="never registered",
            )
        )
    assert "bad-curve" not in CHAINS
