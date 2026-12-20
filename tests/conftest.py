"""Shared fixtures: the test mnemonic, a wallet, and the vector files."""

from __future__ import annotations

import json
from importlib import resources

import pytest

from hdw import Wallet

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)


@pytest.fixture
def mnemonic() -> str:
    return MNEMONIC


@pytest.fixture
def wallet() -> Wallet:
    return Wallet(MNEMONIC)


def load_vector(name: str) -> dict:
    text = resources.files("hdw").joinpath(f"vectors/{name}").read_text("utf-8")
    return json.loads(text)
