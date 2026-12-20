"""hd-wallet-lab: one mnemonic, four chains, and the derivation standard between them.

Educational and unaudited. Never use a real seed phrase with this code.
"""

from __future__ import annotations

from . import addresses, base58, bech32, bip32, bip39, chains, paths, signing, slip10
from .chains import Chain, chain_names, get_chain, register_chain
from .errors import (
    AddressError,
    ChainError,
    DerivationError,
    ExtendedKeyError,
    HDWalletError,
    MnemonicError,
    PathError,
    SignatureError,
)
from .wallet import DerivedKey, Wallet

__version__ = "0.1.0"

__all__ = [
    "AddressError",
    "Chain",
    "ChainError",
    "DerivationError",
    "DerivedKey",
    "ExtendedKeyError",
    "HDWalletError",
    "MnemonicError",
    "PathError",
    "SignatureError",
    "Wallet",
    "__version__",
    "addresses",
    "base58",
    "bech32",
    "bip32",
    "bip39",
    "chain_names",
    "chains",
    "get_chain",
    "paths",
    "register_chain",
    "signing",
    "slip10",
]
