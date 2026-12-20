"""Exceptions raised by the lab.

Each error names the standard it comes from, so a traceback points at the rule
that was broken rather than at a generic parse failure.
"""

from __future__ import annotations


class HDWalletError(Exception):
    """Base class for every error this package raises on purpose."""


class MnemonicError(HDWalletError):
    """A BIP-39 mnemonic that cannot be valid: bad word, bad count, bad checksum."""


class PathError(HDWalletError):
    """A derivation path that does not follow BIP-32's grammar."""


class ExtendedKeyError(HDWalletError):
    """An extended key (xprv/xpub) that is malformed or cannot be derived from."""


class DerivationError(HDWalletError):
    """A child key that the standard says to reject (invalid scalar or point)."""


class AddressError(HDWalletError):
    """An address or public key that cannot be encoded or decoded."""


class ChainError(HDWalletError):
    """A chain that is not registered, or a registration that clashes."""


class SignatureError(HDWalletError):
    """A signature that is malformed, or that does not match the address given."""
