"""SLIP-0010: deterministic keys for ed25519 (Solana, Stellar, Cardano's base).

SLIP-0010 exists because BIP-32 does not work on ed25519. BIP-32's non-hardened
derivation multiplies the tweak by G and adds it to a parent *public* key; that
arithmetic has no counterpart in EdDSA, whose public key is a hash of the private
key rather than a scalar multiple of a base point. SLIP-0010 therefore defines
**hardened derivation only**. Every step needs the private key, so an ed25519
extended public key can never derive children: a watch-only Solana wallet holds
the address, not the ability to walk the tree.

The construction is small: HMAC-SHA512 keyed with the string ``"ed25519 seed"``
turns the BIP-39 seed into (private key, chain code), and each child is
HMAC-SHA512 keyed with the chain code over ``0x00 || private key || index``,
with the hardened bit required on the index.

Note what is absent: no secp256k1 arithmetic, no public-key tweaking, no
fingerprints in the BIP-32 sense. SLIP-0010 defines a fingerprint as the first
four bytes of HASH160 over the serialised public key, and that is what is
implemented here so the official vectors can be checked.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .errors import DerivationError, ExtendedKeyError
from .hashing import hash160, hmac_sha512
from .paths import is_hardened, parse_path

ED25519_SEED_KEY = b"ed25519 seed"
_ZERO4 = b"\x00\x00\x00\x00"


@dataclass(frozen=True)
class Ed25519Node:
    """One node of a SLIP-0010 tree: a 32-byte private key and a chain code."""

    chain_code: bytes
    private_key: bytes
    depth: int = 0
    parent_fingerprint: bytes = _ZERO4
    child_index: int = 0

    def __post_init__(self) -> None:
        if len(self.chain_code) != 32:
            raise ExtendedKeyError("chain code must be 32 bytes")
        if len(self.private_key) != 32:
            raise ExtendedKeyError("an ed25519 private key is 32 bytes")
        if not 0 <= self.depth <= 255:
            raise ExtendedKeyError(f"depth {self.depth} does not fit in one byte")
        if self.depth == 0 and (self.parent_fingerprint != _ZERO4 or self.child_index != 0):
            raise ExtendedKeyError("a depth-0 key must have a zero parent fingerprint and index")

    @classmethod
    def from_seed(cls, seed: bytes) -> Ed25519Node:
        if not 16 <= len(seed) <= 64:
            raise ExtendedKeyError(f"a SLIP-0010 seed is 16 to 64 bytes, not {len(seed)}")
        digest = hmac_sha512(ED25519_SEED_KEY, seed)
        return cls(chain_code=digest[32:], private_key=digest[:32])

    def child(self, index: int) -> Ed25519Node:
        if not is_hardened(index):
            raise DerivationError(
                "SLIP-0010 on ed25519 only derives hardened children: "
                f"index {index} needs the hardened bit"
            )
        if self.depth == 255:
            raise ExtendedKeyError("depth 255 is the maximum; SLIP-0010 forbids going deeper")
        data = b"\x00" + self.private_key + index.to_bytes(4, "big")
        digest = hmac_sha512(self.chain_code, data)
        return Ed25519Node(
            chain_code=digest[32:],
            private_key=digest[:32],
            depth=self.depth + 1,
            parent_fingerprint=self.fingerprint,
            child_index=index,
        )

    def derive_path(self, path: str) -> Ed25519Node:
        node = self
        for index in parse_path(path):
            node = node.child(index)
        return node

    @property
    def public_key(self) -> bytes:
        """The raw 32-byte ed25519 public key: what a Solana address encodes."""
        key = Ed25519PrivateKey.from_private_bytes(self.private_key)
        return key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

    @property
    def serialized_public_key(self) -> bytes:
        """SLIP-0010 serialises an ed25519 public key with a leading 0x00 byte."""
        return b"\x00" + self.public_key

    @property
    def fingerprint(self) -> bytes:
        return hash160(self.serialized_public_key)[:4]

    def private_key_hex(self) -> str:
        return self.private_key.hex()

    def public_key_hex(self) -> str:
        return self.serialized_public_key.hex()


def master_from_seed(seed: bytes) -> Ed25519Node:
    return Ed25519Node.from_seed(seed)


def derive(seed: bytes, path: str) -> Ed25519Node:
    return Ed25519Node.from_seed(seed).derive_path(path)
