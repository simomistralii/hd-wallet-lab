"""BIP-32 hierarchical deterministic keys on secp256k1.

The standard in one paragraph: HMAC-SHA512 keyed with the parent chain code
turns (parent key, index) into two 32-byte halves. The left half is a scalar
that gets *added* to the parent private key, or multiplied by G and added to the
parent public key; the right half becomes the child chain code. Because the same
tweak works on either side, a public parent can derive public children, which is
what makes watch-only wallets and receiving-address chains possible. Hardened
indexes break that symmetry on purpose: their HMAC input is the private key, so
an xpub cannot derive them.

Everything curve-shaped is libsecp256k1 through ``coincurve``: point
multiplication, point addition, and validation. This module owns the standard:
the HMAC inputs, the serialisation, the fingerprints, and the rules about which
keys are valid.
"""

from __future__ import annotations

from dataclasses import dataclass

from coincurve import PrivateKey, PublicKey

from . import base58
from .errors import AddressError, DerivationError, ExtendedKeyError, PathError
from .hashing import hash160, hmac_sha512
from .paths import HARDENED, parse_path

#: Order of the secp256k1 group. A private key is valid iff 1 <= k < N.
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PRIVATE_KEY_VERSION = bytes.fromhex("0488ade4")  # xprv
PUBLIC_KEY_VERSION = bytes.fromhex("0488b21e")  # xpub
BITCOIN_SEED_KEY = b"Bitcoin seed"

_ZERO4 = b"\x00\x00\x00\x00"


def _ser32(index: int) -> bytes:
    return index.to_bytes(4, "big")


@dataclass(frozen=True)
class ExtendedKey:
    """A BIP-32 node: a key, its chain code, and where it sits in the tree.

    ``key_data`` is kept in its serialised 33-byte form because that is what the
    standard signs over: ``0x00 || private key`` for an xprv, the compressed
    public key for an xpub. The leading zero is what distinguishes the two.
    """

    chain_code: bytes
    key_data: bytes
    depth: int = 0
    parent_fingerprint: bytes = _ZERO4
    child_index: int = 0

    def __post_init__(self) -> None:
        if len(self.chain_code) != 32:
            raise ExtendedKeyError("chain code must be 32 bytes")
        if len(self.key_data) != 33:
            raise ExtendedKeyError("key data must be 33 bytes")
        if len(self.parent_fingerprint) != 4:
            raise ExtendedKeyError("parent fingerprint must be 4 bytes")
        if not 0 <= self.depth <= 255:
            raise ExtendedKeyError(f"depth {self.depth} does not fit in one byte")
        if not 0 <= self.child_index <= 0xFFFFFFFF:
            raise ExtendedKeyError(f"child index {self.child_index} does not fit in four bytes")
        if self.key_data[0] == 0:
            scalar = int.from_bytes(self.key_data[1:], "big")
            if not 1 <= scalar < SECP256K1_N:
                raise ExtendedKeyError("private key is not in 1..n-1")
        elif self.key_data[0] in (2, 3):
            try:
                PublicKey(self.key_data)
            except ValueError as exc:
                raise ExtendedKeyError(f"public key is not a point on secp256k1: {exc}") from None
        else:
            raise ExtendedKeyError(
                f"key data starts with 0x{self.key_data[0]:02x}; expected 0x00, 0x02 or 0x03"
            )
        if self.depth == 0 and (self.parent_fingerprint != _ZERO4 or self.child_index != 0):
            raise ExtendedKeyError("a depth-0 key must have a zero parent fingerprint and index")

    # ------------------------------------------------------------------ shape

    @property
    def is_private(self) -> bool:
        return self.key_data[0] == 0

    @property
    def private_key(self) -> int:
        if not self.is_private:
            raise ExtendedKeyError("this is a public node; it holds no private key")
        return int.from_bytes(self.key_data[1:], "big")

    @property
    def public_key(self) -> bytes:
        """The compressed public key, 33 bytes."""
        if self.is_private:
            return PrivateKey(self.key_data[1:]).public_key.format(compressed=True)
        return self.key_data

    @property
    def identifier(self) -> bytes:
        """HASH160 of the compressed public key: the node's 20-byte name."""
        return hash160(self.public_key)

    @property
    def fingerprint(self) -> bytes:
        return self.identifier[:4]

    @property
    def version(self) -> bytes:
        return PRIVATE_KEY_VERSION if self.is_private else PUBLIC_KEY_VERSION

    # ------------------------------------------------------------- creation

    @classmethod
    def from_seed(cls, seed: bytes) -> ExtendedKey:
        """Master node: HMAC-SHA512 keyed with "Bitcoin seed" over the BIP-39 seed."""
        if not 16 <= len(seed) <= 64:
            raise ExtendedKeyError(f"a BIP-32 seed is 16 to 64 bytes, not {len(seed)}")
        digest = hmac_sha512(BITCOIN_SEED_KEY, seed)
        scalar = int.from_bytes(digest[:32], "big")
        if not 1 <= scalar < SECP256K1_N:
            raise DerivationError(
                "the seed produced an invalid master key; BIP-32 says to try another"
            )
        return cls(chain_code=digest[32:], key_data=b"\x00" + digest[:32])

    @classmethod
    def parse(cls, text: str) -> ExtendedKey:
        """Read an xprv or xpub, rejecting every malformed case BIP-32 lists."""
        try:
            payload = base58.b58decode_check(text)
        except AddressError as exc:
            raise ExtendedKeyError(f"not a valid extended key: {exc}") from None
        if len(payload) != 78:
            raise ExtendedKeyError(f"an extended key is 78 bytes, this one is {len(payload)}")
        version, depth, parent_fingerprint, child_index = (
            payload[0:4],
            payload[4],
            payload[5:9],
            int.from_bytes(payload[9:13], "big"),
        )
        if version == PRIVATE_KEY_VERSION:
            if payload[45] != 0:
                raise ExtendedKeyError("xprv version with a public key inside")
        elif version == PUBLIC_KEY_VERSION:
            if payload[45] not in (2, 3):
                raise ExtendedKeyError("xpub version with something other than a public key inside")
        else:
            raise ExtendedKeyError(f"unknown extended key version {version.hex()}")
        return cls(
            chain_code=payload[13:45],
            key_data=payload[45:78],
            depth=depth,
            parent_fingerprint=parent_fingerprint,
            child_index=child_index,
        )

    # ------------------------------------------------------------ derivation

    def child(self, index: int) -> ExtendedKey:
        """Derive one child. Hardened if ``index`` has the top bit set."""
        if not 0 <= index <= 0xFFFFFFFF:
            raise PathError(f"child index {index} does not fit in four bytes")
        if self.depth == 255:
            raise ExtendedKeyError("depth 255 is the maximum; BIP-32 forbids going deeper")
        hardened = index >= HARDENED
        if hardened:
            if not self.is_private:
                raise ExtendedKeyError(
                    "a hardened child needs the private key; an xpub cannot derive "
                    f"index {index - HARDENED}'"
                )
            data = b"\x00" + self.key_data[1:] + _ser32(index)
        else:
            data = self.public_key + _ser32(index)
        digest = hmac_sha512(self.chain_code, data)
        tweak = int.from_bytes(digest[:32], "big")
        if tweak >= SECP256K1_N:
            raise DerivationError(
                "HMAC produced a tweak outside 1..n-1; BIP-32 says to skip this index"
            )
        if self.is_private:
            scalar = (tweak + self.private_key) % SECP256K1_N
            if scalar == 0:
                raise DerivationError("child key is zero; BIP-32 says to skip this index")
            key_data = b"\x00" + scalar.to_bytes(32, "big")
        else:
            try:
                point = PublicKey(self.public_key).add(digest[:32])
            except ValueError as exc:
                raise DerivationError(f"child public key is invalid: {exc}") from None
            key_data = point.format(compressed=True)
        return ExtendedKey(
            chain_code=digest[32:],
            key_data=key_data,
            depth=self.depth + 1,
            parent_fingerprint=self.fingerprint,
            child_index=index,
        )

    def derive_path(self, path: str) -> ExtendedKey:
        """Walk a path such as ``m/44'/0'/0'/0/0`` from this node.

        ``m`` means "this node", which is what makes an xpub at m/44'/0' usable:
        deriving ``m/0/0`` from it gives the same keys as the full path from the
        master key, because every step above it was hardened.
        """
        node = self
        for index in parse_path(path):
            node = node.child(index)
        return node

    def neuter(self) -> ExtendedKey:
        """The public-only twin of this node, at the same position in the tree."""
        if not self.is_private:
            return self
        return ExtendedKey(
            chain_code=self.chain_code,
            key_data=self.public_key,
            depth=self.depth,
            parent_fingerprint=self.parent_fingerprint,
            child_index=self.child_index,
        )

    # ---------------------------------------------------------- serialisation

    def serialize(self) -> str:
        """Base58Check of the 78-byte payload, i.e. the xprv or xpub string."""
        payload = (
            self.version
            + bytes([self.depth])
            + self.parent_fingerprint
            + _ser32(self.child_index)
            + self.chain_code
            + self.key_data
        )
        return base58.b58encode_check(payload)

    def xprv(self) -> str:
        if not self.is_private:
            raise ExtendedKeyError("this node is public; it has no xprv")
        return self.serialize()

    def xpub(self) -> str:
        return self.neuter().serialize()


def master_from_seed(seed: bytes) -> ExtendedKey:
    return ExtendedKey.from_seed(seed)


def derive(seed: bytes, path: str) -> ExtendedKey:
    """Convenience: master key from a seed, then walk ``path``."""
    return ExtendedKey.from_seed(seed).derive_path(path)
