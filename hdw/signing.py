"""Signing and verifying a message, per chain, with the scheme that chain uses.

The four schemes here are genuinely different, and that is the point of the
module:

* **Bitcoin signed message.** The message is length-prefixed and wrapped in
  ``"Bitcoin Signed Message:\\n"``, hashed twice with SHA-256, signed with
  secp256k1, and written as base64 of 65 bytes: a header byte (27 + recovery id,
  plus 4 for a compressed key), then r and s. The header is what lets a verifier
  recover the public key from the signature alone.
* **EIP-191 / personal_sign.** The digest is Keccak-256 of
  ``"\\x19Ethereum Signed Message:\\n" + length + message``. The ``\\x19`` prefix
  exists so a signed message can never be a valid RLP transaction. The signature
  is 65 bytes, r || s || v, with v in {27, 28}.
* **Ed25519 (Solana).** No hash, no prefix, no recovery: EdDSA signs the raw
  bytes, and the public key must be supplied to verify. Since a Solana address is
  the public key, the address is enough.
* **Cosmos.** secp256k1 over a plain SHA-256 digest. On chain the signature is
  DER and the public key travels with the transaction; here the recovery id is
  kept instead, so a signature can be checked against an address alone.

Every signature is deterministic (RFC 6979 inside libsecp256k1, deterministic
nonce in Ed25519), so signing the same message twice gives the same bytes. That
is worth seeing once: it is why a signature cannot leak a key through a bad
random number generator.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass

from coincurve import PrivateKey, PublicKey
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import base58
from .errors import AddressError, SignatureError
from .hashing import double_sha256, keccak256, sha256

BITCOIN_MESSAGE_PREFIX = b"Bitcoin Signed Message:\n"
ETHEREUM_MESSAGE_PREFIX = b"\x19Ethereum Signed Message:\n"


def _varint(number: int) -> bytes:
    """Bitcoin's compact size prefix, as used by the signed-message format.

    Below 253 the length is the single byte itself. ``0xfd``, ``0xfe`` and
    ``0xff`` are escapes that announce two, four or eight little-endian bytes,
    so a 253-byte message is written ``0xfd 0xfd 0x00`` and not ``0xfd`` alone.
    ``docs/derivation.md`` shows the layout this prefix sits in.
    """
    if number < 0xFD:
        return bytes([number])
    if number <= 0xFFFF:
        return b"\xfd" + number.to_bytes(2, "little")
    if number <= 0xFFFFFFFF:
        return b"\xfe" + number.to_bytes(4, "little")
    return b"\xff" + number.to_bytes(8, "little")


def bitcoin_message_digest(message: str) -> bytes:
    """Double SHA-256 of the length-prefixed message, wrapped in Bitcoin's header."""
    body = message.encode("utf-8")
    # Both fields carry their own length: the header's is 24 bytes, 0x18, newline
    # included, and the message's counts UTF-8 bytes rather than characters. Bitcoin
    # Core writes the two as strings into one stream, so a verifier that rebuilt them
    # any other way would hash different bytes.
    payload = (
        _varint(len(BITCOIN_MESSAGE_PREFIX)) + BITCOIN_MESSAGE_PREFIX + _varint(len(body)) + body
    )
    return double_sha256(payload)


def eip191_digest(message: str) -> bytes:
    """Keccak-256 of the EIP-191 personal-sign envelope."""
    body = message.encode("utf-8")
    return keccak256(ETHEREUM_MESSAGE_PREFIX + str(len(body)).encode("ascii") + body)


@dataclass(frozen=True)
class Signature:
    """A signature with everything needed to check it again."""

    chain: str
    scheme: str
    address: str
    message: str
    signature: str
    recovery_id: int | None = None
    public_key: str | None = None

    def as_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "chain": self.chain,
            "scheme": self.scheme,
            "address": self.address,
            "message": self.message,
            "signature": self.signature,
        }
        if self.recovery_id is not None:
            data["recovery_id"] = self.recovery_id
        if self.public_key is not None:
            data["public_key"] = self.public_key
        return data


def _sign_secp256k1(private_key: bytes, digest: bytes) -> tuple[bytes, int]:
    signature = PrivateKey(private_key).sign_recoverable(digest, hasher=None)
    return signature[:64], signature[64]


def _recover(digest: bytes, signature: bytes, recovery_id: int) -> bytes:
    try:
        key = PublicKey.from_signature_and_message(
            signature + bytes([recovery_id]), digest, hasher=None
        )
    except ValueError as exc:
        raise SignatureError(f"cannot recover a public key from this signature: {exc}") from None
    return key.format(compressed=True)


def sign(chain, private_key: bytes, message: str, address: str) -> Signature:
    """Sign ``message`` with the scheme this chain uses.

    ``chain`` is a :class:`hdw.chains.Chain`; it is passed whole so the signature
    records the chain it belongs to.
    """
    scheme = chain.scheme
    if scheme == "bitcoin-message":
        digest = bitcoin_message_digest(message)
        raw, recovery_id = _sign_secp256k1(private_key, digest)
        # 65 bytes: this header, then r and s. The +4 marks a compressed key.
        header = 27 + recovery_id + 4
        blob = base64.b64encode(bytes([header]) + raw).decode("ascii")
        return Signature(chain.name, scheme, address, message, blob, recovery_id)
    if scheme == "eip191":
        digest = eip191_digest(message)
        raw, recovery_id = _sign_secp256k1(private_key, digest)
        return Signature(
            chain.name,
            scheme,
            address,
            message,
            "0x" + (raw + bytes([27 + recovery_id])).hex(),
            recovery_id,
        )
    if scheme == "sha256-recoverable":
        digest = sha256(message.encode("utf-8"))
        raw, recovery_id = _sign_secp256k1(private_key, digest)
        return Signature(
            chain.name,
            scheme,
            address,
            message,
            "0x" + (raw + bytes([27 + recovery_id])).hex(),
            recovery_id,
        )
    if scheme == "ed25519-raw":
        key = Ed25519PrivateKey.from_private_bytes(private_key)
        signature = key.sign(message.encode("utf-8"))
        return Signature(chain.name, scheme, address, message, base58.b58encode(signature))
    raise SignatureError(f"unknown signing scheme {scheme!r}")


def _parse_65(signature: str) -> tuple[bytes, int]:
    """Read a 65-byte r || s || v signature, with or without the 0x prefix."""
    text = signature[2:] if signature.startswith(("0x", "0X")) else signature
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise SignatureError("signature is not hexadecimal") from None
    if len(raw) != 65:
        raise SignatureError(f"an r || s || v signature is 65 bytes, not {len(raw)}")
    recovery_id = raw[64] - 27 if raw[64] >= 27 else raw[64]
    if not 0 <= recovery_id <= 3:
        raise SignatureError(f"recovery id {raw[64]} is not 27, 28, 29 or 30")
    return raw[:64], recovery_id


def verify(chain, address: str, message: str, signature: str) -> bool:
    """True if ``signature`` is a valid signature of ``message`` by ``address``."""
    scheme = chain.scheme
    if scheme == "bitcoin-message":
        try:
            blob = base64.b64decode(signature, validate=True)
        except (binascii.Error, ValueError):
            raise SignatureError("a Bitcoin signed message is base64") from None
        if len(blob) != 65:
            raise SignatureError(f"a Bitcoin signed message is 65 bytes, not {len(blob)}")
        header = blob[0]
        if not 27 <= header <= 34:
            raise SignatureError(f"header byte {header} is outside 27..34")
        recovery_id = (header - 27) & 3
        compressed = bool((header - 27) & 4)
        try:
            public_key = _recover(bitcoin_message_digest(message), blob[1:], recovery_id)
        except SignatureError:
            return False
        if not compressed:
            public_key = PublicKey(public_key).format(compressed=False)
        try:
            expected = chain.address(public_key)
        except AddressError:
            # SegWit addresses only exist for compressed keys, so a signature whose
            # header says "uncompressed" cannot belong to one. That is a "no".
            return False
        return address.strip() == expected
    if scheme in ("eip191", "sha256-recoverable"):
        raw, recovery_id = _parse_65(signature)
        digest = eip191_digest(message) if scheme == "eip191" else sha256(message.encode("utf-8"))
        try:
            public_key = _recover(digest, raw, recovery_id)
        except SignatureError:
            # A well-formed signature whose r is not a curve point is not a valid
            # signature, so this is an answer, not an error.
            return False
        return address.strip().lower() == chain.address(public_key).lower()
    if scheme == "ed25519-raw":
        try:
            raw = base58.b58decode(signature)
        except AddressError:
            raise SignatureError("a Solana signature is base58") from None
        if len(raw) != 64:
            raise SignatureError(f"an ed25519 signature is 64 bytes, not {len(raw)}")
        try:
            ed_public_key = Ed25519PublicKey.from_public_bytes(base58.b58decode(address))
        except (AddressError, ValueError):
            raise SignatureError("the Solana address is not a 32-byte base58 public key") from None
        try:
            ed_public_key.verify(raw, message.encode("utf-8"))
        except InvalidSignature:
            return False
        return True
    raise SignatureError(f"unknown signing scheme {scheme!r}")
