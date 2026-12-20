"""Address encodings: the only part of a wallet most people ever see.

Each chain takes the same public key and turns it into a different string, and
the differences are the lesson:

* **Bitcoin (P2PKH)** hashes the compressed public key with HASH160, prefixes a
  version byte, and Base58Checks it. The hash is why a Bitcoin address is not a
  public key: you publish 20 bytes, not the point.
* **Bitcoin (P2WPKH)** hashes the same key to 20 bytes and writes it in bech32
  with witness version 0, which is shorter, cheaper to spend, and has a checksum
  that also protects the ``bc1`` prefix.
* **Bitcoin (P2SH-P2WPKH)** wraps the same 20-byte hash in a two-opcode redeem
  script, hashes *that* script, and Base58Checks it with version 0x05. The
  result starts with a 3. It is the compatibility form: old wallets that do not
  understand bech32 can still pay to it, and the spending wallet unwraps it.
* **Ethereum** keeps the last 20 bytes of Keccak-256 over the *uncompressed*
  public key, and mixes the case of the hex to carry a checksum (EIP-55). The
  case is not decoration: it is the only integrity check an Ethereum address has.
* **Solana** does not hash at all. The address is the base58 of the 32-byte
  ed25519 public key, so an address and a public key are the same object.
* **Cosmos** is Bitcoin's HASH160 again, but written in bech32 under a
  per-chain prefix (``cosmos1...``), which is why one key can appear as
  ``cosmos1...`` and ``osmo1...`` with the same 20 bytes inside.
"""

from __future__ import annotations

from . import base58, bech32
from .errors import AddressError
from .hashing import hash160, keccak256

P2PKH_VERSION = b"\x00"
P2SH_VERSION = 0x05
SECP256K1_UNCOMPRESSED = 65


def _compressed(public_key: bytes) -> bytes:
    if len(public_key) == 33 and public_key[0] in (2, 3):
        return public_key
    raise AddressError("expected a 33-byte compressed secp256k1 public key")


def _key_bytes(public_key: bytes) -> bytes:
    """A secp256k1 key in either form: 33-byte compressed or 65-byte uncompressed.

    Bitcoin hashes whichever form the wallet used, so both are legitimate here;
    an address built from the uncompressed key is a different address.
    """
    if len(public_key) == 65 and public_key[0] == 4:
        return public_key
    return _compressed(public_key)


def p2pkh_address(public_key: bytes, version: int = 0x00) -> str:
    """Base58Check over a version byte and HASH160 of the key.

    ``version`` is what makes the same key a different address on a different
    Bitcoin-derived chain: 0x00 on Bitcoin, 0x1e on Dogecoin, 0x30 on Litecoin.
    """
    if not 0 <= version <= 0xFF:
        raise AddressError(f"version byte {version} does not fit in one byte")
    return base58.b58encode_check(bytes([version]) + hash160(_key_bytes(public_key)))


def bitcoin_p2pkh(public_key: bytes) -> str:
    """``1...`` address: Base58Check over version 0x00 and HASH160 of the key."""
    return p2pkh_address(public_key, 0x00)


def bitcoin_p2wpkh(public_key: bytes, hrp: str = "bc") -> str:
    """``bc1q...`` address: witness version 0 over the same 20-byte hash."""
    return bech32.encode_segwit_address(hrp, 0, hash160(_compressed(public_key)))


def p2wpkh_redeem_script(public_key: bytes) -> bytes:
    """The 22-byte script a P2SH-wrapped SegWit address commits to.

    ``OP_0 PUSH20 <hash160(key)>``. Spending it means revealing the key hash and
    the signature inside the witness, which is why the address can hide behind a
    plain script hash.
    """
    return b"\x00\x14" + hash160(_compressed(public_key))


def p2sh_address(redeem_script: bytes, version: int = P2SH_VERSION) -> str:
    """Base58Check over HASH160 of a redeem script."""
    if not 0 <= version <= 0xFF:
        raise AddressError(f"version byte {version} does not fit in one byte")
    return base58.b58encode_check(bytes([version]) + hash160(redeem_script))


def bitcoin_p2sh_p2wpkh(public_key: bytes) -> str:
    """``3...`` address: P2SH over the P2WPKH redeem script (BIP-49)."""
    return p2sh_address(p2wpkh_redeem_script(public_key))


def decompress(public_key: bytes) -> bytes:
    """Return the 65-byte uncompressed form (0x04 || x || y) of a secp256k1 key."""
    from coincurve import PublicKey

    return PublicKey(_compressed(public_key)).format(compressed=False)


def to_checksum_address(address: bytes) -> str:
    """EIP-55: uppercase a hex digit when the matching nibble of its Keccak-256 is 8 or more."""
    if len(address) != 20:
        raise AddressError(f"an Ethereum address is 20 bytes, not {len(address)}")
    hexed = address.hex()
    digest = keccak256(hexed.encode("ascii")).hex()
    return "0x" + "".join(
        char.upper() if int(digest[index], 16) >= 8 else char for index, char in enumerate(hexed)
    )


def ethereum_address(public_key: bytes) -> str:
    """EIP-55 address: the last 20 bytes of Keccak-256 over the uncompressed key."""
    if len(public_key) == SECP256K1_UNCOMPRESSED:
        if public_key[0] != 4:
            raise AddressError("an uncompressed secp256k1 key starts with 0x04")
        body = public_key[1:]
    elif len(public_key) == 64:
        body = public_key
    elif len(public_key) == 33:
        body = decompress(public_key)[1:]
    else:
        raise AddressError(f"cannot read a public key of {len(public_key)} bytes")
    return to_checksum_address(keccak256(body)[-20:])


def solana_address(public_key: bytes) -> str:
    """Base58 of the raw 32-byte ed25519 public key. No hash, no version byte."""
    if len(public_key) != 32:
        raise AddressError(f"a Solana address encodes 32 bytes, not {len(public_key)}")
    return base58.b58encode(public_key)


def cosmos_address(public_key: bytes, hrp: str = "cosmos") -> str:
    """Bech32 over HASH160 of the compressed key, under the chain's prefix."""
    digest = hash160(_compressed(public_key))
    return bech32.bech32_encode(hrp, bech32.convertbits(digest, 8, 5))
