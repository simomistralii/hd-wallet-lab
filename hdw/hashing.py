"""The hash functions the standards name, from libraries that already have them.

Nothing here is implemented in this repository. The point of the lab is the
derivation standard and the address encodings, so the primitives come from
CPython's ``hashlib``/``hmac`` and from PyCryptodome:

* SHA-256 and HMAC-SHA512 are in the standard library.
* HASH160 is RIPEMD-160 over SHA-256. RIPEMD-160 comes from PyCryptodome
  because ``hashlib`` only has it when the OpenSSL build enables the legacy
  provider, which some Linux distributions no longer do. This lab does not want
  a Bitcoin address to fail on the machine it runs on.
* Keccak-256 is the pre-standardisation SHA-3 variant Ethereum uses. It is *not*
  ``hashlib.sha3_256``: the padding differs, so the digests differ. PyCryptodome
  ships the original Keccak.

Two functions are Bitcoin-specific compositions worth naming:

* ``hash160`` = RIPEMD-160(SHA-256(x)), used for Bitcoin and Cosmos addresses.
* ``double_sha256`` = SHA-256(SHA-256(x)), used for Base58Check checksums and
  for Bitcoin's signed-message digest.
"""

from __future__ import annotations

import hashlib
import hmac

from Crypto.Hash import RIPEMD160, keccak


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def double_sha256(data: bytes) -> bytes:
    return sha256(sha256(data))


def ripemd160(data: bytes) -> bytes:
    digest = RIPEMD160.new()
    digest.update(data)
    return digest.digest()


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def keccak256(data: bytes) -> bytes:
    digest = keccak.new(digest_bits=256)
    digest.update(data)
    return digest.digest()


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()


def pbkdf2_sha512(password: bytes, salt: bytes, rounds: int, length: int = 64) -> bytes:
    return hashlib.pbkdf2_hmac("sha512", password, salt, rounds, dklen=length)
