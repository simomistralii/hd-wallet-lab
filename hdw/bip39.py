"""BIP-39: entropy to a mnemonic, and a mnemonic to a 64-byte seed.

Two steps, and it matters that they are separate:

1. **Entropy to words.** 128 to 256 bits of entropy get a checksum appended (the
   first ENT/32 bits of SHA-256 of that entropy), and the result is cut into
   11-bit groups. Each group indexes one word in a 2048-word list. Twelve words
   carry 128 bits, twenty-four carry 256. A word that is not in the list, a
   count that is not 12/15/18/21/24, or a checksum that does not match is an
   error: this is the only integrity check a mnemonic has.

2. **Words to seed.** The seed is PBKDF2-HMAC-SHA512 over the mnemonic string,
   salted with ``"mnemonic"`` plus the optional passphrase, 2048 iterations,
   64 bytes out. The wordlist is *not* consulted here, which is why a different
   wordlist can produce the same seed, and why the passphrase matters: it is a
   second factor that produces an entirely different wallet from the same
   words. Both strings are NFKD-normalised first, as the BIP requires, so the
   same words typed with a different Unicode composition give the same seed.

The seed is not a key. BIP-32 (secp256k1) or SLIP-0010 (ed25519) turn it into a
master key; see :mod:`hdw.bip32` and :mod:`hdw.slip10`.
"""

from __future__ import annotations

import os
import unicodedata
from importlib import resources

from .errors import MnemonicError
from .hashing import pbkdf2_sha512, sha256

PBKDF2_ROUNDS = 2048
VALID_STRENGTHS = (128, 160, 192, 224, 256)
VALID_WORD_COUNTS = (12, 15, 18, 21, 24)

_WORDLIST: list[str] | None = None


def wordlist(language: str = "english") -> list[str]:
    """The 2048-word BIP-39 list, read once from the package."""
    global _WORDLIST
    if _WORDLIST is None:
        text = resources.files("hdw").joinpath(f"wordlist/{language}.txt").read_text("utf-8")
        words = text.split()
        if len(words) != 2048:
            raise MnemonicError(f"the {language} wordlist has {len(words)} words, expected 2048")
        _WORDLIST = words
    return _WORDLIST


def _normalise(text: str) -> str:
    return unicodedata.normalize("NFKD", text)


def entropy_to_mnemonic(entropy: bytes) -> str:
    """Encode entropy as a BIP-39 mnemonic, checksum included."""
    if len(entropy) * 8 not in VALID_STRENGTHS:
        raise MnemonicError(f"entropy must be 16, 20, 24, 28 or 32 bytes, not {len(entropy)}")
    words = wordlist()
    checksum_bits = len(entropy) * 8 // 32
    checksum = sha256(entropy)[0] >> (8 - checksum_bits)
    bits = int.from_bytes(entropy, "big") << checksum_bits | checksum
    total_bits = len(entropy) * 8 + checksum_bits
    return " ".join(
        words[(bits >> (total_bits - 11 * (i + 1))) & 0x7FF] for i in range(total_bits // 11)
    )


def mnemonic_to_entropy(mnemonic: str) -> bytes:
    """Validate a mnemonic and return the entropy it encodes."""
    words = _normalise(mnemonic).split()
    if len(words) not in VALID_WORD_COUNTS:
        raise MnemonicError(f"a mnemonic has 12, 15, 18, 21 or 24 words; this one has {len(words)}")
    lookup = {word: index for index, word in enumerate(wordlist())}
    try:
        indexes = [lookup[word] for word in words]
    except KeyError as exc:
        raise MnemonicError(f"{exc.args[0]!r} is not a BIP-39 English word") from None
    bits = 0
    for index in indexes:
        bits = bits << 11 | index
    total_bits = len(words) * 11
    entropy_bits = total_bits * 32 // 33
    checksum_bits = total_bits - entropy_bits
    entropy = (bits >> checksum_bits).to_bytes(entropy_bits // 8, "big")
    expected = sha256(entropy)[0] >> (8 - checksum_bits)
    if bits & ((1 << checksum_bits) - 1) != expected:
        raise MnemonicError("mnemonic checksum does not match: a word is wrong or out of order")
    return entropy


def validate(mnemonic: str) -> None:
    """Raise :class:`MnemonicError` if the mnemonic is not a valid BIP-39 phrase."""
    mnemonic_to_entropy(mnemonic)


def is_valid(mnemonic: str) -> bool:
    try:
        validate(mnemonic)
    except MnemonicError:
        return False
    return True


def to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """PBKDF2-HMAC-SHA512 the mnemonic into the 64-byte seed every wallet starts from.

    The mnemonic is validated first: a typo that still parses would otherwise
    silently produce a valid-looking seed for a wallet nobody else can restore.
    """
    validate(mnemonic)
    password = _normalise(" ".join(mnemonic.split())).encode("utf-8")
    salt = b"mnemonic" + _normalise(passphrase).encode("utf-8")
    return pbkdf2_sha512(password, salt, PBKDF2_ROUNDS, 64)


def generate(strength: int = 128) -> str:
    """A fresh mnemonic from the operating system's random source."""
    if strength not in VALID_STRENGTHS:
        raise MnemonicError(f"strength must be one of {VALID_STRENGTHS}, not {strength}")
    return entropy_to_mnemonic(os.urandom(strength // 8))
