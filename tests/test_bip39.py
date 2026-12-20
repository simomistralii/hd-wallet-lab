"""BIP-39: the official English vectors, plus every way a phrase can be wrong."""

from __future__ import annotations

import pytest
from conftest import load_vector

from hdw import bip39
from hdw.errors import MnemonicError

DATA = load_vector("bip39-english.json")


@pytest.mark.parametrize("vector", DATA["vectors"], ids=lambda v: v["entropy"][:8])
def test_entropy_to_mnemonic(vector: dict) -> None:
    assert bip39.entropy_to_mnemonic(bytes.fromhex(vector["entropy"])) == vector["mnemonic"]


@pytest.mark.parametrize("vector", DATA["vectors"], ids=lambda v: v["entropy"][:8])
def test_mnemonic_to_entropy(vector: dict) -> None:
    assert bip39.mnemonic_to_entropy(vector["mnemonic"]).hex() == vector["entropy"]


@pytest.mark.parametrize("vector", DATA["vectors"], ids=lambda v: v["entropy"][:8])
def test_seed_with_passphrase(vector: dict) -> None:
    seed = bip39.to_seed(vector["mnemonic"], DATA["passphrase"])
    assert seed.hex() == vector["seed"]


def test_passphrase_changes_the_seed(mnemonic: str) -> None:
    assert bip39.to_seed(mnemonic) != bip39.to_seed(mnemonic, "TREZOR")


def test_extra_whitespace_is_normalised(mnemonic: str) -> None:
    assert bip39.to_seed("  " + mnemonic.replace(" ", "   ") + "\n") == bip39.to_seed(mnemonic)


def test_checksum_is_enforced() -> None:
    # Last word swapped for another valid word: 11 of 12 words still match.
    bad = (
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon"
    )
    with pytest.raises(MnemonicError, match="checksum"):
        bip39.mnemonic_to_entropy(bad)


def test_word_not_in_the_list(mnemonic: str) -> None:
    with pytest.raises(MnemonicError, match="not a BIP-39"):
        bip39.validate(mnemonic.replace("about", "aboutt"))


def test_wrong_word_count(mnemonic: str) -> None:
    with pytest.raises(MnemonicError, match="12, 15, 18, 21 or 24"):
        bip39.validate(" ".join(mnemonic.split()[:11]))


def test_wrong_entropy_length() -> None:
    with pytest.raises(MnemonicError, match="16, 20, 24, 28 or 32"):
        bip39.entropy_to_mnemonic(bytes(15))


def test_generate_is_valid_and_has_the_right_length() -> None:
    for words, strength in ((12, 128), (24, 256)):
        phrase = bip39.generate(strength)
        assert len(phrase.split()) == words
        assert bip39.is_valid(phrase)


def test_generate_rejects_bad_strength() -> None:
    with pytest.raises(MnemonicError):
        bip39.generate(100)


def test_is_valid_does_not_raise() -> None:
    assert bip39.is_valid("not a mnemonic") is False


def test_wordlist_is_2048_words() -> None:
    words = bip39.wordlist()
    assert len(words) == 2048
    assert words[0] == "abandon"
    assert words[-1] == "zoo"
