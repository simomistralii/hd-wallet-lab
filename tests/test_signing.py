"""Signing and verifying, per chain, including the ways a signature must fail."""

from __future__ import annotations

import base64

import pytest

from hdw import Wallet
from hdw.errors import SignatureError

MESSAGE = "hd-wallet-lab signs this message"

# Signatures produced by this lab and checked once against independent
# implementations at development time: the Bitcoin one by python-bitcoinlib's
# VerifyMessage, the Ethereum one byte-for-byte against eth-account, which uses
# the same RFC 6979 nonces. Pinned here so a regression in the message format
# cannot pass silently.
PINNED = {
    "btc": "H+xyh+JiTNmPgp5/rh/nvSPjIirXzGpeiTWRDFturPewXsER8qLUhgdbOrIJYAnebHsJpnNXa0jZjheT062vmss=",
    "eth": "0xc7a646bc88a48b77ac9d06e0bb1f3f91d1d76502c674fee413af7b405fe97d6b4c5bf5317ae591e9020712bb023ecb00d84aeba6e010e668883e2901a0c655ff1b",
    "sol": "5XGm1irZPr4hHDC1MaWfoXfYB19Qn1eEhBQf34T8QfePLDBbRA8RZEgXG9QqfeLoRZNo4ZqtR3bDkjuQn2KPnQVK",
}


@pytest.fixture
def wallet() -> Wallet:
    return Wallet(
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon about"
    )


@pytest.mark.parametrize("chain", ["btc", "btc-segwit", "eth", "sol", "cosmos"])
def test_sign_then_verify(wallet: Wallet, chain: str) -> None:
    signature = wallet.sign(chain, MESSAGE)
    assert wallet.verify(chain, signature.address, MESSAGE, signature.signature) is True


@pytest.mark.parametrize("chain", ["btc", "btc-segwit", "eth", "sol", "cosmos"])
def test_a_changed_message_fails(wallet: Wallet, chain: str) -> None:
    signature = wallet.sign(chain, MESSAGE)
    assert wallet.verify(chain, signature.address, MESSAGE + "!", signature.signature) is False


@pytest.mark.parametrize("chain", ["btc", "btc-segwit", "eth", "sol", "cosmos"])
def test_a_different_address_fails(wallet: Wallet, chain: str) -> None:
    signature = wallet.sign(chain, MESSAGE)
    other = wallet.derived(chain, "m/44'/0'/0'/0/1" if chain != "sol" else "m/44'/501'/1'/0'")
    assert wallet.verify(chain, other.address, MESSAGE, signature.signature) is False


def test_pinned_bitcoin_signature(wallet: Wallet) -> None:
    signature = wallet.sign("btc", "hello from hd-wallet-lab")
    assert signature.signature == PINNED["btc"]
    header = base64.b64decode(signature.signature)[0]
    assert header == 31 + signature.recovery_id


def test_pinned_ethereum_signature(wallet: Wallet) -> None:
    assert wallet.sign("eth", "hello from hd-wallet-lab").signature == PINNED["eth"]


def test_pinned_solana_signature(wallet: Wallet) -> None:
    assert wallet.sign("sol", "hello from hd-wallet-lab").signature == PINNED["sol"]


@pytest.mark.parametrize("chain", ["btc", "eth", "sol", "cosmos"])
def test_signing_is_deterministic(wallet: Wallet, chain: str) -> None:
    assert wallet.sign(chain, MESSAGE).signature == wallet.sign(chain, MESSAGE).signature


def test_a_tampered_signature_does_not_verify(wallet: Wallet) -> None:
    signature = wallet.sign("eth", MESSAGE)
    body = signature.signature[2:]
    # Flip one nibble of r, leaving r, s and v otherwise intact.
    broken = "0x" + ("1" if body[0] != "1" else "2") + body[1:]
    assert wallet.verify("eth", signature.address, MESSAGE, broken) is False


def test_a_flipped_recovery_id_recovers_the_wrong_key(wallet: Wallet) -> None:
    signature = wallet.sign("eth", MESSAGE)
    body = signature.signature[2:-2]
    flipped = "0x" + body + "1c" if signature.signature.endswith("1b") else "0x" + body + "1b"
    assert wallet.verify("eth", signature.address, MESSAGE, flipped) is False


def test_malformed_signatures_are_errors(wallet: Wallet) -> None:
    with pytest.raises(SignatureError):
        wallet.verify("btc", "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA", MESSAGE, "not base64!!")
    with pytest.raises(SignatureError, match="65 bytes"):
        wallet.verify("eth", "0x" + "00" * 20, MESSAGE, "0x1234")
    with pytest.raises(SignatureError, match="hexadecimal"):
        wallet.verify("eth", "0x" + "00" * 20, MESSAGE, "0xzz")
    with pytest.raises(SignatureError):
        wallet.verify("sol", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk", MESSAGE, "0OIl")


def test_signature_records_the_chain_and_scheme(wallet: Wallet) -> None:
    signature = wallet.sign("sol", MESSAGE)
    data = signature.as_dict()
    assert data["chain"] == "sol"
    assert data["scheme"] == "ed25519-raw"
    assert data["address"] == signature.address


@pytest.mark.parametrize("chain", ["btc-segwit", "btc-p2sh"])
def test_an_uncompressed_header_on_a_segwit_chain_is_invalid_not_an_error(
    wallet: Wallet, chain: str
) -> None:
    signature = wallet.sign(chain, MESSAGE)
    raw = bytearray(base64.b64decode(signature.signature))
    raw[0] -= 4  # header 27..30: "the key was uncompressed", which SegWit cannot have
    forged = base64.b64encode(bytes(raw)).decode("ascii")
    assert wallet.verify(chain, signature.address, MESSAGE, forged) is False
