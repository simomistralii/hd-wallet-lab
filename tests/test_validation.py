"""The guards on hand-built nodes, keys and signatures.

These are the checks a malformed input meets before it can become a key. They are
tested directly because the vectors only exercise the ones a published file
happens to contain.
"""

from __future__ import annotations

import pytest

from hdw import bip32, signing, slip10
from hdw.chains import get_chain
from hdw.errors import AddressError, ExtendedKeyError, SignatureError
from hdw.paths import HARDENED


def test_extended_key_field_lengths() -> None:
    with pytest.raises(ExtendedKeyError, match="chain code"):
        bip32.ExtendedKey(chain_code=bytes(31), key_data=b"\x00" + bytes(32))
    with pytest.raises(ExtendedKeyError, match="33 bytes"):
        bip32.ExtendedKey(chain_code=bytes(32), key_data=bytes(32))
    with pytest.raises(ExtendedKeyError, match="fingerprint"):
        bip32.ExtendedKey(
            chain_code=bytes(32), key_data=b"\x00" + bytes(32), parent_fingerprint=b"\x00"
        )


def test_extended_key_depth_and_index_ranges() -> None:
    with pytest.raises(ExtendedKeyError, match="depth"):
        bip32.ExtendedKey(chain_code=bytes(32), key_data=b"\x00" + bytes(32), depth=256)
    with pytest.raises(ExtendedKeyError, match="child index"):
        bip32.ExtendedKey(
            chain_code=bytes(32), key_data=b"\x00" + bytes(32), depth=1, child_index=2**32
        )


def test_extended_key_rejects_an_unknown_key_prefix() -> None:
    with pytest.raises(ExtendedKeyError, match="expected 0x00, 0x02 or 0x03"):
        bip32.ExtendedKey(chain_code=bytes(32), key_data=b"\x05" + bytes(32))


def test_extended_key_rejects_a_point_not_on_the_curve() -> None:
    with pytest.raises(ExtendedKeyError, match="not a point"):
        bip32.ExtendedKey(chain_code=bytes(32), key_data=b"\x02" + b"\x00" * 31 + b"\x07")


def test_extended_key_depth_zero_rules() -> None:
    with pytest.raises(ExtendedKeyError, match="depth-0"):
        bip32.ExtendedKey(
            chain_code=bytes(32),
            key_data=b"\x00" + b"\x01" * 32,
            parent_fingerprint=b"\x01\x02\x03\x04",
        )


def test_slip10_field_lengths() -> None:
    with pytest.raises(ExtendedKeyError, match="chain code"):
        slip10.Ed25519Node(chain_code=bytes(31), private_key=bytes(32))
    with pytest.raises(ExtendedKeyError, match="32 bytes"):
        slip10.Ed25519Node(chain_code=bytes(32), private_key=bytes(31))
    with pytest.raises(ExtendedKeyError, match="depth"):
        slip10.Ed25519Node(chain_code=bytes(32), private_key=bytes(32), depth=300)


def test_slip10_depth_zero_rules() -> None:
    with pytest.raises(ExtendedKeyError, match="depth-0"):
        slip10.Ed25519Node(chain_code=bytes(32), private_key=bytes(32), child_index=HARDENED)


def test_slip10_depth_limit() -> None:
    node = slip10.Ed25519Node.from_seed(b"\x01" * 32)
    for _ in range(255):
        node = node.child(HARDENED)
    with pytest.raises(ExtendedKeyError, match="depth"):
        node.child(HARDENED)


def test_unknown_signing_scheme() -> None:
    chain = get_chain("eth")
    fake = type(chain)(
        name="fake",
        curve=chain.curve,
        default_path=chain.default_path,
        key_format=chain.key_format,
        address=chain.address,
        scheme="not-a-scheme",
        summary="",
    )
    with pytest.raises(SignatureError, match="unknown signing scheme"):
        signing.sign(fake, b"\x01" * 32, "hi", "0x0")
    with pytest.raises(SignatureError, match="unknown signing scheme"):
        signing.verify(fake, "0x0", "hi", "0x0")


def test_bitcoin_header_range() -> None:
    import base64

    blob = bytes([26]) + bytes(64)
    with pytest.raises(SignatureError, match="outside 27..34"):
        signing.verify(
            get_chain("btc"),
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
            "hi",
            base64.b64encode(blob).decode(),
        )


def test_bitcoin_signature_length() -> None:
    import base64

    with pytest.raises(SignatureError, match="65 bytes"):
        signing.verify(
            get_chain("btc"),
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
            "hi",
            base64.b64encode(bytes(10)).decode(),
        )


def test_ed25519_signature_length() -> None:
    from hdw import base58

    with pytest.raises(SignatureError, match="64 bytes"):
        signing.verify(
            get_chain("sol"),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
            "hi",
            base58.b58encode(bytes(10)),
        )


def test_recovery_id_out_of_range() -> None:
    with pytest.raises(SignatureError, match="recovery id"):
        signing.verify(get_chain("eth"), "0x" + "00" * 20, "hi", "0x" + "00" * 64 + "ff")


def test_p2pkh_version_byte_range() -> None:
    from hdw.addresses import p2pkh_address

    with pytest.raises(AddressError, match="version byte"):
        p2pkh_address(b"\x02" + bytes(32), 256)
