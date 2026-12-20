"""SLIP-0010: the ed25519 vectors, and the hardened-only rule."""

from __future__ import annotations

import pytest
from conftest import load_vector

from hdw import slip10
from hdw.errors import DerivationError, ExtendedKeyError

DATA = load_vector("slip10-ed25519.json")


def _cases():
    for vector in DATA["vectors"]:
        for chain in vector["chains"]:
            yield pytest.param(vector, chain, id=f"{vector['name'][-1]}-{chain['path']}")


@pytest.mark.parametrize("vector,chain", list(_cases()))
def test_vectors(vector: dict, chain: dict) -> None:
    node = slip10.Ed25519Node.from_seed(bytes.fromhex(vector["seed"])).derive_path(chain["path"])
    assert node.private_key.hex() == chain["private"]
    assert node.chain_code.hex() == chain["chain_code"]
    assert node.public_key_hex() == chain["public"]


@pytest.mark.parametrize("vector,chain", list(_cases()))
def test_parent_fingerprint(vector: dict, chain: dict) -> None:
    node = slip10.Ed25519Node.from_seed(bytes.fromhex(vector["seed"])).derive_path(chain["path"])
    # SLIP-0010 lists the fingerprint of the parent, not of the node itself.
    assert node.parent_fingerprint.hex() == chain["fingerprint"]


def test_non_hardened_is_refused() -> None:
    node = slip10.Ed25519Node.from_seed(b"\x01" * 32)
    with pytest.raises(DerivationError, match="hardened"):
        node.child(0)


def test_path_with_a_non_hardened_segment_is_refused() -> None:
    node = slip10.Ed25519Node.from_seed(b"\x01" * 32)
    with pytest.raises(DerivationError):
        node.derive_path("m/44'/501'/0'/0")


def test_seed_length_is_checked() -> None:
    with pytest.raises(ExtendedKeyError, match="16 to 64"):
        slip10.Ed25519Node.from_seed(b"\x01" * 8)


def test_public_key_is_32_bytes() -> None:
    node = slip10.Ed25519Node.from_seed(b"\x01" * 32)
    assert len(node.public_key) == 32
    assert node.serialized_public_key[0] == 0
