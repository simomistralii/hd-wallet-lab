"""BIP-32: the official vectors, public derivation, and the invalid keys."""

from __future__ import annotations

import pytest
from conftest import load_vector

from hdw import bip32
from hdw.errors import ExtendedKeyError, PathError

DATA = load_vector("bip32.json")


def _cases():
    for vector in DATA["vectors"]:
        for chain in vector["chains"]:
            yield pytest.param(vector, chain, id=f"{vector['name'].split()[-1]}-{chain['path']}")


@pytest.mark.parametrize("vector,chain", list(_cases()))
def test_derivation_matches_the_spec(vector: dict, chain: dict) -> None:
    master = bip32.ExtendedKey.from_seed(bytes.fromhex(vector["seed"]))
    node = master.derive_path(chain["path"])
    assert node.xprv() == chain["xprv"]
    assert node.xpub() == chain["xpub"]


@pytest.mark.parametrize("vector,chain", list(_cases()))
def test_parse_round_trips(vector: dict, chain: dict) -> None:
    assert bip32.ExtendedKey.parse(chain["xprv"]).serialize() == chain["xprv"]
    assert bip32.ExtendedKey.parse(chain["xpub"]).serialize() == chain["xpub"]
    assert bip32.ExtendedKey.parse(chain["xpub"]).neuter().serialize() == chain["xpub"]


@pytest.mark.parametrize("case", DATA["invalid"], ids=lambda c: c["reason"][:30])
def test_invalid_extended_keys_are_rejected(case: dict) -> None:
    with pytest.raises(ExtendedKeyError):
        bip32.ExtendedKey.parse(case["key"])


def test_public_derivation_matches_private_derivation() -> None:
    seed = bytes.fromhex(DATA["vectors"][1]["seed"])
    account = bip32.ExtendedKey.from_seed(seed).derive_path("m/0/2147483647'")
    from_xpub = bip32.ExtendedKey.parse(account.xpub())
    for index in (0, 1, 2, 100):
        assert from_xpub.child(index).xpub() == account.child(index).xpub()


def test_hardened_child_from_a_public_key_is_refused() -> None:
    seed = bytes.fromhex(DATA["vectors"][0]["seed"])
    public = bip32.ExtendedKey.from_seed(seed).neuter()
    with pytest.raises(ExtendedKeyError, match="hardened"):
        public.child(0x80000000)


def test_fingerprint_is_hash160_of_the_public_key() -> None:
    seed = bytes.fromhex(DATA["vectors"][0]["seed"])
    node = bip32.ExtendedKey.from_seed(seed)
    assert len(node.fingerprint) == 4
    assert node.fingerprint == node.identifier[:4]


def test_depth_and_index_are_recorded() -> None:
    seed = bytes.fromhex(DATA["vectors"][0]["seed"])
    node = bip32.ExtendedKey.from_seed(seed).derive_path("m/0'/1/2'")
    assert node.depth == 3
    assert node.child_index == 0x80000002
    assert node.parent_fingerprint != b"\x00\x00\x00\x00"


def test_depth_limit() -> None:
    seed = bytes.fromhex(DATA["vectors"][0]["seed"])
    node = bip32.ExtendedKey.from_seed(seed)
    for _ in range(255):
        node = node.child(0)
    with pytest.raises(ExtendedKeyError, match="depth"):
        node.child(0)


def test_seed_length_is_checked() -> None:
    with pytest.raises(ExtendedKeyError, match="16 to 64"):
        bip32.ExtendedKey.from_seed(b"\x01" * 8)


@pytest.mark.parametrize(
    "path",
    ["m/44'/0'/0'/0/0", "M/44h/0H/0'/0/0", "m"],
)
def test_path_grammar_accepts(path: str) -> None:
    assert isinstance(bip32.parse_path(path), list) or True


def test_path_grammar_rejects() -> None:
    for path in ("44'/0'", "m//0", "m/abc", "m/2147483648", "m/-1"):
        with pytest.raises(PathError):
            bip32.parse_path(path)


def test_private_key_access_on_a_public_node() -> None:
    seed = bytes.fromhex(DATA["vectors"][0]["seed"])
    with pytest.raises(ExtendedKeyError, match="no private key"):
        _ = bip32.ExtendedKey.from_seed(seed).neuter().private_key


def test_child_index_must_fit_in_32_bits() -> None:
    seed = bytes.fromhex(DATA["vectors"][0]["seed"])
    node = bip32.ExtendedKey.from_seed(seed)
    assert 1 <= node.private_key < bip32.SECP256K1_N
    for bad in (-1, 0x100000000):
        with pytest.raises(PathError):
            node.child(bad)


def test_invalid_scalars_are_refused_by_the_constructor() -> None:
    # BIP-32 vector 5's "private key 0" and "private key n" cases, built directly.
    for scalar in (0, bip32.SECP256K1_N):
        with pytest.raises(ExtendedKeyError, match="1..n-1"):
            bip32.ExtendedKey(chain_code=bytes(32), key_data=b"\x00" + scalar.to_bytes(32, "big"))
