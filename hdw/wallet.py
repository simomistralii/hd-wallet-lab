"""The one object the CLI and the examples use: a mnemonic and its keys.

``Wallet`` is deliberately thin. It holds the seed, keeps one master node per
curve so repeated derivations do not redo the HMACs, and hands each chain the
public key in the form that chain expects. Every rule it applies lives in
:mod:`hdw.bip39`, :mod:`hdw.bip32`, :mod:`hdw.slip10` or :mod:`hdw.addresses`.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import bip32, bip39, slip10
from .chains import Chain, chain_names, get_chain
from .errors import HDWalletError
from .signing import Signature
from .signing import sign as sign_message
from .signing import verify as verify_message


@dataclass(frozen=True)
class DerivedKey:
    chain: str
    path: str
    address: str
    public_key: str
    private_key: str | None = None
    xprv: str | None = None
    xpub: str | None = None

    def as_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "chain": self.chain,
            "path": self.path,
            "address": self.address,
            "public_key": self.public_key,
        }
        if self.private_key is not None:
            data["private_key"] = self.private_key
        if self.xprv is not None:
            data["xprv"] = self.xprv
        if self.xpub is not None:
            data["xpub"] = self.xpub
        return data


class Wallet:
    """A mnemonic, its seed, and the keys it derives."""

    def __init__(self, mnemonic: str, passphrase: str = "") -> None:
        self.mnemonic = " ".join(mnemonic.split())
        self.passphrase = passphrase
        self.seed = bip39.to_seed(self.mnemonic, passphrase)
        self._secp256k1_master: bip32.ExtendedKey | None = None
        self._ed25519_master: slip10.Ed25519Node | None = None

    @classmethod
    def random(cls, strength: int = 128, passphrase: str = "") -> Wallet:
        return cls(bip39.generate(strength), passphrase)

    @property
    def seed_hex(self) -> str:
        return self.seed.hex()

    def secp256k1_master(self) -> bip32.ExtendedKey:
        if self._secp256k1_master is None:
            self._secp256k1_master = bip32.ExtendedKey.from_seed(self.seed)
        return self._secp256k1_master

    def ed25519_master(self) -> slip10.Ed25519Node:
        if self._ed25519_master is None:
            self._ed25519_master = slip10.Ed25519Node.from_seed(self.seed)
        return self._ed25519_master

    def derived(
        self,
        chain_name: str,
        path: str | None = None,
        include_private: bool = False,
        include_extended: bool = False,
    ) -> DerivedKey:
        chain: Chain = get_chain(chain_name)
        path = path or chain.default_path
        if chain.curve == "secp256k1":
            node = self.secp256k1_master().derive_path(path)
            public_key = node.public_key
            private_key = node.private_key.to_bytes(32, "big")
            xprv: str | None = node.xprv() if include_extended else None
            xpub: str | None = node.xpub() if include_extended else None
        else:
            ed = self.ed25519_master().derive_path(path)
            public_key = ed.public_key
            private_key = ed.private_key
            xprv = xpub = None  # SLIP-0010 defines no extended-key serialisation
        shown = public_key
        if chain.key_format == "uncompressed":
            from .addresses import decompress

            shown = decompress(public_key)[1:]
        return DerivedKey(
            chain=chain.name,
            path=path,
            address=chain.address(shown),
            public_key=shown.hex(),
            private_key=private_key.hex() if include_private else None,
            xprv=xprv,
            xpub=xpub,
        )

    def addresses(self, include_private: bool = False) -> list[DerivedKey]:
        return [self.derived(name, include_private=include_private) for name in chain_names()]

    def xpub(self, chain_name: str, path: str | None = None) -> str:
        chain = get_chain(chain_name)
        if chain.curve != "secp256k1":
            raise HDWalletError(
                "SLIP-0010 ed25519 has hardened-only derivation, so there is no "
                "extended public key to hand out for this chain"
            )
        node = self.secp256k1_master().derive_path(path or chain.default_path)
        return node.xpub()

    def sign(self, chain_name: str, message: str, path: str | None = None) -> Signature:
        chain = get_chain(chain_name)
        key = self.derived(chain_name, path, include_private=True)
        assert key.private_key is not None
        return sign_message(chain, bytes.fromhex(key.private_key), message, key.address)

    def verify(self, chain_name: str, address: str, message: str, signature: str) -> bool:
        return verify_message(get_chain(chain_name), address, message, signature)
