"""The chain registry: what "adding a chain" actually costs.

A chain is four facts and one function:

* which curve its keys live on (secp256k1 or ed25519),
* the BIP-44 style path its wallets use by default,
* how its public key is serialised (compressed, uncompressed, or raw),
* how an address is encoded from that key,
* and which signing scheme it uses for messages.

Everything else, the seed, the derivation, the CLI, the tests, is shared. That is
the claim this repo makes: Cosmos is registered below in six lines, and it works
through the same code paths as Bitcoin. ``docs/adding-a-chain.md`` walks through
adding another one.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from . import addresses
from .errors import ChainError


@dataclass(frozen=True)
class Chain:
    name: str
    curve: str  # "secp256k1" or "ed25519"
    default_path: str
    key_format: str  # "compressed", "uncompressed" or "raw"
    address: Callable[[bytes], str]
    scheme: str  # see hdw.signing
    summary: str
    coin_type: int = field(default=0)


CHAINS: dict[str, Chain] = {}


def register_chain(chain: Chain) -> Chain:
    if chain.curve not in ("secp256k1", "ed25519"):
        raise ChainError(f"{chain.name}: unknown curve {chain.curve!r}")
    if chain.name in CHAINS:
        raise ChainError(f"{chain.name} is already registered")
    CHAINS[chain.name] = chain
    return chain


def get_chain(name: str) -> Chain:
    try:
        return CHAINS[name.lower()]
    except KeyError:
        raise ChainError(
            f"unknown chain {name!r}; known chains: {', '.join(sorted(CHAINS))}"
        ) from None


def chain_names() -> list[str]:
    return sorted(CHAINS)


register_chain(
    Chain(
        name="btc",
        curve="secp256k1",
        default_path="m/44'/0'/0'/0/0",
        key_format="compressed",
        address=addresses.bitcoin_p2pkh,
        scheme="bitcoin-message",
        summary="Bitcoin, P2PKH (1...) addresses, BIP-44 account 0, first receiving key",
        coin_type=0,
    )
)
register_chain(
    Chain(
        name="btc-p2sh",
        curve="secp256k1",
        default_path="m/49'/0'/0'/0/0",
        key_format="compressed",
        address=addresses.bitcoin_p2sh_p2wpkh,
        scheme="bitcoin-message",
        summary="Bitcoin, P2SH-wrapped SegWit (3...) addresses, BIP-49 account 0",
        coin_type=0,
    )
)
register_chain(
    Chain(
        name="btc-segwit",
        curve="secp256k1",
        default_path="m/84'/0'/0'/0/0",
        key_format="compressed",
        address=addresses.bitcoin_p2wpkh,
        scheme="bitcoin-message",
        summary="Bitcoin, native SegWit (bc1q...) addresses, BIP-84 account 0",
        coin_type=0,
    )
)
register_chain(
    Chain(
        name="eth",
        curve="secp256k1",
        default_path="m/44'/60'/0'/0/0",
        key_format="uncompressed",
        address=addresses.ethereum_address,
        scheme="eip191",
        summary="Ethereum, EIP-55 checksummed hex, BIP-44 account 0",
        coin_type=60,
    )
)
register_chain(
    Chain(
        name="sol",
        curve="ed25519",
        default_path="m/44'/501'/0'/0'",
        key_format="raw",
        address=addresses.solana_address,
        scheme="ed25519-raw",
        summary="Solana, base58 of the ed25519 public key, SLIP-0010 hardened path",
        coin_type=501,
    )
)
register_chain(
    Chain(
        name="cosmos",
        curve="secp256k1",
        default_path="m/44'/118'/0'/0/0",
        key_format="compressed",
        address=addresses.cosmos_address,
        scheme="sha256-recoverable",
        summary="Cosmos Hub, bech32 over HASH160, registered as the worked example",
        coin_type=118,
    )
)
