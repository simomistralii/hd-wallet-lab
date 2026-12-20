# Adding a chain

A chain is registered with five facts and one function. Nothing else in the
library changes: the CLI, the derivation, the tests and the seed handling are
shared.

```python
from hdw import Chain, register_chain
```

## The fields

| Field | Meaning |
| --- | --- |
| `name` | the string users type: `hdw addresses --chain doge` |
| `curve` | `"secp256k1"` (BIP-32) or `"ed25519"` (SLIP-0010) |
| `default_path` | the path that chain's wallets use by default |
| `key_format` | `"compressed"`, `"uncompressed"` or `"raw"`, i.e. what the address function receives |
| `address` | a function from those key bytes to an address string |
| `scheme` | which message-signing format: `bitcoin-message`, `eip191`, `sha256-recoverable`, `ed25519-raw` |
| `summary` | one line, shown by `hdw chains` |

## Example 1: a different bech32 prefix

Osmosis uses the same curve and the same coin type as Cosmos Hub, under its own
prefix. That is the smallest possible addition:

```python
from hdw import Chain, register_chain
from hdw.addresses import cosmos_address

register_chain(
    Chain(
        name="osmo",
        curve="secp256k1",
        default_path="m/44'/118'/0'/0/0",
        key_format="compressed",
        address=lambda key: cosmos_address(key, hrp="osmo"),
        scheme="sha256-recoverable",
        summary="Osmosis, same key as Cosmos under a different bech32 prefix",
    )
)
```

`hdw addresses --chain osmo` then prints `osmo1...` for the same key material
that produces `cosmos1...`. The 20 bytes inside are identical; only the prefix
and the checksum that commits to it differ.

## Example 2: a different Base58 version byte

Dogecoin is Bitcoin's address format with version byte `0x1e` and coin type `3`:

```python
from hdw import Chain, register_chain
from hdw.addresses import p2pkh_address

register_chain(
    Chain(
        name="doge",
        curve="secp256k1",
        default_path="m/44'/3'/0'/0/0",
        key_format="compressed",
        address=lambda key: p2pkh_address(key, 0x1E),
        scheme="bitcoin-message",
        summary="Dogecoin, P2PKH with version byte 0x1e",
    )
)
```

For the test phrase `abandon ... about`, that prints
`DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC`, which is the value an independent
implementation (`bip_utils`, `Bip44Coins.DOGECOIN`) gives for the same path.

## Example 3: a chain with a new address format

If the encoding is new, write the function. Keep it pure: bytes in, string out,
raise `AddressError` on anything malformed.

```python
from hdw import Chain, register_chain
from hdw.addresses import _compressed
from hdw.errors import AddressError
from hdw.hashing import hash160


def example_chain_address(public_key: bytes) -> str:
    digest = hash160(_compressed(public_key))
    if len(digest) != 20:
        raise AddressError("unexpected digest length")
    return "ex1" + digest.hex()


register_chain(
    Chain(
        name="example",
        curve="secp256k1",
        default_path="m/44'/9999'/0'/0/0",
        key_format="compressed",
        address=example_chain_address,
        scheme="sha256-recoverable",
        summary="A made-up chain, to show the shape",
    )
)
```

## What to add with it

A chain is not finished until it has:

1. **A known-address test.** Add a phrase and its address for the new chain to
   `tests/vectors/known-addresses.json`, with the source of the value in the
   file's `source` field. A vector from the chain's own documentation is best; a
   second implementation is acceptable if the source says so.
2. **A signing test**, if the scheme is new. `tests/test_signing.py` parametrises
   over the chain list, so a registered chain is covered as soon as the scheme
   exists.
3. **A line in `hdw chains`.** The summary is what a reader sees first.

`tests/test_chains.py` checks that every registered chain derives an address, has
a default path that parses, and is reachable from the CLI.
