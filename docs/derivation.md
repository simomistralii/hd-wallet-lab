# How a mnemonic becomes an address

Four steps, each defined by a different document. This page follows them in
order and points at the code that implements each one.

## 1. Entropy to words (BIP-39)

128 bits of entropy get a checksum: the first `ENT/32` bits of `SHA-256(entropy)`.
That gives 132 bits, cut into twelve 11-bit groups, each of which indexes one of
2048 words. Twenty-four words carry 256 bits.

The checksum is the only integrity a mnemonic has. Swap two words and it fails;
mistype a word into another valid word and it fails. A phrase that fails here is
refused, because a seed derived from a typo is a wallet nobody can restore.

## 2. Words to seed (BIP-39)

```
seed = PBKDF2-HMAC-SHA512(password = mnemonic, salt = "mnemonic" + passphrase,
                          iterations = 2048, length = 64)
```

The wordlist is not consulted, and the passphrase is not checked against
anything: it is simply part of the salt. That is why a passphrase produces a
completely different wallet, and why losing it loses the wallet even with the
words in hand. Both strings are NFKD-normalised first, so the same words typed
with a different Unicode composition give the same seed.

The seed is not a key and is not used directly. It is the input to a tree.

## 3. Seed to tree

Two standards, chosen by curve.

### secp256k1: BIP-32

```
master:  I = HMAC-SHA512(key = "Bitcoin seed", data = seed)
         k = I[0:32],  chain code c = I[32:64]

child i: I = HMAC-SHA512(key = c_parent, data = 0x00 || k_parent || i)     hardened
         I = HMAC-SHA512(key = c_parent, data = serP(K_parent) || i)      normal

         k_child = (parse256(I[0:32]) + k_parent) mod n
         c_child = I[32:64]
```

A private parent derives a private child by adding a tweak. A public parent
derives a public child by multiplying the same tweak by `G` and adding the
resulting point. Both routes land on the same key, which is what makes an xpub
useful: a server can generate receiving addresses without ever holding a private
key.

The hardened bit (`0x80000000`) changes the HMAC input from the public key to the
private key. A hardened child therefore cannot be derived from an xpub at all.
Wallets harden the top levels (`m/44'/0'/0'`) so a leaked account xpub exposes
only that account's addresses, not the rest of the tree.

A fingerprint is the first four bytes of `HASH160(public key)`; it is recorded in
each child so a key can say where it came from.

### ed25519: SLIP-0010

```
master:  I = HMAC-SHA512(key = "ed25519 seed", data = seed)

child i: I = HMAC-SHA512(key = c_parent, data = 0x00 || k_parent || i)   hardened only
```

The construction looks like BIP-32's hardened step, and that is deliberate. What
is missing is the normal step, because EdDSA has no "add a tweak to a public key"
operation that matches its signing equation. Ed25519 public keys are derived by
hashing the private key, so the tree can only be walked with private keys in
hand.

Practical consequence: an ed25519 extended key cannot be shared for watch-only
use. A Solana address is either derived by the holder of the seed, or not at all.

## 4. Key to address

| Chain | Address | Where the difference comes from |
| --- | --- | --- |
| Bitcoin P2PKH | `Base58Check(0x00 ‖ HASH160(K))` | hashing hides the key; the version byte marks the network |
| Bitcoin P2WPKH | `bech32("bc", 0, HASH160(K))` | same hash, different encoding, cheaper to spend |
| Bitcoin P2SH-P2WPKH | `Base58Check(0x05 ‖ HASH160(0x0014 ‖ HASH160(K)))` | the same hash inside a redeem script, for wallets that cannot read bech32 |
| Ethereum | `EIP-55(last 20 bytes of Keccak-256(x ‖ y))` | no version byte, so the mixed case carries the checksum |
| Solana | `Base58(K)` | the address *is* the public key |
| Cosmos | `bech32("cosmos", HASH160(K))` | Bitcoin's hash with a per-chain prefix |

Two details worth knowing:

* Ethereum hashes the **uncompressed** key, 64 bytes without the `0x04` prefix.
  Hash the compressed form and you get a valid-looking address that nobody
  controls.
* Keccak-256 is not SHA3-256. The padding differs, and `hashlib.sha3_256` will
  give you a different digest for the same input. This lab takes Keccak from
  PyCryptodome.

## What a path means

`m/44'/60'/0'/0/0` is five levels:

| Level | Value | Meaning |
| --- | --- | --- |
| purpose | `44'` | BIP-44, one account per coin |
| coin type | `60'` | SLIP-0044: 0 Bitcoin, 60 Ethereum, 118 Cosmos, 501 Solana |
| account | `0'` | the first account |
| change | `0` | external chain, i.e. receiving addresses |
| address index | `0` | the first address |

The apostrophes matter. `m/44'/60'/0'/0/0` and `m/44/60/0/0/0` are different
keys, and a wallet that gets one wrong shows an empty account.

BIP-84 (`m/84'/0'/0'/0/0`) is the same shape with purpose 84, which signals
native SegWit. BIP-49 uses purpose 49 for P2SH-wrapped SegWit: the address is a
script hash, and the script inside is `OP_0 PUSH20 <key hash>`. Two purposes for
the same key hash, because a wallet needs to know which encoding it is looking
at before it can build the input that spends it.

## What `hdw sign` signs

Signing a message does not hash the message on its own. The bytes hashed are a
payload of four parts, joined:

```
CompactSize(24)  "Bitcoin Signed Message:\n"  CompactSize(len(message))  message
```

The first field is the header's length in bytes, 24, written as a CompactSize:
`0x18`. Then the header itself, those 24 ASCII bytes with the newline included.
Then the message's own length, also as a CompactSize, then the message in UTF-8.
The digest is double SHA-256 of the four parts, which is what
`bitcoin_message_digest` in `hdw/signing.py` builds.

CompactSize is Bitcoin's length prefix: one byte below 253, then `0xfd` and two
little-endian bytes up to 65535, `0xfe` and four bytes, `0xff` and eight. The
length it records counts bytes, not characters, because the signature covers the
encoding:

| Message | Characters | UTF-8 bytes | Prefix |
| --- | --- | --- | --- |
| `A` | 1 | 1 | `01` |
| `가` | 1 | 3 | `03` |
| `hello from hd-wallet-lab` | 24 | 24 | `18` |

For `A` the whole payload is `18`, then
`42697463696e205369676e6564204d6573736167653a0a`, then `01`, then `41`.

The header carries its own prefix because Bitcoin Core writes the two fields as
strings into one stream, and a verifier has to rebuild that stream byte for byte.
Stating both lengths means the boundary between header and message is declared
rather than guessed, so a message that happens to begin with the header's bytes
cannot be mistaken for one.

That table came from [minikwave](https://github.com/minikwave), whose note on
issue #1 made the point in one line: a character and a byte are not the same
thing here.

The base64 that `hdw sign` prints is not this payload. It is the signature: one
header byte, then `r` and `s`, 65 bytes in all. The header byte is
`27 + recovery id`, plus 4 when the signing key was compressed, and it is what
lets `hdw verify` recover the public key from the message and the signature
alone. The vectors in `docs/vectors.md` check the result against
`python-bitcoinlib`, which implements the same format independently.

## See also

* BIP-32: <https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki>
* BIP-39: <https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki>
* BIP-44: <https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki>
* SLIP-0010: <https://github.com/satoshilabs/slips/blob/master/slip-0010.md>
* EIP-55: <https://eips.ethereum.org/EIPS/eip-55>
* BIP-173: <https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki>
