"""A worked example: one mnemonic, two curves, four chains, one signature.

Run it with ``python examples/walkthrough.py``. Every step prints what it did, so
the numbers can be compared with the standards by eye.

The phrase is the BIP-39 test vector, which is public and holds nothing.
"""

from __future__ import annotations

from hdw import Wallet, bip39

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)
MESSAGE = "hd-wallet-lab: this message was signed by the test key"


def rule(title: str) -> None:
    print(f"\n{title}\n{'-' * len(title)}")


def main() -> None:
    print("Educational and unaudited. Never use a real seed phrase with this tool.")

    rule("1. The phrase")
    print(f"words      {len(MNEMONIC.split())}")
    print(f"mnemonic   {MNEMONIC}")
    entropy = bip39.mnemonic_to_entropy(MNEMONIC)
    print(f"entropy    {entropy.hex()}  ({len(entropy) * 8} bits, checksum verified)")

    wallet = Wallet(MNEMONIC)

    rule("2. The seed")
    print(f"seed       {wallet.seed_hex}")
    print("           PBKDF2-HMAC-SHA512, 2048 rounds, salt 'mnemonic' + passphrase")

    rule("3. The master key (BIP-32 on secp256k1)")
    master = wallet.secp256k1_master()
    print(f"xprv       {master.xprv()}")
    print(f"xpub       {master.xpub()}")
    print(f"fingerprint {master.fingerprint.hex()}")

    rule("4. Two hardened steps, one at a time")
    node = master
    for label, index in (("purpose 44'", 44 + 0x80000000), ("coin 0'", 0x80000000)):
        node = node.child(index)
        print(f"{label:12} depth {node.depth}  fingerprint {node.fingerprint.hex()}")
    print("           a hardened step cannot be repeated from an xpub")

    rule("5. Addresses, one per chain")
    for key in wallet.addresses():
        print(f"{key.chain:11} {key.path:18} {key.address}")

    rule("6. Signing, with the scheme each chain uses")
    for chain in ("btc", "eth", "sol"):
        signature = wallet.sign(chain, MESSAGE)
        ok = wallet.verify(chain, signature.address, MESSAGE, signature.signature)
        tampered = wallet.verify(chain, signature.address, MESSAGE + "!", signature.signature)
        print(f"{chain:4} {signature.signature[:40]}...")
        print(f"     verifies: {ok}   after changing the message: {tampered}")

    rule("7. Why Solana cannot hand out an xpub")
    print("SLIP-0010 on ed25519 is hardened-only: every step needs the private key,")
    print("so there is no extended public key to give a watch-only service.")

    print("\nAll of the above is checked against the official vectors by `hdw selftest`.")


if __name__ == "__main__":
    main()
