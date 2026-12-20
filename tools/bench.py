"""Time every step between a phrase and an address, and write the numbers down.

Run it with ``python tools/bench.py`` (add ``--quick`` for a smoke run). It times
each operation the lab performs, on the BIP-39 test phrase, with
``time.perf_counter_ns`` and the median of several repeats, then writes
``docs/assets/bench.json``. ``tools/figures.py`` draws the chart from that file,
and the README quotes it, so every number on the front page has one source.

Timings depend on the machine. The JSON records the interpreter, the platform and
the processor it ran on, and the README says which run it quotes.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from hdw import Wallet, __version__, addresses, bip32, bip39, get_chain, signing, slip10

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)
OUT = Path(__file__).resolve().parents[1] / "docs" / "assets" / "bench.json"


def _processor() -> str:
    fallback = platform.processor() or platform.machine()
    try:
        text = Path("/proc/cpuinfo").read_text()
    except OSError:
        return fallback  # not Linux: platform's answer is the best there is
    for line in text.splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return fallback


def _time(func: Callable[[], object], repeats: int, min_ns: int) -> float:
    """Median microseconds per call. Each repeat loops until it has run min_ns."""
    func()  # warm caches: the wordlist, imports, libsecp256k1 context
    samples = []
    for _ in range(repeats):
        loops = 0
        start = time.perf_counter_ns()
        while True:
            func()
            loops += 1
            elapsed = time.perf_counter_ns() - start
            if elapsed >= min_ns:
                break
        samples.append(elapsed / loops / 1000)
    return statistics.median(samples)


def operations() -> list[tuple[str, str, Callable[[], object]]]:
    """(group, label, callable) for every step, in pipeline order."""
    seed = bip39.to_seed(MNEMONIC)
    entropy = bip39.mnemonic_to_entropy(MNEMONIC)
    master = bip32.ExtendedKey.from_seed(seed)
    account = master.derive_path("m/44'/0'/0'")
    account_pub = bip32.ExtendedKey.parse(account.xpub())
    leaf = master.derive_path("m/44'/0'/0'/0/0")
    ed_master = slip10.Ed25519Node.from_seed(seed)
    ed_leaf = ed_master.derive_path("m/44'/501'/0'/0'")
    pub33 = leaf.public_key
    pub64 = addresses.decompress(pub33)[1:]
    ed_pub = ed_leaf.public_key
    xprv = master.xprv()
    wallet = Wallet(MNEMONIC)
    message = "hd-wallet-lab benchmark"
    signed = {chain: wallet.sign(chain, message) for chain in ("btc", "eth", "sol")}
    keys = {
        chain: bytes.fromhex(str(wallet.derived(chain, include_private=True).private_key))
        for chain in ("btc", "eth", "sol")
    }

    def sign(chain: str) -> Callable[[], object]:
        found = get_chain(chain)
        return lambda: signing.sign(found, keys[chain], message, signed[chain].address)

    def verify(chain: str) -> Callable[[], object]:
        sig = signed[chain]
        return lambda: signing.verify(get_chain(chain), sig.address, message, sig.signature)

    return [
        ("BIP-39", "entropy to 12 words", lambda: bip39.entropy_to_mnemonic(entropy)),
        ("BIP-39", "validate 12 words (checksum)", lambda: bip39.validate(MNEMONIC)),
        ("BIP-39", "words to seed (PBKDF2, 2048 rounds)", lambda: bip39.to_seed(MNEMONIC)),
        ("BIP-32", "master key from seed", lambda: bip32.ExtendedKey.from_seed(seed)),
        ("BIP-32", "hardened child (private)", lambda: master.child(0x80000000)),
        ("BIP-32", "normal child from an xpub", lambda: account_pub.child(0)),
        ("BIP-32", "full path m/44'/0'/0'/0/0", lambda: master.derive_path("m/44'/0'/0'/0/0")),
        ("BIP-32", "parse and validate an xprv", lambda: bip32.ExtendedKey.parse(xprv)),
        ("SLIP-0010", "ed25519 master key", lambda: slip10.Ed25519Node.from_seed(seed)),
        (
            "SLIP-0010",
            "ed25519 path m/44'/501'/0'/0'",
            lambda: ed_master.derive_path("m/44'/501'/0'/0'"),
        ),
        ("Address", "Bitcoin P2PKH (1...)", lambda: addresses.bitcoin_p2pkh(pub33)),
        ("Address", "Bitcoin P2SH-P2WPKH (3...)", lambda: addresses.bitcoin_p2sh_p2wpkh(pub33)),
        ("Address", "Bitcoin P2WPKH (bc1q...)", lambda: addresses.bitcoin_p2wpkh(pub33)),
        ("Address", "Ethereum EIP-55 (0x...)", lambda: addresses.ethereum_address(pub64)),
        ("Address", "Solana base58", lambda: addresses.solana_address(ed_pub)),
        ("Address", "Cosmos bech32", lambda: addresses.cosmos_address(pub33)),
        ("Sign", "Bitcoin signed message", sign("btc")),
        ("Sign", "Ethereum EIP-191", sign("eth")),
        ("Sign", "Solana ed25519", sign("sol")),
        ("Verify", "Bitcoin signed message", verify("btc")),
        ("Verify", "Ethereum EIP-191", verify("eth")),
        ("Verify", "Solana ed25519", verify("sol")),
        ("End to end", "words to all six addresses", lambda: Wallet(MNEMONIC).addresses()),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--quick", action="store_true", help="one short repeat; do not write")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    repeats, min_ns = (1, 1_000_000) if args.quick else (9, 200_000_000)

    rows = []
    for group, label, func in operations():
        micros = _time(func, repeats, min_ns)
        rows.append({"group": group, "operation": label, "median_us": round(micros, 2)})
        print(f"{group:10} {label:40} {micros:12.2f} us")

    if args.quick:
        return 0
    result = {
        "note": "Median microseconds per call, from tools/bench.py on the BIP-39 test phrase.",
        "hdw_version": __version__,
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": f"{platform.system()} {platform.machine()}",
        "processor": _processor(),
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "repeats": repeats,
        "results": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
