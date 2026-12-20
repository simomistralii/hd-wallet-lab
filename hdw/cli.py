"""The command line.

The default mnemonic is the BIP-39 test vector ``abandon ... about``: the phrase
that appears in every BIP-39 example, whose keys are published, and which
therefore must never hold anything. Pass ``--mnemonic`` (or ``--stdin``) to use a
different *test* phrase.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, bip39
from .chains import chain_names, get_chain
from .errors import HDWalletError, MnemonicError
from .selfcheck import run as run_selftest
from .wallet import Wallet

TEST_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)
WARNING = "hdw: educational and unaudited. Never use a real seed phrase with this tool."


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")


def _add_mnemonic(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--mnemonic", help="a BIP-39 phrase to derive from")
    group.add_argument("--mnemonic-file", help="read the phrase from a file")
    group.add_argument("--stdin", action="store_true", help="read the phrase from standard input")
    parser.add_argument("--passphrase", default="", help="BIP-39 passphrase (the 25th word)")


def _read_mnemonic(args: argparse.Namespace) -> str:
    # ``is not None``, not truthiness: ``--mnemonic "$PHRASE"`` with an empty
    # variable must fail, not quietly derive the public test phrase's keys.
    if args.mnemonic is not None:
        if not args.mnemonic.strip():
            raise MnemonicError("--mnemonic was given but is empty")
        return args.mnemonic
    if args.mnemonic_file:
        with open(args.mnemonic_file, encoding="utf-8") as handle:
            return handle.read()
    if args.stdin:
        return sys.stdin.read()
    print(f"hdw: using the public BIP-39 test mnemonic.\n{WARNING}", file=sys.stderr)
    return TEST_MNEMONIC


def _wallet(args: argparse.Namespace) -> Wallet:
    return Wallet(_read_mnemonic(args), args.passphrase)


def _table(rows: list[list[str]], headers: list[str]) -> str:
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    lines = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))]
    lines.append("  ".join("-" * widths[i] for i in range(len(headers))))
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def cmd_chains(args: argparse.Namespace) -> int:
    chains = [get_chain(name) for name in chain_names()]
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "name": chain.name,
                        "curve": chain.curve,
                        "default_path": chain.default_path,
                        "scheme": chain.scheme,
                        "summary": chain.summary,
                    }
                    for chain in chains
                ],
                indent=2,
            )
        )
        return 0
    rows = [[c.name, c.curve, c.default_path, c.scheme] for c in chains]
    print(_table(rows, ["chain", "curve", "default path", "message scheme"]))
    print()
    for chain in chains:
        print(f"{chain.name:11} {chain.summary}")
    return 0


def cmd_mnemonic(args: argparse.Namespace) -> int:
    strength = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}[args.words]
    phrase = bip39.generate(strength)
    if args.json:
        print(json.dumps({"words": args.words, "mnemonic": phrase, "warning": WARNING}, indent=2))
    else:
        print(phrase)
        print(WARNING, file=sys.stderr)
    return 0


def cmd_addresses(args: argparse.Namespace) -> int:
    wallet = _wallet(args)
    names = args.chain or chain_names()
    derived = [wallet.derived(name) for name in names]
    if args.json:
        print(json.dumps([item.as_dict() for item in derived], indent=2))
        return 0
    rows = [[item.chain, item.path, item.address] for item in derived]
    print(_table(rows, ["chain", "path", "address"]))
    return 0


def cmd_derive(args: argparse.Namespace) -> int:
    wallet = _wallet(args)
    chain = get_chain(args.chain)
    item = wallet.derived(
        chain.name, args.path, include_private=args.private, include_extended=True
    )
    if args.json:
        print(json.dumps(item.as_dict(), indent=2))
        return 0
    print(f"chain       {item.chain}")
    print(f"path        {item.path}")
    print(f"address     {item.address}")
    print(f"public key  {item.public_key}")
    if item.xpub:
        print(f"xpub        {item.xpub}")
    if item.xprv:
        print(f"xprv        {item.xprv}")
    if item.private_key:
        print(f"private key {item.private_key}")
    return 0


def cmd_xpub(args: argparse.Namespace) -> int:
    wallet = _wallet(args)
    value = wallet.xpub(args.chain, args.path)
    if args.json:
        path = args.path or get_chain(args.chain).default_path
        print(json.dumps({"chain": args.chain, "path": path, "xpub": value}, indent=2))
    else:
        print(value)
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    wallet = _wallet(args)
    signature = wallet.sign(args.chain, args.message, args.path)
    if args.json:
        print(json.dumps(signature.as_dict(), indent=2))
    else:
        print(f"chain      {signature.chain}")
        print(f"address    {signature.address}")
        print(f"message    {signature.message}")
        print(f"signature  {signature.signature}")
        if signature.recovery_id is not None:
            print(f"recovery   {signature.recovery_id}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    chain = get_chain(args.chain)
    from .signing import verify as verify_message

    valid = verify_message(chain, args.address, args.message, args.signature)
    if args.json:
        print(
            json.dumps(
                {
                    "chain": chain.name,
                    "address": args.address,
                    "message": args.message,
                    "valid": valid,
                },
                indent=2,
            )
        )
    else:
        print("valid" if valid else "invalid")
    return 0 if valid else 1


def cmd_selftest(args: argparse.Namespace) -> int:
    checks = run_selftest()
    passed = sum(1 for check in checks if check.passed)
    if args.json:
        print(
            json.dumps(
                {
                    "passed": passed,
                    "total": len(checks),
                    "checks": [
                        {"name": c.name, "passed": c.passed, "detail": c.detail} for c in checks
                    ],
                },
                indent=2,
            )
        )
    else:
        for check in checks:
            mark = "ok  " if check.passed else "FAIL"
            print(f"{mark} {check.name}" + (f"  ({check.detail})" if check.detail else ""))
        print(f"\n{passed}/{len(checks)} checks passed")
    return 0 if passed == len(checks) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hdw",
        description="One BIP-39 mnemonic to addresses and signatures on several chains. "
        "Educational and unaudited: never use a real seed phrase.",
    )
    parser.add_argument("--version", action="version", version=f"hdw {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    chains_parser = subparsers.add_parser("chains", help="list the registered chains")
    _add_common(chains_parser)
    chains_parser.set_defaults(func=cmd_chains)

    mnemonic_parser = subparsers.add_parser("mnemonic", help="generate a new mnemonic")
    mnemonic_parser.add_argument("--words", type=int, default=12, choices=[12, 15, 18, 21, 24])
    _add_common(mnemonic_parser)
    mnemonic_parser.set_defaults(func=cmd_mnemonic)

    addresses_parser = subparsers.add_parser(
        "addresses", help="derive the default address per chain"
    )
    _add_mnemonic(addresses_parser)
    addresses_parser.add_argument(
        "--chain", action="append", help="limit to these chains (repeatable)"
    )
    _add_common(addresses_parser)
    addresses_parser.set_defaults(func=cmd_addresses)

    derive_parser = subparsers.add_parser("derive", help="derive one path and show the keys")
    _add_mnemonic(derive_parser)
    derive_parser.add_argument("--chain", default="btc", help="chain whose address format to use")
    derive_parser.add_argument("--path", required=True, help="for example m/44'/0'/0'/0/0")
    derive_parser.add_argument("--private", action="store_true", help="also print the private key")
    _add_common(derive_parser)
    derive_parser.set_defaults(func=cmd_derive)

    xpub_parser = subparsers.add_parser(
        "xpub", help="print the xpub at a path (secp256k1 chains only)"
    )
    _add_mnemonic(xpub_parser)
    xpub_parser.add_argument("--chain", default="btc")
    xpub_parser.add_argument("--path", help="defaults to the chain's account path")
    _add_common(xpub_parser)
    xpub_parser.set_defaults(func=cmd_xpub)

    sign_parser = subparsers.add_parser("sign", help="sign a message")
    _add_mnemonic(sign_parser)
    sign_parser.add_argument("--chain", default="btc", choices=chain_names())
    sign_parser.add_argument("--message", required=True)
    sign_parser.add_argument("--path", help="defaults to the chain's default path")
    _add_common(sign_parser)
    sign_parser.set_defaults(func=cmd_sign)

    verify_parser = subparsers.add_parser("verify", help="verify a message signature")
    verify_parser.add_argument("--chain", default="btc", choices=chain_names())
    verify_parser.add_argument("--address", required=True)
    verify_parser.add_argument("--message", required=True)
    verify_parser.add_argument("--signature", required=True)
    _add_common(verify_parser)
    verify_parser.set_defaults(func=cmd_verify)

    selftest_parser = subparsers.add_parser("selftest", help="run the shipped official vectors")
    _add_common(selftest_parser)
    selftest_parser.set_defaults(func=cmd_selftest)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except HDWalletError as exc:
        print(f"hdw: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"hdw: {exc}", file=sys.stderr)
        return 2
