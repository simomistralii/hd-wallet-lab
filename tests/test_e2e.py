"""End to end: the workflows a reader runs, run the way they run them.

Every test here starts a fresh process in an empty temporary directory, outside
the checkout, so nothing can pass by importing the source tree by accident. The
package under test is whatever ``sys.executable`` has installed: the editable
install during development, the built wheel in CI (the last step of
``.github/workflows/ci.yml``).

The expected values are published ones wherever a standard publishes them: the
BIP-39 reference vectors, the BIP-84 and BIP-49 test vectors, and the Dogecoin
address that ``docs/adding-a-chain.md`` quotes from an independent
implementation. Nothing here compares the lab with itself, except the sign/verify
round trips, which are exactly that by design.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from conftest import MNEMONIC, load_vector

import hdw as hdw_package
from hdw import __version__, base58
from hdw.addresses import p2sh_address, p2wpkh_redeem_script
from hdw.bip32 import ExtendedKey

REPO = Path(__file__).resolve().parents[1]
CHAINS = ["btc", "btc-p2sh", "btc-segwit", "cosmos", "eth", "sol"]
ABOUT_ADDRESSES = {
    "btc": "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
    "btc-p2sh": "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
    "btc-segwit": "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    "cosmos": "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4",
    "eth": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
    "sol": "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
}


# --------------------------------------------------------------------- helpers


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)  # the installed package, never the checkout
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _console_script() -> str:
    """The ``hdw`` script that sits next to the interpreter running the tests."""
    bindir = Path(sys.executable).parent
    found = shutil.which("hdw", path=str(bindir))
    assert found, f"no 'hdw' console script next to {sys.executable}; is the package installed?"
    return found


def hdw(
    *args: str, cwd: Path, stdin: str | None = None, script: bool = False
) -> subprocess.CompletedProcess[str]:
    """Run the CLI from ``cwd``: as ``python -I -m hdw`` or as the installed script."""
    argv = [_console_script()] if script else [sys.executable, "-I", "-m", "hdw"]
    return subprocess.run(
        [*argv, *args],
        cwd=cwd,
        env=_env(),
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=120,
    )


def python(code: str, *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=cwd,
        env=_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=120,
    )


def ok(result: subprocess.CompletedProcess[str]) -> str:
    assert result.returncode == 0, f"exit {result.returncode}\n{result.stderr}"
    assert "Traceback" not in result.stderr, result.stderr
    return result.stdout


def _reversion(extended: str, version_hex: str) -> str:
    """Re-encode an xprv/xpub under another SLIP-0132 version (zpub, upub, ...).

    BIP-84 and BIP-49 publish their account keys under those prefixes. Only the
    four version bytes differ; the 74 bytes after them are the BIP-32 node.
    """
    payload = base58.b58decode_check(extended)
    return base58.b58encode_check(bytes.fromhex(version_hex) + payload[4:])


def _wif(private_key_hex: str, prefix: int = 0x80) -> str:
    """Wallet Import Format for a compressed key, the form the BIPs print."""
    return base58.b58encode_check(bytes([prefix]) + bytes.fromhex(private_key_hex) + b"\x01")


# ---------------------------------------------------- where the code comes from


def test_the_package_under_test_is_the_installed_one(tmp_path: Path) -> None:
    out = ok(python("import hdw; print(hdw.__file__)", cwd=tmp_path)).strip()
    location = Path(out).resolve()
    if os.environ.get("HDW_E2E_INSTALLED") == "1":
        # The wheel job: the code must come from site-packages, not this checkout,
        # both in the subprocesses and in this test process.
        assert REPO not in location.parents, f"imported from the checkout: {location}"
        here = Path(hdw_package.__file__).resolve()
        assert REPO not in here.parents, f"tests imported the checkout: {here}"
    assert location.name == "__init__.py"


def test_console_script_and_module_agree_from_outside_the_repo(tmp_path: Path) -> None:
    by_script = json.loads(ok(hdw("addresses", "--json", cwd=tmp_path, script=True)))
    by_module = json.loads(ok(hdw("addresses", "--json", cwd=tmp_path)))
    assert by_script == by_module
    assert {row["chain"]: row["address"] for row in by_script} == ABOUT_ADDRESSES


def test_version_matches_the_package_metadata(tmp_path: Path) -> None:
    out = ok(hdw("--version", cwd=tmp_path, script=True)).strip()
    assert out == f"hdw {__version__}"
    pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(rf'^version = "{re.escape(__version__)}"$', pyproject, re.MULTILINE)


def test_selftest_from_the_installed_package(tmp_path: Path) -> None:
    report = json.loads(ok(hdw("selftest", "--json", cwd=tmp_path, script=True)))
    assert report["passed"] == report["total"] == 10
    assert all(check["passed"] for check in report["checks"])


# ------------------------------------------------------- published vectors, CLI


@pytest.mark.parametrize("index", [0, 8, 16, 23], ids=lambda i: f"bip39-vector-{i}")
def test_bip39_vectors_through_the_cli_with_passphrase(tmp_path: Path, index: int) -> None:
    """Phrase in through each input route, published master xprv out."""
    data = load_vector("bip39-english.json")
    vector = data["vectors"][index]
    phrase_file = tmp_path / "phrase.txt"
    phrase_file.write_text(vector["mnemonic"] + "\n", encoding="utf-8")
    common = ("derive", "--path", "m", "--passphrase", data["passphrase"], "--json")
    routes = [
        hdw(*common, "--mnemonic", vector["mnemonic"], cwd=tmp_path),
        hdw(*common, "--mnemonic-file", str(phrase_file), cwd=tmp_path, script=True),
        hdw(*common, "--stdin", cwd=tmp_path, stdin=vector["mnemonic"] + "\n"),
    ]
    for result in routes:
        assert json.loads(ok(result))["xprv"] == vector["xprv"]
        assert "public BIP-39 test mnemonic" not in result.stderr


# BIP-84 test vectors, https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki
BIP84_ROOT_ZPRV = (
    "zprvAWgYBBk7JR8Gjrh4UJQ2uJdG1r3WNRRfURiABBE3RvMXYSrRJL62XuezvGdPvG6GFBZduosC"
    "c1YP5wixPox7zhZLfiUm8aunE96BBa4Kei5"
)
BIP84_ROOT_ZPUB = (
    "zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5"
    "bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF"
)
BIP84_ACCOUNT_ZPRV = (
    "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nv"
    "gGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE"
)
BIP84_ACCOUNT_ZPUB = (
    "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToU"
    "G868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
)
BIP84_LEAVES = [
    (
        "m/84'/0'/0'/0/0",
        "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d",
        "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
    ),
    (
        "m/84'/0'/0'/0/1",
        "Kxpf5b8p3qX56DKEe5NqWbNUP9MnqoRFzZwHRtsFqhzuvUJsYZCy",
        "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77",
        "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
    ),
    (
        "m/84'/0'/0'/1/0",
        "KxuoxufJL5csa1Wieb2kp29VNdn92Us8CoaUG3aGtPtcF3AzeXvF",
        "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6",
        "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
    ),
]
ZPRV, ZPUB = "04b2430c", "04b24746"


@pytest.mark.parametrize("path,wif,public_key,address", BIP84_LEAVES)
def test_bip84_published_keys_and_addresses(
    tmp_path: Path, path: str, wif: str, public_key: str, address: str
) -> None:
    data = json.loads(
        ok(
            hdw(
                "derive",
                "--chain",
                "btc-segwit",
                "--path",
                path,
                "--private",
                "--json",
                cwd=tmp_path,
            )
        )
    )
    assert data["address"] == address
    assert data["public_key"] == public_key
    assert _wif(data["private_key"]) == wif


def test_bip84_published_root_and_account_keys(tmp_path: Path) -> None:
    root = json.loads(
        ok(hdw("derive", "--chain", "btc-segwit", "--path", "m", "--json", cwd=tmp_path))
    )
    assert _reversion(root["xprv"], ZPRV) == BIP84_ROOT_ZPRV
    assert _reversion(root["xpub"], ZPUB) == BIP84_ROOT_ZPUB
    account = ok(hdw("xpub", "--chain", "btc-segwit", "--path", "m/84'/0'/0'", cwd=tmp_path))
    assert _reversion(account.strip(), ZPUB) == BIP84_ACCOUNT_ZPUB
    derived = json.loads(
        ok(hdw("derive", "--chain", "btc-segwit", "--path", "m/84'/0'/0'", "--json", cwd=tmp_path))
    )
    assert _reversion(derived["xprv"], ZPRV) == BIP84_ACCOUNT_ZPRV


def test_bip84_watch_only_wallet_from_the_published_account_xpub() -> None:
    """The point of an xpub: receiving addresses without the private key."""
    account = ExtendedKey.parse(_reversion(BIP84_ACCOUNT_ZPUB, "0488b21e"))
    assert not account.is_private
    for path, _wif_key, public_key, _address in BIP84_LEAVES:
        tail = "m/" + "/".join(path.split("/")[-2:])
        assert account.derive_path(tail).public_key.hex() == public_key


def test_bip49_published_testnet_vector(tmp_path: Path) -> None:
    """BIP-49 publishes testnet values: same derivation, different version bytes."""
    # https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki
    data = json.loads(
        ok(hdw("derive", "--path", "m/49'/1'/0'/0/0", "--private", "--json", cwd=tmp_path))
    )
    assert data["private_key"] == "c9bdb49cfbaedca21c4b1f3a7803c34636b1d7dc55a717132443fc3f4c5867e8"
    assert (
        data["public_key"] == "03a1af804ac108a8a51782198c2d034b28bf90c8803f5a53f76276fa69a4eae77f"
    )
    assert _wif(data["private_key"], 0xEF) == "cULrpoZGXiuC19Uhvykx7NugygA3k86b3hmdCeyvHYQZSxojGyXJ"
    script = p2wpkh_redeem_script(bytes.fromhex(data["public_key"]))
    assert script.hex() == "001438971f73930f6c141d977ac4fd4a727c854935b3"
    assert p2sh_address(script, 0xC4) == "2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2"

    root = json.loads(ok(hdw("derive", "--path", "m", "--json", cwd=tmp_path)))
    assert _reversion(root["xprv"], "044a4e28") == (
        "uprv8tXDerPXZ1QsVNjUJWTurs9kA1KGfKUAts74GCkcXtU8GwnH33GDRbNJpEqTvipfCyycARtQ"
        "JhmdfWf8oKt41X9LL1zeD2pLsWmxEk3VAwd"
    )
    account = json.loads(ok(hdw("derive", "--path", "m/49'/1'/0'", "--json", cwd=tmp_path)))
    assert _reversion(account["xprv"], "044a4e28") == (
        "uprv91G7gZkzehuMVxDJTYE6tLivdF8e4rvzSu1LFfKw3b2Qx1Aj8vpoFnHdfUZ3hmi9jsvPifmZ"
        "24RTN2KhwB8BfMLTVqaBReibyaFFcTP1s9n"
    )
    assert _reversion(account["xpub"], "044a5262") == (
        "upub5EFU65HtV5TeiSHmZZm7FUffBGy8UKeqp7vw43jYbvZPpoVsgU93oac7Wk3u6moKegAEWtGN"
        "F8DehrnHtv21XXEMYRUocHqguyjknFHYfgY"
    )


# ------------------------------------------------------- generate, then use it


def test_a_generated_phrase_feeds_back_into_every_command(tmp_path: Path) -> None:
    first = json.loads(ok(hdw("mnemonic", "--words", "24", "--json", cwd=tmp_path)))
    second = json.loads(ok(hdw("mnemonic", "--words", "24", "--json", cwd=tmp_path)))
    assert first["mnemonic"] != second["mnemonic"]
    phrase = first["mnemonic"]
    assert len(phrase.split()) == 24
    rows = json.loads(ok(hdw("addresses", "--stdin", "--json", cwd=tmp_path, stdin=phrase)))
    assert [row["chain"] for row in rows] == CHAINS
    assert {row["address"] for row in rows}.isdisjoint(ABOUT_ADDRESSES.values())


# ------------------------------------------------------- sign, verify, tamper


def _tamper(chain: str, signature: str) -> str:
    """Flip one bit inside r, keeping the encoding well formed."""
    if chain.startswith("btc"):
        raw = bytearray(base64.b64decode(signature))
        raw[10] ^= 0x01
        return base64.b64encode(bytes(raw)).decode("ascii")
    if chain == "sol":
        raw = bytearray(base58.b58decode(signature))
        raw[10] ^= 0x01
        return base58.b58encode(bytes(raw))
    raw = bytearray(bytes.fromhex(signature[2:]))
    raw[10] ^= 0x01
    return "0x" + raw.hex()


def _verify(tmp_path: Path, chain: str, address: str, message: str, signature: str):
    return hdw(
        "verify",
        "--chain",
        chain,
        "--address",
        address,
        "--message",
        message,
        "--signature",
        signature,
        cwd=tmp_path,
        script=True,
    )


@pytest.mark.parametrize("chain", CHAINS)
def test_sign_verify_and_every_way_to_get_it_wrong(tmp_path: Path, chain: str) -> None:
    message = f"e2e {chain}: café ✓"
    signed = json.loads(
        ok(hdw("sign", "--chain", chain, "--message", message, "--json", cwd=tmp_path))
    )
    assert signed["address"] == ABOUT_ADDRESSES[chain]
    signature = signed["signature"]

    good = _verify(tmp_path, chain, signed["address"], message, signature)
    assert ok(good).strip() == "valid"

    other = json.loads(ok(hdw("addresses", "--json", "--mnemonic", _OTHER, cwd=tmp_path)))
    other_address = next(row["address"] for row in other if row["chain"] == chain)
    for address, text, sig in [
        (signed["address"], message + ".", signature),  # different message
        (other_address, message, signature),  # different signer
        (signed["address"], message, _tamper(chain, signature)),  # damaged signature
    ]:
        bad = _verify(tmp_path, chain, address, text, sig)
        assert bad.returncode == 1, f"{chain}: expected 'invalid'\n{bad.stdout}{bad.stderr}"
        assert bad.stdout.strip() == "invalid"
        assert "Traceback" not in bad.stderr


_OTHER = load_vector("bip39-english.json")["vectors"][1]["mnemonic"]


@pytest.mark.parametrize("chain", ["btc-segwit", "btc-p2sh"])
def test_an_uncompressed_header_cannot_belong_to_a_segwit_address(
    tmp_path: Path, chain: str
) -> None:
    """Header byte 27-30 means "uncompressed key"; SegWit has no such address."""
    signed = json.loads(ok(hdw("sign", "--chain", chain, "--message", "m", "--json", cwd=tmp_path)))
    raw = bytearray(base64.b64decode(signed["signature"]))
    raw[0] -= 4  # same r, s and recovery id, but claiming an uncompressed key
    result = _verify(tmp_path, chain, signed["address"], "m", base64.b64encode(raw).decode())
    assert result.returncode == 1, result.stderr
    assert result.stdout.strip() == "invalid"


# ------------------------------------------------------------- failure paths


FAILURES = {
    "empty --mnemonic": ["addresses", "--mnemonic", ""],
    "blank --mnemonic": ["addresses", "--mnemonic", "   "],
    "bad checksum": ["addresses", "--mnemonic", " ".join(["abandon"] * 12)],
    "eleven words": ["addresses", "--mnemonic", " ".join(MNEMONIC.split()[1:])],
    "not a BIP-39 word": ["addresses", "--mnemonic", MNEMONIC.replace("about", "aboot")],
    "missing phrase file": ["addresses", "--mnemonic-file", "no-such-file.txt"],
    "unknown chain": ["addresses", "--chain", "doge"],
    "ed25519 non-hardened": ["derive", "--chain", "sol", "--path", "m/44'/501'/0'/0"],
    "path not from m": ["derive", "--path", "44'/0'/0'"],
    "path with letters": ["derive", "--path", "m/44'/zero'"],
    "path index too big": ["derive", "--path", "m/2147483648"],
    "superscript digit": ["derive", "--path", "m/44'/0'/0'/0/\u00b2"],
    "Arabic-Indic digits": ["derive", "--path", "m/\u0664\u0664'/0'/0'/0/0"],
    "xpub on ed25519": ["xpub", "--chain", "sol"],
    "eth signature not hex": [
        "verify", "--chain", "eth", "--address", ABOUT_ADDRESSES["eth"],
        "--message", "m", "--signature", "0xzz",
    ],
    "eth signature too short": [
        "verify", "--chain", "eth", "--address", ABOUT_ADDRESSES["eth"],
        "--message", "m", "--signature", "0x" + "11" * 64,
    ],
    "btc signature not base64": [
        "verify", "--chain", "btc", "--address", ABOUT_ADDRESSES["btc"],
        "--message", "m", "--signature", "not base64!",
    ],
    "sol signature not base58": [
        "verify", "--chain", "sol", "--address", ABOUT_ADDRESSES["sol"],
        "--message", "m", "--signature", "0OIl",
    ],
    "sol address not a key": [
        "verify", "--chain", "sol", "--address", "1111",
        "--message", "m", "--signature", base58.b58encode(bytes(64)),
    ],
}  # fmt: skip


@pytest.mark.parametrize("argv", FAILURES.values(), ids=FAILURES.keys())
def test_bad_input_fails_cleanly(tmp_path: Path, argv: list[str]) -> None:
    result = hdw(*argv, cwd=tmp_path, script=True)
    assert result.returncode == 2, f"exit {result.returncode}\n{result.stdout}{result.stderr}"
    assert result.stdout == "", "nothing may reach stdout when the command failed"
    assert "Traceback" not in result.stderr
    assert result.stderr.strip().splitlines()[-1].startswith("hdw: ")


def test_an_empty_mnemonic_never_falls_back_to_the_public_phrase(tmp_path: Path) -> None:
    """``--mnemonic "$PHRASE"`` with an unset variable must not print a known address."""
    result = hdw("addresses", "--mnemonic", "", "--chain", "eth", cwd=tmp_path)
    assert result.returncode == 2
    assert ABOUT_ADDRESSES["eth"] not in result.stdout
    assert "empty" in result.stderr


def test_usage_errors_exit_two_without_a_traceback(tmp_path: Path) -> None:
    for argv in (["sign"], ["frobnicate"], ["addresses", "--mnemonic", "x", "--stdin"]):
        result = hdw(*argv, cwd=tmp_path)
        assert result.returncode == 2
        assert "usage: hdw" in result.stderr
        assert "Traceback" not in result.stderr


# ------------------------------------------------------- documented examples


def _python_blocks(markdown: Path) -> list[str]:
    return re.findall(
        r"^```python\n(.*?)^```", markdown.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL
    )


def test_adding_a_chain_doc_examples_work_as_written(tmp_path: Path) -> None:
    """Run docs/adding-a-chain.md in a fresh interpreter and check what it promises."""
    blocks = _python_blocks(REPO / "docs" / "adding-a-chain.md")
    assert len(blocks) == 4, "the doc's examples changed; update this test with them"
    check = textwrap.dedent(
        f"""
        from hdw import Wallet, bech32
        wallet = Wallet({MNEMONIC!r})
        osmo = wallet.derived("osmo").address
        cosmos = wallet.derived("cosmos").address
        assert osmo.startswith("osmo1"), osmo
        _, osmo_data = bech32.bech32_decode(osmo)
        _, cosmos_data = bech32.bech32_decode(cosmos)
        assert osmo_data == cosmos_data, "same 20 bytes, different prefix"
        print(wallet.derived("doge").address)
        print(wallet.derived("example").address)
        """
    )
    out = ok(python("\n".join(blocks) + check, cwd=tmp_path)).split()
    assert out[0] == "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC"  # quoted in the doc from bip_utils
    assert re.fullmatch(r"ex1[0-9a-f]{40}", out[1])


def test_readme_python_examples_run_in_a_fresh_interpreter(tmp_path: Path) -> None:
    blocks = _python_blocks(REPO / "README.md")
    assert blocks
    out = ok(python("\n".join(blocks), cwd=tmp_path))
    for chain, address in ABOUT_ADDRESSES.items():
        assert re.search(rf"^{re.escape(chain)}\s+\S+\s+{re.escape(address)}$", out, re.MULTILINE)


def test_the_walkthrough_example_runs_from_anywhere(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-I", str(REPO / "examples" / "walkthrough.py")],
        cwd=tmp_path,
        env=_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=120,
    )
    out = ok(result)
    for address in ABOUT_ADDRESSES.values():
        assert address in out
