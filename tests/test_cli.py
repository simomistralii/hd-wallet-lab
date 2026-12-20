"""The command line, run the way a user runs it: as a subprocess."""

from __future__ import annotations

import json
import subprocess
import sys

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)


def run(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "hdw", *args],
        capture_output=True,
        text=True,
        input=stdin,
        check=False,
    )


def test_addresses_json() -> None:
    result = run("addresses", "--mnemonic", MNEMONIC, "--json")
    assert result.returncode == 0, result.stderr
    rows = json.loads(result.stdout)
    chains = {row["chain"]: row["address"] for row in rows}
    assert chains["eth"] == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    assert chains["btc"] == "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
    assert len(rows) == 6


def test_addresses_can_be_limited_to_one_chain() -> None:
    result = run("addresses", "--mnemonic", MNEMONIC, "--chain", "sol", "--json")
    rows = json.loads(result.stdout)
    assert [row["chain"] for row in rows] == ["sol"]


def test_stdin_mnemonic() -> None:
    result = run("addresses", "--stdin", "--chain", "eth", "--json", stdin=MNEMONIC + "\n")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)[0]["address"] == "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"


def test_sign_then_verify() -> None:
    signed = run("sign", "--mnemonic", MNEMONIC, "--chain", "eth", "--message", "hi", "--json")
    assert signed.returncode == 0, signed.stderr
    data = json.loads(signed.stdout)
    verified = run(
        "verify",
        "--chain",
        "eth",
        "--address",
        data["address"],
        "--message",
        "hi",
        "--signature",
        data["signature"],
        "--json",
    )
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["valid"] is True


def test_verify_fails_with_exit_code_one() -> None:
    signed = run("sign", "--mnemonic", MNEMONIC, "--chain", "btc", "--message", "hi", "--json")
    data = json.loads(signed.stdout)
    verified = run(
        "verify",
        "--chain",
        "btc",
        "--address",
        data["address"],
        "--message",
        "hi there",
        "--signature",
        data["signature"],
    )
    assert verified.returncode == 1
    assert verified.stdout.strip() == "invalid"


def test_derive_shows_the_xpub_and_can_show_the_private_key() -> None:
    result = run(
        "derive",
        "--mnemonic",
        MNEMONIC,
        "--chain",
        "btc",
        "--path",
        "m/44'/0'/0'/0/0",
        "--private",
        "--json",
    )
    data = json.loads(result.stdout)
    assert data["xpub"].startswith("xpub")
    assert data["xprv"].startswith("xprv")
    assert len(data["private_key"]) == 64


def test_xpub_on_ed25519_explains_why_it_cannot() -> None:
    result = run("xpub", "--mnemonic", MNEMONIC, "--chain", "sol")
    assert result.returncode == 2
    assert "hardened" in result.stderr


def test_bad_mnemonic_is_rejected_with_exit_code_two() -> None:
    result = run("addresses", "--mnemonic", "not a real mnemonic at all")
    assert result.returncode == 2
    assert "hdw:" in result.stderr


def test_unknown_chain_is_rejected() -> None:
    result = run("addresses", "--mnemonic", MNEMONIC, "--chain", "doge")
    assert result.returncode == 2
    assert "unknown chain" in result.stderr


def test_selftest_exits_zero() -> None:
    result = run("selftest", "--json")
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["passed"] == summary["total"]


def test_chains_and_mnemonic() -> None:
    chains = run("chains", "--json")
    assert {row["name"] for row in json.loads(chains.stdout)} >= {"btc", "eth", "sol"}
    phrase = run("mnemonic", "--words", "24", "--json")
    assert len(json.loads(phrase.stdout)["mnemonic"].split()) == 24


def test_version() -> None:
    result = run("--version")
    assert result.stdout.startswith("hdw ")
