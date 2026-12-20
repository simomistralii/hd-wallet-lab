"""The CLI in process, so the printing and the error paths are covered too.

`tests/test_cli.py` runs the console script as a subprocess, which is how a user
meets it. These tests call `main()` directly, which is how the branches inside
each command get exercised.
"""

from __future__ import annotations

import io
import json
import sys

import pytest

from hdw.cli import TEST_MNEMONIC, main


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_chains_text(capsys) -> None:
    code, out, _ = run(capsys, "chains")
    assert code == 0
    assert "chain" in out and "btc" in out and "secp256k1" in out
    assert "worked example" in out


def test_chains_json(capsys) -> None:
    code, out, _ = run(capsys, "chains", "--json")
    rows = json.loads(out)
    assert code == 0
    assert {row["name"] for row in rows} == {
        "btc",
        "btc-p2sh",
        "btc-segwit",
        "cosmos",
        "eth",
        "sol",
    }
    assert all("summary" in row for row in rows)


def test_mnemonic_text_and_json(capsys) -> None:
    code, out, err = run(capsys, "mnemonic")
    assert code == 0
    assert len(out.split()) == 12
    assert "unaudited" in err

    code, out, _ = run(capsys, "mnemonic", "--words", "24", "--json")
    data = json.loads(out)
    assert code == 0
    assert len(data["mnemonic"].split()) == 24
    assert data["warning"]


def test_addresses_text_table(capsys) -> None:
    code, out, _ = run(capsys, "addresses", "--mnemonic", TEST_MNEMONIC)
    assert code == 0
    assert "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA" in out
    assert "address" in out


def test_addresses_default_mnemonic_warns(capsys) -> None:
    code, _, err = run(capsys, "addresses")
    assert code == 0
    assert "public BIP-39 test mnemonic" in err


def test_addresses_from_a_file(capsys, tmp_path) -> None:
    path = tmp_path / "phrase.txt"
    path.write_text(TEST_MNEMONIC + "\n")
    code, out, _ = run(
        capsys, "addresses", "--mnemonic-file", str(path), "--chain", "eth", "--json"
    )
    assert code == 0
    assert json.loads(out)[0]["address"].startswith("0x9858")


def test_addresses_from_stdin(capsys, monkeypatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(TEST_MNEMONIC + "\n"))
    code, out, _ = run(capsys, "addresses", "--stdin", "--chain", "sol", "--json")
    assert code == 0
    assert json.loads(out)[0]["address"].startswith("HAgk14")


def test_derive_text_shows_every_key(capsys) -> None:
    code, out, _ = run(
        capsys,
        "derive",
        "--mnemonic",
        TEST_MNEMONIC,
        "--chain",
        "btc",
        "--path",
        "m/44'/0'/0'/0/0",
        "--private",
    )
    assert code == 0
    for label in ("chain", "path", "address", "public key", "xpub", "xprv", "private key"):
        assert label in out


def test_xpub_text(capsys) -> None:
    code, out, _ = run(capsys, "xpub", "--mnemonic", TEST_MNEMONIC, "--path", "m/44'/0'/0'")
    assert code == 0
    assert out.strip().startswith("xpub")


def test_xpub_json_reports_the_path(capsys) -> None:
    code, out, _ = run(
        capsys,
        "xpub",
        "--mnemonic",
        TEST_MNEMONIC,
        "--chain",
        "eth",
        "--path",
        "m/44'/60'/0'",
        "--json",
    )
    data = json.loads(out)
    assert code == 0
    assert data["path"] == "m/44'/60'/0'"
    assert data["xpub"].startswith("xpub")


def test_sign_text(capsys) -> None:
    code, out, _ = run(
        capsys, "sign", "--mnemonic", TEST_MNEMONIC, "--chain", "eth", "--message", "hi"
    )
    assert code == 0
    assert "signature" in out and "recovery" in out


def test_verify_text_and_json(capsys) -> None:
    _, out, _ = run(
        capsys, "sign", "--mnemonic", TEST_MNEMONIC, "--chain", "eth", "--message", "hi", "--json"
    )
    signed = json.loads(out)

    code, out, _ = run(
        capsys,
        "verify",
        "--chain",
        "eth",
        "--address",
        signed["address"],
        "--message",
        "hi",
        "--signature",
        signed["signature"],
    )
    assert (code, out.strip()) == (0, "valid")

    code, out, _ = run(
        capsys,
        "verify",
        "--chain",
        "eth",
        "--address",
        signed["address"],
        "--message",
        "hi",
        "--signature",
        signed["signature"],
        "--json",
    )
    assert code == 0
    assert json.loads(out)["valid"] is True


def test_selftest_text(capsys) -> None:
    code, out, _ = run(capsys, "selftest")
    assert code == 0
    assert out.count("ok  ") >= 10
    assert "checks passed" in out


def test_unknown_chain_exits_two(capsys) -> None:
    code, _, err = run(capsys, "addresses", "--mnemonic", TEST_MNEMONIC, "--chain", "doge")
    assert code == 2
    assert "unknown chain" in err


def test_missing_file_exits_two(capsys, tmp_path) -> None:
    code, _, err = run(capsys, "addresses", "--mnemonic-file", str(tmp_path / "nope.txt"))
    assert code == 2
    assert err.startswith("hdw:")


def test_bad_mnemonic_exits_two(capsys) -> None:
    code, _, err = run(capsys, "addresses", "--mnemonic", "abandon abandon abandon")
    assert code == 2
    assert "12, 15, 18, 21 or 24" in err


def test_derive_requires_a_path() -> None:
    with pytest.raises(SystemExit):
        main(["derive", "--chain", "btc"])
