"""The shipped vectors must all pass, and the check must fail when one is broken."""

from __future__ import annotations

from hdw import selfcheck


def test_all_shipped_checks_pass() -> None:
    checks = selfcheck.run()
    failed = [check for check in checks if not check.passed]
    assert failed == [], failed
    assert len(checks) >= 10


def test_a_check_reports_failure(monkeypatch) -> None:
    original = selfcheck.bip39.entropy_to_mnemonic
    monkeypatch.setattr(
        selfcheck.bip39, "entropy_to_mnemonic", lambda entropy: "wrong words here " * 1
    )
    checks = selfcheck._bip39_checks()
    assert any(not check.passed for check in checks)
    monkeypatch.setattr(selfcheck.bip39, "entropy_to_mnemonic", original)
