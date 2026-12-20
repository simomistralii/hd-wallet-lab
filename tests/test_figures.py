"""The figures and numbers on the front page come from the code, and stay that way."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def _run(*argv: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *argv], cwd=cwd, capture_output=True, text=True, check=False, timeout=300
    )


def test_committed_figures_and_readme_numbers_match_the_code(tmp_path: Path) -> None:
    """Regenerates every SVG and the README's performance paragraph in memory."""
    result = _run(str(TOOLS / "figures.py"), "--check", cwd=tmp_path)
    assert result.returncode == 0, result.stderr


def test_the_benchmark_runs(tmp_path: Path) -> None:
    result = _run(str(TOOLS / "bench.py"), "--quick", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "words to all six addresses" in result.stdout


def test_bench_file_covers_every_operation_the_script_times() -> None:
    data = json.loads((ROOT / "docs" / "assets" / "bench.json").read_text(encoding="utf-8"))
    script = (TOOLS / "bench.py").read_text(encoding="utf-8")
    for row in data["results"]:
        assert row["median_us"] > 0
        assert f'"{row["operation"]}"' in script, row["operation"]


def test_the_library_is_under_two_thousand_lines() -> None:
    """The README says so; keep it true."""
    lines = sum(
        len(path.read_text(encoding="utf-8").splitlines()) for path in (ROOT / "hdw").glob("*.py")
    )
    assert lines < 2000, lines


def test_readme_images_exist() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in ("banner.svg", "derivation-tree.svg", "bench.svg"):
        assert f"docs/assets/{name}" in readme
        assert (ROOT / "docs" / "assets" / name).is_file()
