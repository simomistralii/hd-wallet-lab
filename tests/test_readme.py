"""The README is documentation that runs.

Every ```console block is executed, and the ```python block's output is compared
with the table printed under it. A README that drifts from the code fails here
before it fails a reader.
"""

from __future__ import annotations

import contextlib
import io
import shlex
import subprocess
import sys
from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"
MANDATORY = "Educational. Unaudited. Never use real seeds or secrets with this tool."


def _text() -> str:
    return README.read_text(encoding="utf-8")


def _fenced(text: str) -> list[tuple[str, str]]:
    """Every fenced block in the file, as (language, body). Untagged blocks have ''."""
    blocks: list[tuple[str, str]] = []
    language: str | None = None
    body: list[str] = []
    for line in text.splitlines():
        if line.startswith("```"):
            if language is None:
                language = line[3:].strip()
                body = []
            else:
                blocks.append((language, "\n".join(body)))
                language = None
            continue
        if language is not None:
            body.append(line)
    return blocks


def _blocks(language: str) -> list[str]:
    return [body for lang, body in _fenced(_text()) if lang == language]


def test_the_mandatory_line_comes_first() -> None:
    assert _text().splitlines()[0] == MANDATORY


def _segments(block: str) -> list[tuple[str, list[str]]]:
    """Split a console block into (command, expected output lines) pairs."""
    lines = block.replace("\\\n", " ").splitlines()
    segments: list[tuple[str, list[str]]] = []
    for line in lines:
        if line.startswith("$ "):
            segments.append((line[2:].strip(), []))
        elif segments:
            segments[-1][1].append(line)
    return segments


def test_console_blocks_run_and_print_what_they_claim() -> None:
    segments = [pair for block in _blocks("console") for pair in _segments(block)]
    assert segments, "the README has no runnable examples"
    for command, expected in segments:
        argv = shlex.split(command)
        if argv[0] in ("pip", "pytest", "ruff", "mypy"):
            continue  # install and dev-tool commands, not part of the tool's behaviour
        if argv[0] == "hdw":
            argv = [sys.executable, "-m", "hdw", *argv[1:]]
        result = subprocess.run(argv, capture_output=True, text=True, check=False)
        assert result.returncode == 0, f"{command}\n{result.stderr}"
        want = [line for line in expected if line.strip()]
        if want:
            got = [line.rstrip() for line in result.stdout.splitlines() if line.strip()]
            assert got == [line.rstrip() for line in want], (
                f"{command}\nexpected:\n" + "\n".join(want) + "\ngot:\n" + "\n".join(got)
            )


def test_python_example_matches_the_printed_table() -> None:
    blocks = _blocks("python")
    assert blocks, "the README has no python example"
    expected = [body for body in _blocks("") if "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA" in body]
    assert len(expected) == 1, "expected one printed table under the python example"
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        exec(compile(blocks[0], "README.md", "exec"), {})  # noqa: S102 - our own README
    assert buffer.getvalue().strip() == expected[0].strip()


def test_every_other_python_block_runs() -> None:
    for block in _blocks("python")[1:]:
        exec(compile(block, "README.md", "exec"), {})  # noqa: S102 - our own README


def test_the_selftest_block_matches_reality() -> None:
    block = next(body for body in _blocks("console") if "hdw selftest" in body)
    expected = [line for line in block.splitlines() if line.startswith(("ok ", "FAIL"))]
    expected.append(next(line for line in block.splitlines() if "checks passed" in line))
    result = subprocess.run(
        [sys.executable, "-m", "hdw", "selftest"], capture_output=True, text=True, check=True
    )
    actual = [line for line in result.stdout.splitlines() if line.strip()]
    assert actual == expected
