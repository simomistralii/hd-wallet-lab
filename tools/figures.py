"""Draw the README's figures from the code and from the benchmark file.

Nothing in these pictures is typed by hand. The banner and the derivation tree
call the library on the BIP-39 test phrase, so every fingerprint, path and
address in them is what ``hdw`` derives. The timing chart reads
``docs/assets/bench.json``, which ``tools/bench.py`` writes.

    python tools/figures.py           # rewrite docs/assets/*.svg
    python tools/figures.py --check   # exit 1 if a committed figure is stale

``tests/test_figures.py`` runs the check, so a change to the derivation code
that would change a picture fails until the picture is regenerated.
"""

from __future__ import annotations

import argparse
import itertools
import json
import math
import sys
from html import escape
from pathlib import Path

from hdw import Wallet, bip32, get_chain
from hdw.paths import HARDENED, parse_path

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "docs" / "assets"
MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)

# Dark chart surface and inks from the validated reference palette (dark mode).
SURFACE = "#191919"
INK = "#efefef"
INK_2 = "#9c9c9c"
GRID = "#3a3a3a"
BLUE = "#338ced"
ORANGE = "#e76624"
AQUA = "#00a888"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
SANS = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"


def _text(x: float, y: float, body: str, *, size: int = 14, fill: str = INK, **attrs: str) -> str:
    extra = "".join(f' {key.replace("_", "-")}="{value}"' for key, value in attrs.items())
    return (
        f'<text x="{x:g}" y="{y:g}" font-size="{size}" fill="{fill}"{extra}>{escape(body)}</text>'
    )


def _short(value: str, keep: int = 10) -> str:
    return value if len(value) <= 2 * keep + 1 else f"{value[:keep]}…{value[-keep:]}"


# ---------------------------------------------------------------------- banner


def banner() -> str:
    """Animated header: the phrase flows to a seed, two masters and six addresses."""
    wallet = Wallet(MNEMONIC)
    keys = wallet.addresses()
    width, height = 1200, 300
    out = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" '
            'aria-label="hd-wallet-lab: one BIP-39 phrase, two curves, six addresses">'
        ),
        "<title>hd-wallet-lab: one BIP-39 phrase, two curves, six addresses</title>",
        "<defs>",
        (
            '<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
            '<stop offset="0" stop-color="#0a0f1c"/><stop offset="1" stop-color="#121a2e"/>'
            "</linearGradient>"
        ),
        (
            '<linearGradient id="flow" x1="0" x2="1">'
            f'<stop offset="0" stop-color="{AQUA}"/><stop offset="1" stop-color="{BLUE}"/>'
            "</linearGradient>"
        ),
        (
            '<pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">'
            '<path d="M24 0H0V24" fill="none" stroke="#1d2840" stroke-width="1"/></pattern>'
        ),
        "</defs>",
        "<style>",
        "@keyframes dash{to{stroke-dashoffset:-48}}",
        "@keyframes pulse{0%,100%{opacity:.35}50%{opacity:1}}",
        "@keyframes cycle{0%{opacity:0}3%{opacity:1}14%{opacity:1}17%{opacity:0}100%{opacity:0}}",
        "@keyframes caret{0%,49%{opacity:1}50%,100%{opacity:0}}",
        ".wire{stroke-dasharray:6 18;animation:dash 1.6s linear infinite}",
        ".node{animation:pulse 3s ease-in-out infinite}",
        ".addr{opacity:0;animation:cycle 18s linear infinite}",
        ".addr.first{opacity:1}",
        ".caret{animation:caret 1s step-end infinite}",
        "@media (prefers-reduced-motion: reduce){",
        ".wire,.node,.caret,.addr{animation:none}}",
        "</style>",
        f'<rect width="{width}" height="{height}" rx="18" fill="url(#bg)"/>',
        f'<rect width="{width}" height="{height}" rx="18" fill="url(#grid)" opacity=".55"/>',
        f'<g font-family="{SANS}">',
        _text(48, 86, "hd-wallet-lab", size=54, font_weight="700"),
        _text(
            50,
            122,
            "One BIP-39 phrase. Two curves. Six addresses. Checked against the published test vectors.",
            size=18,
            fill="#a9b6d3",
        ),
        "</g>",
    ]
    # The pipeline: four stations joined by animated wires.
    stations = [
        ("phrase", "12 words · BIP-39", 120),
        ("seed", f"{wallet.seed_hex[:8]}… · PBKDF2", 400),
        ("masters", "secp256k1 + ed25519", 680),
        ("address", "", 960),
    ]
    y = 212
    for (_, _, x1), (_, _, x2) in itertools.pairwise(stations):
        out.append(
            f'<line class="wire" x1="{x1 + 64}" y1="{y}" x2="{x2 - 64}" y2="{y}" '
            'stroke="url(#flow)" stroke-width="3" stroke-linecap="round"/>'
        )
    out.append(f'<g font-family="{MONO}">')
    for index, (name, caption, x) in enumerate(stations[:3]):
        out.append(
            f'<rect class="node" style="animation-delay:{index * 0.5}s" x="{x - 64}" '
            f'y="{y - 26}" width="128" height="52" rx="12" fill="#0f1830" '
            f'stroke="{BLUE}" stroke-width="1.5"/>'
        )
        out.append(_text(x, y - 2, name, size=16, text_anchor="middle", font_weight="700"))
        out.append(_text(x, y + 16, caption, size=11, fill="#a9b6d3", text_anchor="middle"))
    # The last station cycles through the six real addresses.
    x = stations[3][2]
    out.append(
        f'<rect x="{x - 64}" y="{y - 26}" width="236" height="52" rx="12" fill="#0f1830" '
        f'stroke="{AQUA}" stroke-width="1.5"/>'
    )
    slot = 18 / len(keys)
    for index, key in enumerate(keys):
        cls = "addr first" if index == 0 else "addr"
        out.append(f'<g class="{cls}" style="animation-delay:{index * slot:g}s">')
        out.append(
            _text(x + 54, y - 2, key.chain, size=16, text_anchor="middle", font_weight="700")
        )
        out.append(
            _text(
                x + 54,
                y + 16,
                _short(key.address, 9),
                size=11,
                fill="#a9b6d3",
                text_anchor="middle",
            )
        )
        out.append("</g>")
    out.append(
        _text(48, 276, "$ hdw addresses", size=14, fill="#7f8db0")
        + f'<rect class="caret" x="178" y="264" width="8" height="15" fill="{AQUA}"/>'
    )
    out.append(
        _text(
            width - 48,
            276,
            "educational · unaudited · never use a real seed phrase",
            size=13,
            fill="#7f8db0",
            text_anchor="end",
        )
    )
    out += ["</g>", "</svg>"]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------- derivation tree


def derivation_tree() -> str:
    """Each chain's default path, node by node, with the real fingerprint at each step."""
    wallet = Wallet(MNEMONIC)
    keys = wallet.addresses()
    lane_h, top, left = 64, 96, 40
    col = 138
    width = left + 150 + col * 6 + 420
    height = top + lane_h * len(keys) + 56
    out = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" '
            'aria-label="Derivation paths of the six default addresses for the BIP-39 test phrase">'
        ),
        "<title>Derivation paths of the six default addresses for the BIP-39 test phrase</title>",
        f'<rect width="{width}" height="{height}" rx="14" fill="{SURFACE}"/>',
        f'<g font-family="{SANS}">',
        _text(left, 40, "From one seed to six addresses", size=20, font_weight="700"),
        _text(
            left,
            64,
            "Each box is a key in the tree, labelled with its 4-byte fingerprint "
            "(the first bytes of HASH160 of its public key). Solid: hardened step. Dashed: normal step.",
            size=12.5,
            fill=INK_2,
        ),
        "</g>",
        f'<g font-family="{MONO}">',
    ]
    for row, key in enumerate(keys):
        chain = get_chain(key.chain)
        cy = top + row * lane_h + lane_h / 2
        out.append(_text(left, cy + 5, key.chain, size=14, font_weight="700"))
        indexes = parse_path(key.path)
        if chain.curve == "secp256k1":
            node: object = wallet.secp256k1_master()
        else:
            node = wallet.ed25519_master()
        x = left + 150
        prints = [node.fingerprint.hex()]  # type: ignore[attr-defined]
        labels = ["m"]
        for index in indexes:
            node = node.child(index)  # type: ignore[attr-defined]
            prints.append(node.fingerprint.hex())  # type: ignore[attr-defined]
            labels.append(f"{index - HARDENED}'" if index >= HARDENED else str(index))
        colour = ORANGE if chain.curve == "ed25519" else BLUE
        for step, (label, fingerprint) in enumerate(zip(labels, prints)):
            bx = x + step * col
            if step:
                hardened = indexes[step - 1] >= HARDENED
                dash = "" if hardened else ' stroke-dasharray="5 5"'
                out.append(
                    f'<line x1="{bx - col + 104}" y1="{cy}" x2="{bx}" y2="{cy}" '
                    f'stroke="{INK_2}" stroke-width="2"{dash}/>'
                )
            out.append(
                f'<rect x="{bx}" y="{cy - 20}" width="104" height="40" rx="8" '
                f'fill="#222" stroke="{colour}" stroke-width="1.5"/>'
            )
            out.append(
                _text(bx + 52, cy - 3, label, size=13, text_anchor="middle", font_weight="700")
            )
            out.append(
                _text(bx + 52, cy + 13, fingerprint, size=11, fill=INK_2, text_anchor="middle")
            )
        end = x + (len(labels) - 1) * col + 104
        out.append(
            f'<line x1="{end}" y1="{cy}" x2="{end + 24}" y2="{cy}" stroke="{INK_2}" stroke-width="2"/>'
        )
        out.append(_text(end + 32, cy + 5, key.address, size=12.5))
    legend_y = height - 22
    out.append(
        f'<rect x="{left}" y="{legend_y - 11}" width="22" height="14" rx="3" fill="#222" '
        f'stroke="{BLUE}" stroke-width="1.5"/>'
    )
    out.append(_text(left + 30, legend_y, "secp256k1, BIP-32", size=12, fill=INK_2))
    out.append(
        f'<rect x="{left + 190}" y="{legend_y - 11}" width="22" height="14" rx="3" fill="#222" '
        f'stroke="{ORANGE}" stroke-width="1.5"/>'
    )
    out.append(
        _text(left + 220, legend_y, "ed25519, SLIP-0010 (hardened only)", size=12, fill=INK_2)
    )
    master = bip32.ExtendedKey.from_seed(wallet.seed)
    out.append(
        _text(
            width - 40,
            legend_y,
            f"phrase: abandon ×11 about · master fingerprint {master.fingerprint.hex()}",
            size=12,
            fill=INK_2,
            text_anchor="end",
        )
    )
    out += ["</g>", "</svg>"]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ bench chart


def _format_us(value: float) -> str:
    if value >= 1000:
        return f"{value / 1000:.2f} ms"
    if value >= 100:
        return f"{value:.0f} µs"
    return f"{value:.1f} µs"


def bench_chart(data: dict) -> str:
    """Horizontal bars on a log scale: microseconds per call, one bar per step."""
    rows = data["results"]
    bar_h, gap, top, label_w = 18, 8, 92, 330
    plot_w = 560
    width = label_w + plot_w + 120
    groups = []
    for row in rows:
        if not groups or groups[-1] != row["group"]:
            groups.append(row["group"])
    height = top + len(rows) * (bar_h + gap) + len(groups) * 22 + 84
    lo, hi = 0, 4  # 1 µs to 10 ms, log10
    peak = max(row["median_us"] for row in rows)
    while 10**hi < peak:
        hi += 1

    def xpos(value: float) -> float:
        clamped = max(value, 10**lo)
        return label_w + (math.log10(clamped) - lo) / (hi - lo) * plot_w

    out = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" '
            'aria-label="Median time per operation, log scale, from tools/bench.py">'
        ),
        "<title>Median time per operation, log scale, from tools/bench.py</title>",
        f'<rect width="{width}" height="{height}" rx="14" fill="{SURFACE}"/>',
        f'<g font-family="{SANS}">',
        _text(24, 38, "Where the time goes, from phrase to address", size=20, font_weight="700"),
        _text(
            24,
            62,
            f"Median per call, log scale · Python {data['python']} on {data['processor']} · "
            f"{data['date']}",
            size=12.5,
            fill=INK_2,
        ),
    ]
    axis_bottom = height - 68
    for power in range(lo, hi + 1):
        gx = xpos(10**power)
        out.append(
            f'<line x1="{gx:.1f}" y1="{top - 8}" x2="{gx:.1f}" y2="{axis_bottom}" '
            f'stroke="{GRID}" stroke-width="1"/>'
        )
        out.append(
            _text(
                gx,
                axis_bottom + 18,
                _format_us(10**power).replace(".00", "").replace(".0", ""),
                size=12,
                fill=INK_2,
                text_anchor="middle",
            )
        )
    y = top
    current = None
    for row in rows:
        if row["group"] != current:
            current = row["group"]
            out.append(
                _text(
                    24,
                    y + 12,
                    current.upper(),
                    size=11,
                    fill=INK_2,
                    font_weight="700",
                    letter_spacing="1",
                )
            )
            y += 22
        value = row["median_us"]
        accent = "PBKDF2" in row["operation"] or row["group"] == "End to end"
        colour = ORANGE if accent else BLUE
        out.append(_text(label_w - 14, y + 13.5, row["operation"], size=13, text_anchor="end"))
        x0, x1 = label_w, xpos(value)
        out.append(
            f'<path d="M{x0} {y}H{x1 - 4:.1f}a4 4 0 0 1 4 4v{bar_h - 8}a4 4 0 0 1 -4 4H{x0}Z" '
            f'fill="{colour}"/>'
        )
        out.append(_text(x1 + 8, y + 13.5, _format_us(value), size=12, fill=INK))
        y += bar_h + gap
    out.append(
        _text(
            24,
            height - 14,
            "Orange: the deliberate cost (PBKDF2 key stretching) and the whole pipeline. "
            "Regenerate with tools/bench.py, then tools/figures.py.",
            size=12,
            fill=INK_2,
        )
    )
    out += ["</g>", "</svg>"]
    return "\n".join(out) + "\n"


# ------------------------------------------------------------- README numbers

README = ROOT / "README.md"
BENCH_START, BENCH_END = "<!-- bench:start -->", "<!-- bench:end -->"


def readme_bench(data: dict) -> str:
    """The README's performance paragraph, written from bench.json, never by hand."""
    us = {row["operation"]: row["median_us"] for row in data["results"]}
    total = us["words to all six addresses"]
    stretch = us["words to seed (PBKDF2, 2048 rounds)"]
    verify = [row["median_us"] for row in data["results"] if row["group"] == "Verify"]
    secp_path = us["full path m/44'/0'/0'/0/0"]
    ed_path = us["ed25519 path m/44'/501'/0'/0'"]
    return "\n".join(
        [
            BENCH_START,
            (
                f"From twelve words to all six addresses takes **{_format_us(total)}**, and "
                f"**{_format_us(stretch)}** of that ({stretch / total:.0%}) is PBKDF2 running its "
                "2048 rounds. That cost is on purpose: BIP-39 stretches the phrase so that every "
                "guess at a phrase or passphrase pays it too. Walking a chain's whole default path takes "
                f"{_format_us(secp_path)} on secp256k1 and "
                f"{_format_us(ed_path)} on ed25519, and checking a "
                f"signature takes {_format_us(min(verify))} to {_format_us(max(verify))}."
            ),
            "",
            (
                f"Measured by `tools/bench.py` (median of {data['repeats']} runs) with Python "
                f"{data['python']} on {data['processor']}, {data['platform']}, on {data['date']}. "
                "Your numbers will differ; the proportions are the lesson."
            ),
            BENCH_END,
        ]
    )


def _readme_with_bench(data: dict) -> str:
    text = README.read_text(encoding="utf-8")
    start, end = text.index(BENCH_START), text.index(BENCH_END) + len(BENCH_END)
    return text[:start] + readme_bench(data) + text[end:]


# ------------------------------------------------------------------------ main


def figures() -> dict[str, str]:
    data = json.loads((ASSETS / "bench.json").read_text(encoding="utf-8"))
    return {
        "banner.svg": banner(),
        "derivation-tree.svg": derivation_tree(),
        "bench.svg": bench_chart(data),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Draw the README figures.")
    parser.add_argument("--check", action="store_true", help="fail if a figure is out of date")
    args = parser.parse_args(argv)
    stale = []
    readme = _readme_with_bench(json.loads((ASSETS / "bench.json").read_text(encoding="utf-8")))
    if args.check:
        if README.read_text(encoding="utf-8") != readme:
            stale.append("README.md (performance paragraph)")
    else:
        README.write_text(readme, encoding="utf-8")
    for name, body in figures().items():
        path = ASSETS / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != body:
                stale.append(name)
        else:
            path.write_text(body, encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
    if stale:
        print(
            "out of date: " + ", ".join(stale) + " (run python tools/figures.py)", file=sys.stderr
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
