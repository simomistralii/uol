"""Draw the README's figures, and its demo block, by running the indexer.

Nothing in these pictures is typed by hand. Each one runs indexer-lab against
the deterministic fake nodes in ``tools/fakechain.py``, ``tools/fakeutxo.py``
and ``tools/fakesol.py`` (in process, into a
throwaway SQLite file) and draws what the indexer did:

* ``banner.svg``  four nodes, two of them lying, and the index that came out;
* ``lies.svg``    each way a node can lie, what caught it, and whether the
                  index still came out identical to an honest node's;
* ``reorg.svg``   a chain reorganising under the index: what was rolled back;
* ``history.svg`` one address's history, as the query API returns it;
* ``families.svg`` one run per chain family (EVM, Bitcoin, Litecoin, Dogecoin,
                  Solana), each with a lying node: what was checked, what
                  caught the liar, and whether the index matched an honest run.

The README's demo block (between the ``demo`` markers) is the text output of
the banner scenario.

    python tools/figures.py           # rewrite docs/assets/*.svg and the README block
    python tools/figures.py --check   # exit 1 if anything committed is stale

``tests/test_figures.py`` runs the check, so a change to the code that would
change a picture fails CI until the picture is regenerated.
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
import tempfile
from html import escape
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import fakechain  # noqa: E402
import fakesol  # noqa: E402
import fakeutxo  # noqa: E402
from fakechain import FakeEvmNode  # noqa: E402
from rpcmesh import Mesh  # noqa: E402

from indexerlab import __version__  # noqa: E402
from indexerlab.indexer import Indexer, Settings  # noqa: E402
from indexerlab.store import Store  # noqa: E402

ASSETS = ROOT / "docs" / "assets"
README = ROOT / "README.md"

BG_0, BG_1 = "#060a14", "#0e1730"
GRID = "#15213b"
INK, INK_2, INK_3 = "#eef2ff", "#97a3c2", "#5d6a8c"
CYAN, VIOLET, GREEN, RED, AMBER = "#22d3ee", "#a78bfa", "#34d399", "#fb7185", "#fbbf24"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
SANS = "-apple-system, 'Segoe UI', Inter, Helvetica, Arial, sans-serif"
KIND_COLOR = {
    "native": CYAN,
    "internal": VIOLET,
    "erc20": GREEN,
    "erc721": AMBER,
    "erc1155": "#f472b6",
    "withdrawal": "#60a5fa",
    "transaction": INK_2,
    "reward": AMBER,
}
NAMES = {fakechain.account(p): p for p in fakechain.PEOPLE}
NAMES.update(
    {
        fakechain.TOKEN: "token",
        fakechain.NFT: "nft",
        fakechain.MULTI: "multi",
        fakechain.ROUTER: "router",
        "0x" + "00" * 20: "0x0 (mint)",
    }
)

CHAIN = fakechain.cached_chain(40)
logging.disable(logging.WARNING)  # the rejections are drawn, not logged


def short(text: str) -> str:
    """Block hashes cut to their first bytes, so a reason fits on a line."""
    text = re.sub(r"0x([0-9a-f]{6})[0-9a-f]{58}", r"0x\1…", text)
    return re.sub(r"\b([0-9a-f]{6})[0-9a-f]{58}\b", r"\1…", text)


def _dump(store: Store) -> list[Any]:
    return [list(r) for r in store.db.execute("SELECT * FROM transfers ORDER BY block_number, seq")]


def run(nodes: list[FakeEvmNode], **settings: Any) -> tuple[Store, Any, tempfile.TemporaryDirectory[str]]:
    folder = tempfile.TemporaryDirectory()
    store = Store(Path(folder.name) / "index.sqlite")
    report = Indexer(Mesh("anvil", nodes, strategy="priority"), store, Settings(**settings)).sync()
    return store, report, folder


# ------------------------------------------------------------------- scenarios
BANNER_NODES = [
    ("liar", "receipt-log", "rewrites a token amount"),
    ("forger", None, "serves a forged branch"),
    ("alpha", None, "honest, callTracer"),
    ("beta", None, "honest, trace_block only"),
]


def banner_scenario() -> dict[str, Any]:
    nodes = [
        FakeEvmNode(CHAIN, "liar", lie="receipt-log"),
        FakeEvmNode(CHAIN.fork(12, "forged"), "forger"),
        FakeEvmNode(CHAIN, "alpha"),
        FakeEvmNode(CHAIN, "beta", traces="parity", block_receipts=False),
    ]
    store, report, folder = run(nodes, batch_size=10)
    data = {
        "report": report.as_dict(),
        "coverage": store.coverage(),
        "history": store.history(fakechain.account("dave"), limit=8),
    }
    folder.cleanup()
    return data


def demo_text() -> str:
    data = banner_scenario()
    report, cov = data["report"], data["coverage"]
    lines = [
        "$ indexer-lab sync -c indexer.json      # 4 nodes: 2 honest, 1 liar, 1 forger",
        f"indexed blocks {report['from']}..{report['to']} ({report['blocks']} blocks), {report['stopped']}",
    ]
    for item in report["rejected"]:
        lines.append(f"rejected {item['node']}: {short(item['reason'])}")
    lines += [
        "",
        "$ indexer-lab coverage -c indexer.json",
        f"transactions {cov['transactions']}, transfers " + ", ".join(f"{k} {v}" for k, v in cov["transfers"].items()),
    ]
    for name in ("checks", "traces", "anchored"):
        for r in cov[name]:
            lines.append(f"{name:<9} blocks {r['from']}..{r['to']}: {r['value']}")
    return "\n".join(lines)


LIE_ROWS = [
    ("tx-value", "a transaction's value", {}),
    ("sender", "a transaction's sender", {}),
    ("receipt-log", "a token transfer's amount", {}),
    ("header", "a header field", {}),
    ("forged", "a whole branch, hashes valid", {}),
    ("trace", "an internal transfer", {"trace_quorum": True}),
]


def lies_scenario() -> list[dict[str, Any]]:
    honest, _, folder = run([FakeEvmNode(CHAIN, "h")])
    reference = _dump(honest)
    folder.cleanup()
    rows = []
    for lie, what, settings in LIE_ROWS:
        liar = FakeEvmNode(CHAIN.fork(12, "forged"), "liar") if lie == "forged" else FakeEvmNode(CHAIN, "liar", lie=lie)
        store, report, folder = run([liar, FakeEvmNode(CHAIN, "b"), FakeEvmNode(CHAIN, "c")], batch_size=10, **settings)
        reason = next((r["reason"] for r in report.rejected if r["node"] == "fake-liar"), "")
        caught = "trace quorum: 2 of 3 tracing nodes disagree with it" if lie == "trace" else short(reason)
        rows.append(
            {
                "lie": lie,
                "what": what,
                "caught": caught,
                "identical": _dump(store) == reference,
                "rejected": bool(reason) or lie == "trace",
            }
        )
        folder.cleanup()
    return rows


def reorg_scenario() -> dict[str, Any]:
    nodes = [FakeEvmNode(CHAIN, n, head=30) for n in "abc"]
    folder = tempfile.TemporaryDirectory()
    store = Store(Path(folder.name) / "i.sqlite")
    indexer = Indexer(Mesh("anvil", nodes), store, Settings(batch_size=8))
    indexer.sync()
    before = {n: store.block_hash(n) for n in range(20, 31)}
    fork = CHAIN.fork(25, "reorg")
    for node in nodes:
        node.switch(fork, head=35)
    report = indexer.sync()
    after = {n: store.block_hash(n) for n in range(20, 36)}
    folder.cleanup()
    return {"before": before, "after": after, "reorg": report.reorgs[0], "end": report.end}


# ------------------------------------------------------------------- drawing
def _text(x: float, y: float, body: str, *, size: float = 14, fill: str = INK, **attrs: str) -> str:
    extra = "".join(f' {key.replace("_", "-")}="{value}"' for key, value in attrs.items())
    return f'<text x="{x:g}" y="{y:g}" font-size="{size:g}" fill="{fill}"{extra}>{escape(body)}</text>'


def _open(width: int, height: int, label: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{escape(label)}">',
        f"<title>{escape(label)}</title>",
        "<defs>",
        f'<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{BG_0}"/>'
        f'<stop offset="1" stop-color="{BG_1}"/></linearGradient>',
        f'<pattern id="grid" width="26" height="26" patternUnits="userSpaceOnUse"><path d="M26 0H0V26" fill="none" '
        f'stroke="{GRID}" stroke-width="1"/></pattern>',
        f'<linearGradient id="beam" x1="0" x2="1"><stop offset="0" stop-color="{CYAN}"/>'
        f'<stop offset="1" stop-color="{VIOLET}"/></linearGradient>',
        '<filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="4" result="b"/>'
        '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>',
        "</defs>",
        "<style>",
        "@keyframes dash{to{stroke-dashoffset:-56}}",
        "@keyframes pulse{0%,100%{opacity:.35}50%{opacity:1}}",
        "@keyframes rise{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}",
        "@keyframes blink{0%,100%{opacity:1}50%{opacity:.25}}",
        "@keyframes fade{0%,30%{opacity:1}60%,100%{opacity:.18}}",
        ".wire{stroke-dasharray:8 20;animation:dash 1.8s linear infinite}",
        ".pulse{animation:pulse 2.6s ease-in-out infinite}",
        ".rise{opacity:0;animation:rise .6s ease-out forwards}",
        ".blink{animation:blink 1.4s steps(2) infinite}",
        ".fade{animation:fade 4s ease-in-out infinite alternate}",
        "@media (prefers-reduced-motion: reduce){.wire,.pulse,.blink,.fade{animation:none}"
        ".rise{animation:none;opacity:1}}",
        "</style>",
        f'<rect width="{width}" height="{height}" rx="18" fill="url(#bg)"/>',
        f'<rect width="{width}" height="{height}" rx="18" fill="url(#grid)" opacity=".55"/>',
    ]


def _label(x: float, y: float, body: str, fill: str = INK_3) -> str:
    return _text(x, y, body, size=10.5, fill=fill, font_family=MONO, letter_spacing="2")


def _amount(entry: dict[str, Any]) -> str:
    value = int(entry.get("value") or 0)
    kind = entry.get("kind") or entry.get("entry")
    if kind in ("native", "internal", "withdrawal", "transaction"):
        number = f"{value / 10**18:.6f}".rstrip("0").rstrip(".")
        return f"{number}{'' if value % 10**12 == 0 else '…'} ETH"
    if kind == "erc721":
        return f"#{entry['token_id']}"
    if kind == "erc1155":
        return f"{value} × id {entry['token_id']}"
    return f"{value / 10**6:g} TOKEN"


def banner() -> str:
    data = banner_scenario()
    report, cov = data["report"], data["coverage"]
    rejected = {r["node"].removeprefix("fake-"): r["reason"] for r in report["rejected"]}
    width, height = 1200, 400
    label = "indexer-lab: blocks from your own nodes, checked against their hashes, into a local index"
    out = _open(width, height, label)
    out += [
        f'<g font-family="{SANS}">',
        _text(48, 76, "indexer-lab", size=52, font_weight="800", letter_spacing="-1"),
        _text(
            50,
            106,
            "Address history from nodes you run: EVM, Bitcoin, Litecoin, Dogecoin, Solana. Checked before stored.",
            size=17,
            fill=INK_2,
        ),
        _text(width - 48, 76, f"v{__version__}", size=15, fill=INK_3, text_anchor="end", font_family=MONO),
        "</g>",
        _label(48, 146, "YOUR NODES · VERDICT FROM THE SYNC"),
    ]
    for i, (name, _, behaviour) in enumerate(BANNER_NODES):
        y = 160 + i * 52
        bad = name in rejected
        color = RED if bad else GREEN
        verdict = ("rejected: " + short(rejected[name]).split(": ", 1)[-1]) if bad else "used"
        delay = f"{i * 0.3:.1f}s"
        out += [
            f'<g class="rise" style="animation-delay:{delay}">',
            f'<rect x="48" y="{y}" width="330" height="42" rx="12" fill="#0b1328" stroke="{color}" stroke-opacity=".6"/>',
            f'<circle cx="64" cy="{y + 14}" r="4" fill="{color}" class="pulse"/>',
            _text(76, y + 18, name, size=13, font_family=MONO, font_weight="600"),
            _text(150, y + 18, behaviour, size=11.5, fill=INK_2, font_family=SANS),
            _text(64, y + 34, verdict[:52], size=10.5, fill=color, font_family=MONO),
            "</g>",
        ]
        if bad:
            out.append(_text(392, y + 26, "×", size=16, fill=RED, font_family=MONO, **{"class": "blink"}))
        else:
            out.append(
                f'<path d="M378 {y + 21} C 420 {y + 21}, 430 262, 470 262" fill="none" stroke="{GREEN}" '
                'stroke-opacity=".75" stroke-width="1.5" class="wire"/>'
            )
    gx, gy, gw, gh = 470, 160, 330, 200
    checks = [
        ("header", "hashes to the block hash"),
        ("txs", "hash to their hashes, root matches"),
        ("senders", "recovered from each signature"),
        ("receipts", "match receiptsRoot"),
        ("traces", "fit their transactions"),
        ("anchor", "majority agrees on the tip"),
    ]
    out += [
        f'<rect x="{gx}" y="{gy}" width="{gw}" height="{gh}" rx="16" fill="#0a1124" stroke="url(#beam)" '
        'stroke-width="1.6" filter="url(#glow)"/>',
        _label(gx + 20, gy + 30, "BEFORE ANYTHING IS STORED", CYAN),
    ]
    for i, (name, detail) in enumerate(checks):
        y = gy + 58 + i * 23
        out += [
            _text(gx + 20, y, name, size=13, fill=VIOLET, font_family=MONO, font_weight="600"),
            _text(gx + 100, y, detail, size=12, fill=INK_2, font_family=SANS),
        ]
    ox = 860
    out += [
        f'<path d="M{gx + gw} 262 L {ox} 262" fill="none" stroke="url(#beam)" stroke-width="2" class="wire"/>',
        _label(ox, 146, "THE INDEX · SQLITE"),
        f'<rect x="{ox}" y="160" width="292" height="200" rx="12" fill="#0b1328" stroke="{GREEN}" stroke-opacity=".6"/>',
        _text(
            ox + 20,
            190,
            f"blocks {cov['first_block']}–{cov['last_block']}  ·  {cov['transactions']} txs",
            size=14,
            font_weight="600",
            font_family=SANS,
        ),
    ]
    for i, (kind, count) in enumerate(sorted(cov["transfers"].items(), key=lambda kv: -kv[1])):
        y = 218 + i * 22
        out += [
            f'<rect x="{ox + 20}" y="{y - 10}" width="8" height="8" rx="2" fill="{KIND_COLOR[kind]}"/>',
            _text(ox + 36, y - 2, kind, size=12, fill=INK_2, font_family=MONO),
            _text(ox + 270, y - 2, str(count), size=12, fill=INK, font_family=MONO, text_anchor="end"),
        ]
    out += [
        _text(
            48,
            388,
            "Drawn by tools/figures.py from a real run against the fake nodes in tools/fakechain.py.",
            size=11,
            fill=INK_3,
            font_family=SANS,
        ),
        "</svg>",
    ]
    return "\n".join(out) + "\n"


def lies() -> str:
    rows = lies_scenario()
    width, height = 1200, 110 + 46 * len(rows)
    out = _open(width, height, "Each way a node can lie, what caught it, and the index that came out")
    out += [
        _label(48, 46, "A NODE LIES ABOUT …"),
        _label(400, 46, "CAUGHT BY"),
        _label(900, 46, "INDEX = HONEST NODE'S?"),
    ]
    for i, row in enumerate(rows):
        y = 70 + i * 46
        ok = row["identical"]
        out += [
            f'<g class="rise" style="animation-delay:{i * 0.25:.2f}s">',
            f'<rect x="40" y="{y}" width="1120" height="38" rx="10" fill="#0b1328" stroke="{GREEN if ok else RED}" '
            'stroke-opacity=".45"/>',
            _text(60, y + 24, row["what"], size=14, font_family=SANS, font_weight="600"),
            _text(400, y + 24, row["caught"][:66], size=12, fill=AMBER, font_family=MONO),
            _text(
                900,
                y + 24,
                "yes, liar quarantined" if ok else "NO",
                size=13,
                fill=GREEN if ok else RED,
                font_family=MONO,
                font_weight="600",
            ),
            "</g>",
        ]
    out += [
        _text(
            48,
            height - 18,
            "Traces are committed by no hash: the last row needs trace_quorum and two honest "
            "tracing nodes. Drawn from a real run.",
            size=11,
            fill=INK_3,
            font_family=SANS,
        ),
        "</svg>",
    ]
    return "\n".join(out) + "\n"


def reorg() -> str:
    data = reorg_scenario()
    r = data["reorg"]
    width, height = 1200, 300
    out = _open(
        width, height, f"A reorg: blocks {r['removed'][0]} to {r['removed'][1]} rolled back to block {r['ancestor']}"
    )
    out += [
        _label(48, 46, f"STORED, THEN REORGANISED FROM BLOCK {r['removed'][0]}"),
        _text(
            1152,
            46,
            f"ancestor {r['ancestor']} · {r['depth']} blocks removed · {r['agreed_by']} nodes agreed",
            size=12,
            fill=INK_2,
            font_family=MONO,
            text_anchor="end",
        ),
    ]
    x0, size = 48, 60
    for n in range(20, data["end"] + 1):
        x = x0 + (n - 20) * 68
        if n in data["before"] and n <= r["ancestor"]:
            out.append(f'<rect x="{x}" y="120" width="{size}" height="{size}" rx="10" fill="#0b1328" stroke="{CYAN}"/>')
            out.append(_text(x + size / 2, 147, str(n), size=13, font_family=MONO, text_anchor="middle"))
            out.append(
                _text(
                    x + size / 2,
                    166,
                    data["before"][n][2:8],
                    size=9.5,
                    fill=INK_3,
                    font_family=MONO,
                    text_anchor="middle",
                )
            )
            continue
        if n in data["before"]:
            out.append(
                f'<g class="fade"><rect x="{x}" y="70" width="{size}" height="{size - 14}" rx="10" fill="#1b0f1a" '
                f'stroke="{RED}" stroke-dasharray="4 3"/>'
            )
            out.append(_text(x + size / 2, 92, str(n), size=12, fill=RED, font_family=MONO, text_anchor="middle"))
            out.append(
                _text(
                    x + size / 2,
                    108,
                    data["before"][n][2:8],
                    size=9.5,
                    fill=RED,
                    font_family=MONO,
                    text_anchor="middle",
                )
                + "</g>"
            )
        out.append(
            f'<rect x="{x}" y="170" width="{size}" height="{size}" rx="10" fill="#0b1f1a" stroke="{GREEN}" '
            f'class="rise" style="animation-delay:{(n - 25) * 0.15 + 1:.2f}s"/>'
        )
        out.append(_text(x + size / 2, 197, str(n), size=13, fill=GREEN, font_family=MONO, text_anchor="middle"))
        out.append(
            _text(
                x + size / 2, 216, data["after"][n][2:8], size=9.5, fill=INK_3, font_family=MONO, text_anchor="middle"
            )
        )
    out += [
        _text(
            48,
            262,
            "Red: the stored branch, deleted with every row it produced, and kept in the reorgs table. "
            "Green: the branch the nodes agree on now.",
            size=12,
            fill=INK_2,
            font_family=SANS,
        ),
        _text(
            48, 284, "Drawn from a real run; the hashes are the fake chain's.", size=11, fill=INK_3, font_family=SANS
        ),
        "</svg>",
    ]
    return "\n".join(out) + "\n"


def history() -> str:
    entries = banner_scenario()["history"]
    dave = fakechain.account("dave")
    width, height = 1200, 100 + 40 * len(entries)
    out = _open(width, height, "One address's history from the index, newest first")
    out += [
        _label(48, 46, "GET /v1/address/<dave>/history?limit=8"),
        _text(1152, 46, dave, size=11, fill=INK_3, font_family=MONO, text_anchor="end"),
    ]
    for i, e in enumerate(entries):
        y = 64 + i * 40
        kind = e.get("kind") or "transaction"
        color = KIND_COLOR.get(kind, INK_2)
        if e["entry"] == "transaction":
            other = e.get("recipient") if e["sender"] == dave else e["sender"]
            direction = "sent tx to" if e["sender"] == dave else "tx from"
        else:
            out_going = e.get("sender") == dave
            other = e.get("recipient") if out_going else e.get("sender")
            direction = "to" if out_going else "from"
        out += [
            f'<g class="rise" style="animation-delay:{i * 0.12:.2f}s">',
            f'<rect x="40" y="{y}" width="1120" height="32" rx="8" fill="#0b1328" stroke="{color}" stroke-opacity=".35"/>',
            _text(60, y + 21, f"block {e['block_number']}", size=12, fill=INK_3, font_family=MONO),
            f'<rect x="170" y="{y + 9}" width="96" height="16" rx="8" fill="{color}" fill-opacity=".15"/>',
            _text(218, y + 21, kind, size=11, fill=color, font_family=MONO, text_anchor="middle"),
            _text(290, y + 21, f"{direction} {NAMES.get(str(other), str(other)[:10])}", size=13, font_family=SANS),
            _text(700, y + 21, _amount(e), size=13, fill=INK, font_family=MONO),
            _text(
                1140,
                y + 21,
                (e.get("tx_hash") or e.get("hash") or "")[:14] + "…",
                size=11,
                fill=INK_3,
                font_family=MONO,
                text_anchor="end",
            ),
            "</g>",
        ]
    out += [
        _text(
            48,
            height - 14,
            "Names stand in for the fake chain's addresses; the API returns addresses.",
            size=11,
            fill=INK_3,
            font_family=SANS,
        ),
        "</svg>",
    ]
    return "\n".join(out) + "\n"


FAMILY_TABLES = {
    "evm": ("transactions", "transfers"),
    "bitcoin": ("utxo_txs", "utxo_outputs", "utxo_spends"),
    "solana": ("sol_txs", "sol_changes"),
}


def _family_dump(store: Store) -> list[Any]:
    out: list[Any] = [
        tuple(r) for r in store.db.execute("SELECT number, hash, parent_hash FROM blocks ORDER BY number")
    ]
    for table in FAMILY_TABLES[store.family]:
        out += [tuple(r) for r in store.db.execute(f"SELECT * FROM {table} ORDER BY block_number, seq")]
    return out


def families_scenario() -> list[dict[str, Any]]:
    """Each family: an honest run, then a run with a liar first in line; was it caught, is the index the same?"""
    rows = []
    for title, key, make, lie, settings in FAMILY_ROWS:
        folder = tempfile.TemporaryDirectory()
        honest = Store(Path(folder.name) / "honest.sqlite")
        Indexer(Mesh(key, [make("a", None), make("b", None)], strategy="priority"), honest, Settings(**settings)).sync()
        store = Store(Path(folder.name) / "liar.sqlite")
        nodes = [make("liar", lie), make("b", None), make("c", None)]
        report = Indexer(Mesh(key, nodes, strategy="priority"), store, Settings(**settings)).sync()
        coverage = store.coverage()
        reason = next((r["reason"] for r in report.rejected if r["node"] == "fake-liar"), "not caught")
        rows.append(
            {
                "title": title,
                "lie": lie,
                "checks": coverage["checks"][0]["value"],
                "caught": short(reason),
                "blocks": coverage["blocks"],
                "transactions": coverage["transactions"],
                "identical": _family_dump(store) == _family_dump(honest),
                "quorum": bool(settings.get("content_quorum")),
            }
        )
        folder.cleanup()
    return rows


def _utxo(key: str, length: int) -> Any:
    chain = fakeutxo.cached_chain(key, length)
    return lambda name, lie: fakeutxo.FakeCoreNode(chain, name, lie=lie, dogecoin_style=key == "dogecoin")


SOL = fakesol.cached_chain(24)
FAMILY_ROWS: list[tuple[str, str, Any, str, dict[str, Any]]] = [
    ("EVM", "anvil", lambda name, lie: FakeEvmNode(CHAIN, name, lie=lie), "tx-value", {"batch_size": 8}),
    ("Bitcoin", "bitcoin-regtest", _utxo("bitcoin-regtest", 24), "output-value", {"batch_size": 8}),
    ("Litecoin", "litecoin", _utxo("litecoin", 24), "pow", {"batch_size": 8, "start_block": 1}),
    ("Dogecoin", "dogecoin", _utxo("dogecoin", 24), "drop-tx", {"batch_size": 8, "start_block": 1}),
    (
        "Solana",
        "solana-devnet",
        lambda name, lie: fakesol.FakeSolNode(SOL, name, lie=lie),
        "signature",
        {"batch_size": 8},
    ),
    (
        "Solana",
        "solana-devnet",
        lambda name, lie: fakesol.FakeSolNode(SOL, name, lie=lie),
        "meta",
        {"batch_size": 8, "content_quorum": True},
    ),
]
LIE_WORDS = {
    "tx-value": "a transaction's value",
    "output-value": "an output's amount",
    "pow": "a header without the work",
    "drop-tx": "a block missing a transaction",
    "signature": "a transaction's signature",
    "meta": "a token transfer's amount",
}


def families() -> str:
    rows = families_scenario()
    width, height = 1200, 118 + 50 * len(rows)
    out = _open(width, height, "One run per chain family, each with a lying node: what caught it")
    out += [
        _label(48, 46, "CHAIN"),
        _label(160, 46, "CHECKED IN EVERY BLOCK"),
        _label(470, 46, "THE LIAR SERVED …"),
        _label(670, 46, "CAUGHT BY"),
        _label(1070, 46, "SAME INDEX?"),
    ]
    for i, row in enumerate(rows):
        y = 64 + i * 50
        ok = row["identical"]
        checks = row["checks"] + (", content quorum" if row["quorum"] else "")
        lines = [checks]
        if len(checks) > 36:
            cut = checks.rfind(", ", 0, 36)
            lines = [checks[: cut + 1], checks[cut + 2 :]]
        caught = re.sub(r"^(block|slot) \d+: (transaction \d+: )?", "", row["caught"])
        out += [
            f'<g class="rise" style="animation-delay:{i * 0.25:.2f}s">',
            f'<rect x="40" y="{y}" width="1120" height="42" rx="10" fill="#0b1328" stroke="{GREEN if ok else RED}" '
            'stroke-opacity=".45"/>',
            _text(60, y + 26, row["title"], size=15, font_family=SANS, font_weight="700"),
        ]
        for j, line in enumerate(lines):
            top = y + 26 if len(lines) == 1 else y + 18 + j * 14
            out.append(_text(160, top, line, size=11, fill=CYAN, font_family=MONO))
        out += [
            _text(470, y + 26, LIE_WORDS[row["lie"]], size=12.5, fill=INK_2, font_family=SANS),
            _text(670, y + 26, caught, size=10.5, fill=AMBER, font_family=MONO),
            _text(
                1070,
                y + 26,
                "yes" if ok else "NO",
                size=13,
                fill=GREEN if ok else RED,
                font_family=MONO,
                font_weight="600",
            ),
            "</g>",
        ]
    out += [
        _text(
            48,
            height - 22,
            "Solana's transaction results are committed by no hash: the last row is caught only because "
            "content_quorum asks every node.",
            size=11,
            fill=INK_3,
            font_family=SANS,
        ),
        "</svg>",
    ]
    return "\n".join(out) + "\n"


FIGURES = {
    "banner.svg": banner,
    "lies.svg": lies,
    "reorg.svg": reorg,
    "history.svg": history,
    "families.svg": families,
}


def render_readme(text: str) -> str:
    block = "<!-- demo:start -->\n```console\n" + demo_text() + "\n```\n<!-- demo:end -->"
    return re.sub(r"<!-- demo:start -->.*?<!-- demo:end -->", lambda _: block, text, flags=re.S)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Draw the README figures from the code.")
    parser.add_argument("--check", action="store_true", help="exit 1 if a committed figure is stale")
    args = parser.parse_args(argv)
    ASSETS.mkdir(parents=True, exist_ok=True)
    stale = []
    for name, draw in FIGURES.items():
        svg = draw()
        path = ASSETS / name
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != svg:
                stale.append(name)
        else:
            path.write_text(svg, encoding="utf-8")
    readme = README.read_text(encoding="utf-8") if README.is_file() else ""
    rendered = render_readme(readme)
    if args.check:
        if rendered != readme:
            stale.append("README.md (demo block)")
    elif readme:
        README.write_text(rendered, encoding="utf-8")
    if stale:
        print("stale: " + ", ".join(stale) + "; run python tools/figures.py", file=sys.stderr)
        return 1
    print("figures and README blocks match the code" if args.check else f"wrote {len(FIGURES)} figures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
