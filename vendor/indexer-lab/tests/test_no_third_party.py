"""The package talks to nothing but the nodes it is given."""

from __future__ import annotations

import ast
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "indexerlab"
ALLOWED = {
    "__future__",
    "argparse",
    "base64",
    "collections",
    "contextlib",
    "dataclasses",
    "functools",
    "hashlib",
    "http",
    "json",
    "logging",
    "os",
    "pathlib",
    "re",
    "sqlite3",
    "struct",
    "sys",
    "threading",
    "time",
    "typing",
    "urllib",
    "registrylab",
    "rpcmesh",
    "indexerlab",
    "Crypto",
    "coincurve",
    "nacl",
}


def test_imports_are_stdlib_or_the_two_labs() -> None:
    for path in SRC.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] in ALLOWED, f"{path.name} imports {name}"


def test_no_urls_to_hosted_services_in_the_package() -> None:
    for path in SRC.glob("*.py"):
        for url in re.findall(r"https?://[^\s\"')]+", path.read_text()):
            assert re.match(r"https?://(127\.0\.0\.1|localhost|\{)", url), f"{path.name}: {url}"


def test_no_socket_is_opened_outside_rpc_mesh() -> None:
    for path in SRC.glob("*.py"):
        text = path.read_text()
        assert "urlopen" not in text and "socket" not in text, path.name
