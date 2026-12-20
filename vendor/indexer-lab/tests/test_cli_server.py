from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import fakechain
import pytest
from fakechain import FakeEvmNode

from indexerlab import cli
from indexerlab.server import ApiError, make_server, route
from indexerlab.store import Store


@pytest.fixture(scope="module")
def db(tmp_path_factory, chain) -> Path:
    from rpcmesh import Mesh

    from indexerlab.indexer import Indexer

    path = tmp_path_factory.mktemp("api") / "i.sqlite"
    Indexer(Mesh("anvil", [FakeEvmNode(chain, "a")]), Store(path)).sync(until=12)
    return path


def run(capsys, *args: str) -> tuple[int, object]:
    code = cli.main(list(args))
    out = capsys.readouterr()
    try:
        return code, json.loads(out.out)
    except ValueError:
        return code, out.err


def test_cli_queries(db: Path, capsys, chain) -> None:
    code, page = run(capsys, "history", "--db", str(db), fakechain.account("bob"), "--limit", "3")
    assert code == 0 and len(page["entries"]) == 3 and page["next_cursor"]
    code, more = run(
        capsys,
        "history",
        "--db",
        str(db),
        fakechain.account("bob"),
        "--limit",
        "3",
        "--cursor",
        page["next_cursor"],
        "--kinds",
        "native",
    )
    assert code == 0 and all(e["kind"] == "native" for e in more["entries"])
    code, _ = run(capsys, "history", "--db", str(db), "0x" + "00" * 19 + "09")
    assert code == 3
    code, summary = run(capsys, "summary", "--db", str(db), fakechain.account("dave"))
    assert summary["sent"] > 0
    tx = chain.blocks[1]["transactions"][0]["hash"]
    assert run(capsys, "tx", "--db", str(db), tx)[1]["hash"] == tx
    assert run(capsys, "tx", "--db", str(db), "0x" + "00" * 32)[0] == 3
    assert run(capsys, "coverage", "--db", str(db))[1]["last_block"] == 12


def test_cli_usage_errors(capsys, tmp_path: Path) -> None:
    assert run(capsys, "coverage")[0] == 2
    assert run(capsys, "coverage", "--db", str(tmp_path / "none.sqlite"))[0] == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"chain": "anvil", "endpoints": ["https://eth.llamarpc.com"]}))
    code, err = run(capsys, "sync", "-c", str(bad))
    assert code == 2 and "hosted" in str(err)
    down = tmp_path / "down.json"
    down.write_text(json.dumps({"chain": "anvil", "endpoints": ["http://127.0.0.1:9"], "mesh": {"timeout": 1}}))
    assert run(capsys, "sync", "-c", str(down))[0] == 1


def test_routes(db: Path) -> None:
    store = Store(db, readonly=True)
    assert route(store, "/v1/health", {})["tip"]["number"] == 12
    assert route(store, "/v1/block/3", {})["checked"]
    assert route(store, f"/v1/address/{fakechain.account('carol')}/summary", {})["transactions"] > 0
    page = route(store, f"/v1/address/{fakechain.account('carol')}/history", {"limit": ["2"]})
    assert page["next_cursor"] and page["coverage"] == {"first_block": 0, "last_block": 12}
    for path, query, status in [
        ("/v2/health", {}, 404),
        ("/v1/nope", {}, 404),
        ("/v1/address/0x12/history", {}, 400),
        (f"/v1/address/{fakechain.ROUTER}/history", {"limit": ["0"]}, 400),
        (f"/v1/address/{fakechain.ROUTER}/history", {"cursor": ["x"]}, 400),
        (f"/v1/address/{fakechain.ROUTER}/history", {"kinds": ["gift"]}, 400),
        (f"/v1/address/{fakechain.ROUTER}/history", {"token": ["nope"]}, 400),
        ("/v1/tx/0x12", {}, 400),
        ("/v1/tx/0x" + "00" * 32, {}, 404),
        ("/v1/block/x", {}, 400),
        ("/v1/block/999", {}, 404),
    ]:
        with pytest.raises(ApiError) as caught:
            route(store, path, query)
        assert caught.value.status == status, path


def test_server_is_local_and_read_only(db: Path) -> None:
    server = make_server(str(db), port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(f"{base}/v1/coverage", timeout=5) as answer:
            assert json.loads(answer.read())["blocks"] == 13
        for request, status in [
            (urllib.request.Request(f"{base}/v1/health", headers={"Host": "evil.example"}), 403),
            (urllib.request.Request(f"{base}/v1/health", data=b"{}", method="POST"), 405),
            (urllib.request.Request(f"{base}/v1/tx/0x" + "00" * 32), 404),
        ]:
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(request, timeout=5)
            assert caught.value.code == status
    finally:
        server.shutdown()
        server.server_close()


def test_server_answers_to_an_allowed_host_only(db: Path) -> None:
    server = make_server(str(db), port=0, allowed_hosts=["indexer-api"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        allowed = urllib.request.Request(f"{base}/v1/health", headers={"Host": f"indexer-api:{port}"})
        with urllib.request.urlopen(allowed, timeout=5) as answer:
            assert answer.status == 200
        for host in ("evil.example", f"indexer-api.evil.example:{port}", f"indexer-api:{port + 1}"):
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(urllib.request.Request(f"{base}/v1/health", headers={"Host": host}), timeout=5)
            assert caught.value.code == 403, host
    finally:
        server.shutdown()
        server.server_close()
