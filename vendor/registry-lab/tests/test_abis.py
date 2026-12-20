"""The shipped ABIs agree with the ERC documents they were generated from."""

from __future__ import annotations

import sys

import pytest

from registrylab import load
from registrylab.encoding import selector, topic

from .conftest import DATA, ROOT, read

sys.path.insert(0, str(ROOT / "tools"))
import abis_from_ercs

ABIS = ("erc20", "erc165", "erc721", "erc1155")


def signature(entry: dict[str, object]) -> str:
    inputs = entry["inputs"]
    assert isinstance(inputs, list)
    return f"{entry['name']}({','.join(str(i['type']) for i in inputs)})"


@pytest.mark.parametrize("name", ABIS)
def test_interface_ids_computed_from_the_abi_equal_the_ids_the_erc_states(name: str) -> None:
    document = read(DATA / "abis" / f"{name}.json")
    for interface, stated in document["interface_ids"].items():
        computed = 0
        for entry in document["abi"]:
            if entry["interface"] == interface and entry["type"] == "function":
                computed ^= int(selector(signature(entry)), 16)
        assert f"0x{computed:08x}" == stated, interface


def test_every_erc_with_an_interface_id_has_it_recorded() -> None:
    ids = {name: read(DATA / "abis" / f"{name}.json")["interface_ids"] for name in ABIS}
    assert ids["erc165"] == {"ERC165": "0x01ffc9a7"}
    assert set(ids["erc721"]) == {"ERC721", "ERC721Metadata", "ERC721Enumerable"}
    assert set(ids["erc1155"]) == {"ERC1155", "ERC1155Metadata_URI"}
    assert ids["erc20"] == {}  # ERC-20 predates ERC-165


def test_transfer_events_share_a_topic_and_differ_by_indexing() -> None:
    erc20 = {e["name"]: e for e in load().abi("erc20") if e["type"] == "event"}
    erc721 = {e["name"]: e for e in load().abi("erc721") if e["type"] == "event"}
    assert topic(signature(erc20["Transfer"])) == topic(signature(erc721["Transfer"]))
    assert topic(signature(erc20["Transfer"])) == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    assert [i["indexed"] for i in erc20["Transfer"]["inputs"]] == [True, True, False]
    assert [i["indexed"] for i in erc721["Transfer"]["inputs"]] == [True, True, True]


def test_erc20_methods_and_mutability() -> None:
    abi = {e["name"]: e for e in load().abi("ERC-20") if e["type"] == "function"}
    assert set(abi) == {
        "name",
        "symbol",
        "decimals",
        "totalSupply",
        "balanceOf",
        "transfer",
        "transferFrom",
        "approve",
        "allowance",
    }
    assert abi["balanceOf"]["stateMutability"] == "view"
    assert abi["transfer"]["stateMutability"] == "nonpayable"
    assert abi["decimals"]["outputs"] == [{"name": "", "type": "uint8"}]


def test_overloads_are_kept() -> None:
    names = [signature(e) for e in load().abi("erc721") if e["name"] == "safeTransferFrom"]
    assert sorted(names) == [
        "safeTransferFrom(address,address,uint256)",
        "safeTransferFrom(address,address,uint256,bytes)",
    ]


def test_abi_view_drops_the_interface_annotation_but_the_document_keeps_it() -> None:
    reg = load()
    assert all("interface" not in entry for entry in reg.abi("erc1155"))
    assert all("interface" in entry for entry in reg.abi_document("erc1155")["abi"])


def test_unknown_abi() -> None:
    with pytest.raises(KeyError, match="erc20"):
        load().abi("erc404")


# ---------------------------------------------------------------- the generator itself, on small inputs

SAMPLE = """
Some prose with a stray /* that is not code.

```solidity
/// Note: the ERC-165 identifier for this interface is 0x01ffc9a7.
interface Thing /* is ERC165 */ {
    /// @notice docs
    function supportsInterface(bytes4 interfaceID) external view returns (bool);
    event Moved(address indexed _from, uint _value);
    function pay(uint256[] calldata _ids, bytes memory _data) external payable;
}
```

```json
{"image": "image/*"}
```
"""


def test_generator_reads_solidity_blocks_only() -> None:
    document = abis_from_ercs.build("erc165", SAMPLE.replace("Thing", "ERC165"), "erc-165")
    assert document["interface_ids"] == {"ERC165": "0x01ffc9a7"}
    entries = {e["name"]: e for e in document["abi"]}  # type: ignore[union-attr]
    assert entries["supportsInterface"]["stateMutability"] == "view"
    assert entries["Moved"]["inputs"] == [
        {"name": "_from", "type": "address", "indexed": True},
        {"name": "_value", "type": "uint256", "indexed": False},
    ]
    assert entries["pay"]["inputs"] == [{"name": "_ids", "type": "uint256[]"}, {"name": "_data", "type": "bytes"}]
    assert entries["pay"]["stateMutability"] == "payable"


def test_generator_refuses_a_missing_interface() -> None:
    with pytest.raises(SystemExit, match="no interface ERC721"):
        abis_from_ercs.build("erc721", SAMPLE, "erc-721")


def test_stated_id_in_prose_after_the_interface() -> None:
    text = "```solidity\ninterface ERC165 {\n}\n```\nThe interface identifier for this interface is `0x01ffc9a7`."
    assert abis_from_ercs.stated_ids(text) == {"ERC165": "0x01ffc9a7"}
