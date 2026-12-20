"""What an EVM address holds, read from its code alone, on the user's node.

`inspect` asks the node for the code at an address (`eth_getCode`) and reads it
locally: no explorer, no signature database, no third-party list. It says
whether the address is a plain account, a contract, or an account that has
delegated its code under EIP-7702, and which risky abilities the code has:

- `selfdestruct`: the SELFDESTRUCT opcode is reachable as an instruction.
- `delegatecall`: the code runs other code in its own storage (proxies, and the
  way an unprotected upgrade or a malicious module takes over).
- `upgradeable`: the EIP-1967 implementation or beacon slot is in the code, or
  an upgrade function's selector is.
- `owner_controls`: selectors of functions an owner uses to take or move
  control, mint or pause (transferOwnership, mint, pause, ...).
- `eip7702_delegation`: the account's code is the 7702 designator, so every
  call to it runs the delegate's code.

Opcodes are read as instructions: the bytes pushed by PUSH1..PUSH32 are data,
and are skipped, so a 0xff inside a constant is not a SELFDESTRUCT.
"""

from __future__ import annotations

import uol_rpc

SELFDESTRUCT = 0xFF
DELEGATECALL = 0xF4
CALLCODE = 0xF2
CREATE2 = 0xF5
PUSH1, PUSH32 = 0x60, 0x7F
PUSH4 = 0x63

EIP7702_PREFIX = bytes.fromhex("ef0100")

# EIP-1967 storage slots
IMPLEMENTATION_SLOT = bytes.fromhex("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
BEACON_SLOT = bytes.fromhex("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50")
ADMIN_SLOT = bytes.fromhex("b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")

UPGRADE_SELECTORS = {
    "3659cfe6": "upgradeTo(address)",
    "4f1ef286": "upgradeToAndCall(address,bytes)",
}
OWNER_SELECTORS = {
    "f2fde38b": "transferOwnership(address)",
    "715018a6": "renounceOwnership()",
    "40c10f19": "mint(address,uint256)",
    "8456cb59": "pause()",
    "3f4ba83a": "unpause()",
    "44337ea1": "addToBlacklist(address)",
    "f9f92be4": "blacklist(address)",
}


def instructions(code: bytes):
    """(offset, opcode, immediate) for every instruction, skipping push data."""
    i = 0
    while i < len(code):
        op = code[i]
        if PUSH1 <= op <= PUSH32:
            n = op - PUSH1 + 1
            yield i, op, code[i + 1:i + 1 + n]
            i += 1 + n
        else:
            yield i, op, b""
            i += 1


def analyse(code: bytes) -> dict:
    if not code:
        return {"kind": "account", "flags": [], "functions": [], "size": 0}
    if len(code) == 23 and code[:3] == EIP7702_PREFIX:
        return {"kind": "delegated", "delegate": "0x" + code[3:].hex(), "flags": ["eip7702_delegation"],
                "functions": [], "size": len(code)}
    flags = set()
    selectors = set()
    for _off, op, imm in instructions(code):
        if op == SELFDESTRUCT:
            flags.add("selfdestruct")
        elif op in (DELEGATECALL, CALLCODE):
            flags.add("delegatecall")
        elif op == CREATE2:
            flags.add("create2")
        elif op == PUSH4:
            selectors.add(imm.hex())
        elif op == PUSH32 and imm in (IMPLEMENTATION_SLOT, BEACON_SLOT, ADMIN_SLOT):
            flags.add("upgradeable")
    functions = []
    for sel in sorted(selectors):
        if sel in UPGRADE_SELECTORS:
            flags.add("upgradeable")
            functions.append(UPGRADE_SELECTORS[sel])
        elif sel in OWNER_SELECTORS:
            flags.add("owner_controls")
            functions.append(OWNER_SELECTORS[sel])
    return {"kind": "contract", "flags": sorted(flags), "functions": functions, "size": len(code)}


def inspect(chain: str, address: str, urls: list, timeout: float = 5.0, network: str | None = None) -> dict:
    out = uol_rpc.call_with_fallback(chain, urls, "eth_getCode", [address, "latest"], timeout=timeout,
                                     network=network)
    raw = out["result"] or "0x"
    code = bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)
    result = analyse(code)
    result.update({"address": address, "chain": chain, "source": out.get("source")})
    return result
