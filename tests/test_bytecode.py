"""inspect(): what EVM code can do, read as instructions, locally.

The real-node proof (tests/test_tx.py, Devnet) deploys a contract on anvil and
sets an EIP-7702 designator with anvil_setCode, then inspects both."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sidecar"))

import uol_bytecode as b  # noqa: E402


def code(hexstr):
    return bytes.fromhex(hexstr)


class Analyse(unittest.TestCase):
    def test_an_account_has_no_code(self):
        self.assertEqual(b.analyse(b"")["kind"], "account")

    def test_push_data_is_not_an_instruction(self):
        # PUSH1 0xff, PUSH2 0xf4ff: the bytes look like SELFDESTRUCT and
        # DELEGATECALL but are constants
        self.assertEqual(b.analyse(code("60ff61f4ff00"))["flags"], [])
        self.assertEqual(b.analyse(code("60ff00ff"))["flags"], ["selfdestruct"])

    def test_delegatecall_create2_and_selectors(self):
        out = b.analyse(code("63f2fde38b1463" + "40c10f19" + "14f4f500"))
        self.assertEqual(out["flags"], ["create2", "delegatecall", "owner_controls"])
        self.assertEqual(out["functions"], ["mint(address,uint256)", "transferOwnership(address)"])

    def test_eip1967_slots_and_upgrade_functions_mean_upgradeable(self):
        self.assertIn("upgradeable", b.analyse(b"\x7f" + b.IMPLEMENTATION_SLOT + b"\x54")["flags"])
        self.assertIn("upgradeable", b.analyse(code("633659cfe614"))["flags"])

    def test_an_eip7702_designator(self):
        out = b.analyse(code("ef0100" + "11" * 20))
        self.assertEqual((out["kind"], out["delegate"]), ("delegated", "0x" + "11" * 20))
        self.assertEqual(out["flags"], ["eip7702_delegation"])

    def test_a_push_cut_short_at_the_end_is_not_a_crash(self):
        for n in range(1, 34):
            b.analyse(bytes([0x60 + 31]) + b"\xff" * n)


if __name__ == "__main__":
    unittest.main()
