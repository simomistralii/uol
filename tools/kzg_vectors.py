#!/usr/bin/env python3
"""Gather the consensus specification's `verify_kzg_proof` tests into one JSON file.

    python3 -I tools/kzg_vectors.py <checkout of ethereum/consensus-spec-tests> \
        > tests/vectors/kzg/verify_kzg_proof.json

Each case is `tests/general/deneb/kzg/verify_kzg_proof/kzg-mainnet/<case>/data.yaml`:
four hex strings and an output that is true, false or null (null: the inputs are
refused). The YAML is that flat, so it is read line by line, not with a YAML
library, and every value is checked to be what it claims before it is written.
The trusted setup's [tau]G2 comes from ethereum/consensus-specs
(`presets/mainnet/trusted_setups/trusted_setup_4096.json`, `g2_monomial[1]`) and
is written by hand into tests/vectors/kzg/mainnet-setup.json.
"""

from __future__ import annotations

import json
import os
import re
import sys

CASES = os.path.join("tests", "general", "deneb", "kzg", "verify_kzg_proof", "kzg-mainnet")
HEX = re.compile(r"^0x[0-9a-f]*$")
FIELDS = ("commitment", "z", "y", "proof")


def read_case(path: str) -> dict:
    case: dict = {"input": {}}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        m = re.match(r"^  (commitment|z|y|proof): '([^']*)'$", line)
        if m:
            if not HEX.match(m.group(2)):
                raise SystemExit("%s: %s is not hex" % (path, m.group(1)))
            case["input"][m.group(1)] = m.group(2)
            continue
        m = re.match(r"^output: (true|false|null)$", line)
        if m:
            case["output"] = json.loads(m.group(1))
            continue
        if line not in ("input:", ""):
            raise SystemExit("%s: unexpected line %r" % (path, line))
    if sorted(case["input"]) != sorted(FIELDS) or "output" not in case:
        raise SystemExit("%s: incomplete case" % path)
    return case


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        raise SystemExit(__doc__)
    base = os.path.join(argv[1], CASES)
    cases = {}
    for name in sorted(os.listdir(base)):
        cases[name] = read_case(os.path.join(base, name, "data.yaml"))
    json.dump({"source": "ethereum/consensus-spec-tests, " + CASES.replace(os.sep, "/"), "cases": cases},
              sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
