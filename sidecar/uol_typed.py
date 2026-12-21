"""EIP-712 typed data: signed only once it is read, and refused when it is a
drainer's favourite.

A typed-data signature moves no gas and shows nothing on chain, which is why
it is how most wallets are drained today: a `Permit` or a Permit2 approval
signed "to log in" lets the spender take the tokens, and a marketplace order
for nothing lists a collection at zero. So before anything is signed:

- the typed data is parsed and hashed by EIP-712's own rules (encodeType,
  hashStruct, the domain separator), with every type, field and value checked;
- the domain must name the chain the key signs for: a chain id of another
  network, or none at all, is refused, since the signature could be replayed
  where the program did not mean it;
- a permit (EIP-2612, DAI's, Permit2's single, batch and transfer forms) or a
  marketplace order is refused unless the program says `"approval": true`, and
  even then an unlimited amount needs `"unlimited_approval": true`, as with an
  `approve` transaction (uol_approvals);
- the result says what was signed: the primary type, the domain, the spender,
  the amount and the deadline where there are some.

The digest is keccak256(0x1901 || domainSeparator || hashStruct(message)), the
same bytes `eth_signTypedData_v4` signs; the signature is 65 bytes, r || s || v.
"""

from __future__ import annotations

import re

import uol_crypto
import uol_rpc

MAX_DEPTH = 16
MAX_ITEMS = 1024
MAX_FIELDS = 64
UNLIMITED = 2 ** 255
_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_ARRAY = re.compile(r"^(.+)\[(\d*)\]$")
DOMAIN_FIELDS = (("name", "string"), ("version", "string"), ("chainId", "uint256"),
                 ("verifyingContract", "address"), ("salt", "bytes32"))
#: what drainers ask for: an approval or an order, signed off chain
PERMITS = {"Permit", "PermitSingle", "PermitBatch", "PermitTransferFrom", "PermitBatchTransferFrom",
           "PermitWitnessTransferFrom", "PermitBatchWitnessTransferFrom", "PermitForAll"}
ORDERS = {"OrderComponents", "Order", "BulkOrder", "MakerOrder", "TakerOrder"}
#: a test network's chain ids, by family; anything else that is not a mainnet's is a devnet's
TESTNET_IDS = {"eth": {11155111, 17000}, "bnb": {97}, "polygon": {80001, 80002}, "arbitrum": {421614},
               "optimism": {11155420}, "base": {84532}, "avalanche": {43113}}


def _err(code: str, msg: str) -> ValueError:
    return ValueError("%s: %s" % (code, msg))


def _int(v, what: str) -> int:
    if isinstance(v, bool):
        raise _err("UOL-TYPED-001", "%s is a number, not true or false" % what)
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 16) if v.lower().startswith(("0x", "-0x")) else int(v, 10)
        except ValueError:
            pass
    raise _err("UOL-TYPED-001", "%s is not a number" % what)


def _bytes(v, what: str) -> bytes:
    if isinstance(v, str) and v.lower().startswith("0x"):
        try:
            return bytes.fromhex(v[2:])
        except ValueError:
            pass
    raise _err("UOL-TYPED-001", "%s is bytes, written 0x and hex" % what)


class Typed:
    def __init__(self, data):
        if not isinstance(data, dict) or not isinstance(data.get("types"), dict) \
                or not isinstance(data.get("primaryType"), str) or not isinstance(data.get("message"), dict):
            raise _err("UOL-TYPED-001", "typed data is {\"types\", \"primaryType\", \"domain\", \"message\"}")
        self.domain = data.get("domain") or {}
        if not isinstance(self.domain, dict):
            raise _err("UOL-TYPED-001", "the domain is a map")
        self.types = {}
        for name, fields in data["types"].items():
            if not isinstance(name, str) or not _IDENT.match(name) or not isinstance(fields, list) \
                    or len(fields) > MAX_FIELDS:
                raise _err("UOL-TYPED-001", "type %r is a name and a list of at most %d fields" % (name, MAX_FIELDS))
            seen = set()
            out = []
            for f in fields:
                if not (isinstance(f, dict) and isinstance(f.get("name"), str) and isinstance(f.get("type"), str)
                        and _IDENT.match(f["name"])) or f["name"] in seen:
                    raise _err("UOL-TYPED-001", "a field of %s is {\"name\", \"type\"}, each name once" % name)
                seen.add(f["name"])
                out.append((f["name"], f["type"]))
            self.types[name] = out
        if "EIP712Domain" not in self.types:
            # as ethers does: the domain's type follows from the fields it has
            self.types["EIP712Domain"] = [(n, t) for n, t in DOMAIN_FIELDS if n in self.domain]
        self.primary = data["primaryType"]
        if self.primary not in self.types or self.primary == "EIP712Domain":
            raise _err("UOL-TYPED-001", "the primary type %r is not among the types" % self.primary)
        self.message = data["message"]
        for name in self.types:
            self._deps(name, set(), 0)

    # -------------------------------------------------------------- encoding

    def _deps(self, name: str, found: set, depth: int) -> set:
        if depth > MAX_DEPTH:
            raise _err("UOL-TYPED-001", "types nested more than %d deep" % MAX_DEPTH)
        if name in found:
            return found
        found.add(name)
        for _, t in self.types[name]:
            base = self._base(t)
            if base in self.types:
                self._deps(base, found, depth + 1)
            elif not self._atomic(base):
                raise _err("UOL-TYPED-001", "type %r in %s is neither EIP-712's nor declared" % (t, name))
        return found

    @staticmethod
    def _base(t: str) -> str:
        while True:
            m = _ARRAY.match(t)
            if not m:
                return t
            t = m.group(1)

    @staticmethod
    def _atomic(t: str) -> bool:
        if t in ("address", "bool", "string", "bytes"):
            return True
        m = re.match(r"^(u?int)(\d+)$", t)
        if m:
            n = int(m.group(2))
            return 8 <= n <= 256 and n % 8 == 0
        m = re.match(r"^bytes(\d+)$", t)
        return bool(m) and 1 <= int(m.group(1)) <= 32

    def encode_type(self, name: str) -> str:
        deps = self._deps(name, set(), 0) - {name}
        return "".join("%s(%s)" % (n, ",".join("%s %s" % (t, f) for f, t in self.types[n]))
                       for n in [name] + sorted(deps))

    def type_hash(self, name: str) -> bytes:
        return uol_crypto.keccak256(self.encode_type(name).encode())

    def _value(self, t: str, v, what: str, depth: int) -> bytes:
        if depth > MAX_DEPTH:
            raise _err("UOL-TYPED-001", "values nested more than %d deep" % MAX_DEPTH)
        m = _ARRAY.match(t)
        if m:
            if not isinstance(v, list) or len(v) > MAX_ITEMS or (m.group(2) and len(v) != int(m.group(2))):
                raise _err("UOL-TYPED-001", "%s is a list of %s" % (what, m.group(2) or "at most %d" % MAX_ITEMS))
            return uol_crypto.keccak256(b"".join(self._value(m.group(1), x, what, depth + 1) for x in v))
        if t in self.types:
            if not isinstance(v, dict):
                raise _err("UOL-TYPED-001", "%s is a %s, a map" % (what, t))
            return self.hash_struct(t, v, depth + 1)
        if t == "string":
            if not isinstance(v, str):
                raise _err("UOL-TYPED-001", "%s is text" % what)
            return uol_crypto.keccak256(v.encode())
        if t == "bytes":
            return uol_crypto.keccak256(_bytes(v, what))
        if t == "bool":
            if not isinstance(v, bool):
                raise _err("UOL-TYPED-001", "%s is true or false" % what)
            return (1 if v else 0).to_bytes(32, "big")
        if t == "address":
            if not (isinstance(v, str) and re.match(r"^0x[0-9a-fA-F]{40}$", v)):
                raise _err("UOL-TYPED-001", "%s is an address, 0x and 40 hex digits" % what)
            return bytes(12) + bytes.fromhex(v[2:])
        m = re.match(r"^bytes(\d+)$", t)
        if m:
            b = _bytes(v, what)
            if len(b) != int(m.group(1)):
                raise _err("UOL-TYPED-001", "%s is %s bytes" % (what, m.group(1)))
            return b.ljust(32, b"\x00")
        m = re.match(r"^(u?int)(\d+)$", t)
        n = _int(v, what)
        bits = int(m.group(2))
        if m.group(1) == "uint":
            if not 0 <= n < 1 << bits:
                raise _err("UOL-TYPED-001", "%s does not fit in a %s" % (what, t))
            return n.to_bytes(32, "big")
        if not -(1 << (bits - 1)) <= n < 1 << (bits - 1):
            raise _err("UOL-TYPED-001", "%s does not fit in an %s" % (what, t))
        return (n % (1 << 256)).to_bytes(32, "big")

    def hash_struct(self, name: str, value: dict, depth: int = 0) -> bytes:
        fields = self.types[name]
        extra = set(value) - {f for f, _ in fields}
        if extra:
            raise _err("UOL-TYPED-001", "%s has fields its type does not declare: %s" % (name, ", ".join(sorted(extra))))
        enc = self.type_hash(name)
        for f, t in fields:
            if f not in value:
                raise _err("UOL-TYPED-001", "%s.%s is missing" % (name, f))
            enc += self._value(t, value[f], "%s.%s" % (name, f), depth)
        return uol_crypto.keccak256(enc)

    def domain_separator(self) -> bytes:
        return self.hash_struct("EIP712Domain", self.domain)

    def digest(self) -> bytes:
        return uol_crypto.keccak256(b"\x19\x01" + self.domain_separator() + self.hash_struct(self.primary, self.message))


# ------------------------------------------------------------------ the policy


#: networks the language names by their own name, and the one chain id each is
NAMED = {"sepolia": {11155111}, "holesky": {17000}, "amoy": {80002}, "fuji": {43113}}


def _id_fits(chain_id: int, family: str, network: str) -> bool:
    """Whether a domain's chain id is the network this key signs for."""
    if chain_id in uol_rpc.MAINNET_IDS:
        return False
    if network in NAMED:
        return chain_id in NAMED[network]
    known = set().union(*TESTNET_IDS.values(), *NAMED.values())
    if network == "testnet":
        return chain_id in TESTNET_IDS.get(family, set())
    # a devnet (devnet, gethdev, local): any id that is no public network's
    return chain_id not in known


def summary(t: Typed) -> dict:
    """What the signature would grant, read from the message's own fields."""
    m = t.message
    out = {"primary_type": t.primary}
    for key in ("name", "version", "chainId", "verifyingContract"):
        if key in t.domain:
            out["domain_" + key] = t.domain[key]
    details = m.get("details") if isinstance(m.get("details"), dict) else None
    permitted = m.get("permitted") if isinstance(m.get("permitted"), dict) else None
    spender = m.get("spender") or m.get("operator")
    amount = m.get("value", m.get("amount"))
    if details:
        amount = details.get("amount", amount)
        out["token"] = details.get("token")
    if permitted:
        amount = permitted.get("amount", amount)
        out["token"] = permitted.get("token")
    if spender is not None:
        out["spender"] = spender
    if amount is not None:
        out["amount"] = str(_int(amount, "the amount")) if not isinstance(amount, (dict, list)) else None
    for key in ("deadline", "expiry", "sigDeadline"):
        if key in m:
            out["deadline"] = str(_int(m[key], key))
    return out


def check(t: Typed, chain: str, opts: dict) -> dict:
    family = uol_crypto.family_of(chain)
    network = chain.partition("-")[2]
    if "chainId" not in t.domain:
        raise _err("UOL-TYPED-002", "the domain names no chain id, so the signature would be good on every chain; "
                                    "UOL signs typed data for one chain")
    cid = _int(t.domain["chainId"], "the domain's chainId")
    if not _id_fits(cid, family, network):
        raise _err("UOL-TYPED-002", "the domain's chain id %d is not %s's: the signature would count on another "
                                    "chain" % (cid, chain))
    info = summary(t)
    risky = t.primary in PERMITS or t.primary in ORDERS or (
        "spender" in t.message and ("value" in t.message or "amount" in t.message))
    if risky and not opts.get("approval"):
        raise _err("UOL-TYPED-003", "this %s lets %s move your assets with no transaction of yours: it is what "
                                    "drainers ask a wallet to sign. If you mean it, say \"approval\": true"
                   % (t.primary, info.get("spender") or "its recipient"))
    amount = info.get("amount")
    if risky and amount is not None and int(amount) >= UNLIMITED and not opts.get("unlimited_approval"):
        raise _err("UOL-APPROVE-001", "this %s is for an unlimited amount; if that is intended, say "
                                      "\"unlimited_approval\": true" % t.primary)
    info["approval"] = bool(risky)
    return info


def sign(mnemonic, chain: str, data, opts: dict | None = None) -> dict:
    opts = opts or {}
    c = uol_crypto.normalize_chain(chain)
    if c.partition("-")[0] not in uol_rpc.EVM_CHAIN_IDS:
        raise _err("UOL-TYPED-001", "EIP-712 typed data is signed on EVM chains; %s is not one" % c)
    if c.endswith("-mainnet"):
        raise _err("UOL-TYPED-002", "UOL does not sign for a mainnet")
    t = Typed(data)
    info = check(t, c, opts)
    digest = t.digest()
    acct = uol_crypto.derive_account(mnemonic, c, opts.get("path"))
    try:
        r, s, recid = uol_crypto.ecdsa_sign_recoverable(acct["key"], digest)
    finally:
        acct.pop("key", None)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recid])
    info.update({"signature": "0x" + sig.hex(), "scheme": "eip712", "digest": "0x" + digest.hex(),
                 "domain_separator": "0x" + t.domain_separator().hex(), "address": acct["address"],
                 "path": acct["path"], "blind": False, "signer": uol_crypto.uol_signer.name()})
    return info
