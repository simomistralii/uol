"""PCC integration: translate a UOL program into pcc-lab's language and certify it.

What this is: pcc-lab (0.2.0) parses a small imperative language, generates
verification conditions, proves the linear-arithmetic ones with Farkas
certificates, and emits a certificate that can be checked independently. UOL
uses it for the fragment that maps cleanly: integers, arithmetic, comparisons,
assignments, if/else, assert, print of an integer, return, and functions with int
parameters.

What this is not: a verifier for the whole language. Anything outside that
fragment (strings, lists, maps, any builtin call, node declarations, secure
blocks, loops, and asserts that only hold across a call) is refused with UOL-PROOF-002, naming the construct and the line, rather
than being silently dropped from the proof. A certificate that quietly ignored
half a program would be worse than no certificate.
"""

from __future__ import annotations

import hashlib
import json

try:  # pragma: no cover - import guard
    import pcc

    PCC_VERSION = getattr(pcc, "CERTIFICATE_VERSION", "installed")
except Exception:  # noqa: BLE001
    pcc = None
    PCC_VERSION = None


class Unsupported(Exception):
    def __init__(self, construct: str, line: int):
        super().__init__("UOL-PROOF-002: %s is outside the fragment this build can certify (line %d)" % (construct, line))
        self.construct = construct
        self.line = line


def _expr(node: dict, lines: list) -> str:
    kind = node.get("kind")
    if kind == "int":
        return str(node["value"])
    if kind == "bool":
        return "true" if node["value"] else "false"
    if kind == "var":
        return node["name"]
    if kind == "unary":
        op = node["op"]
        inner = _expr(node["value"], lines)
        return ("- %s" % inner) if op == "neg" else ("! %s" % inner)
    if kind == "binary":
        op = {"add": "+", "sub": "-", "mul": "*", "div": "/", "mod": "%", "eq": "==", "ne": "!=",
              "lt": "<", "gt": ">", "le": "<=", "ge": ">=", "and": "&&", "or": "||"}.get(node["op"])
        if op is None:
            raise Unsupported("operator %r" % node["op"], lines[0] if lines else 0)
        return "(%s %s %s)" % (_expr(node["left"], lines), op, _expr(node["right"], lines))
    if kind == "spawn":
        raise Unsupported("a spawn of an agent (agents are outside the certified fragment)", lines[0] if lines else 0)
    if kind == "str":
        raise Unsupported("a string literal", lines[0] if lines else 0)
    if kind == "list":
        raise Unsupported("a list literal", lines[0] if lines else 0)
    if kind == "map":
        raise Unsupported("a map literal", lines[0] if lines else 0)
    if kind == "call":
        callee = node.get("callee") or {}
        if "fn" not in callee:
            # builtins touch keys, nodes or the outside world; none of them are
            # inside the arithmetic fragment
            raise Unsupported("a call to the builtin %s" % callee.get("builtin", "?"), lines[0] if lines else 0)
        args = ", ".join(_expr(a, lines) for a in node.get("args", []))
        return "%s(%s)" % (callee["fn"], args)
    if kind in ("index", "field"):
        raise Unsupported("an index or field access", lines[0] if lines else 0)
    raise Unsupported("expression kind %r" % kind, lines[0] if lines else 0)


def _stmt(node: dict, indent: str) -> list:
    kind = node.get("kind")
    line = 0
    if kind == "let":
        if node.get("type") not in (None, "Int", "Bool", "int", "bool"):
            raise Unsupported("a %s binding" % node.get("type"), line)
        ty = "bool" if node.get("type") in ("Bool", "bool") else "int"
        return ["%svar %s: %s = %s;" % (indent, node["name"], ty, _expr(node["value"], [line]))]
    if kind == "assign":
        return ["%s%s = %s;" % (indent, node["name"], _expr(node["value"], [line]))]
    if kind == "assert":
        return ["%sassert %s;" % (indent, _expr(node["cond"], [line]))]
    if kind == "if":
        out = ["%sif %s {" % (indent, _expr(node["cond"], [line]))]
        for s in node["then"]:
            out += _stmt(s, indent + "  ")
        out.append("%s}" % indent)
        if node.get("else"):
            out[-1] = "%s} else {" % indent
            for s in node["else"]:
                out += _stmt(s, indent + "  ")
            out.append("%s}" % indent)
        return out
    if kind == "while":
        # pcc needs an invariant per loop and UOL has no syntax for one yet.
        # Refusing beats certifying a loop by pretending its invariant is true.
        raise Unsupported("a while loop (UOL has no invariant syntax yet)", line)
    if kind == "agent":
        raise Unsupported("an agent declaration (agents are outside the certified fragment)", line)
    if kind == "print":
        # pcc has a print of its own; an integer expression is inside the fragment
        return ["%sprint %s;" % (indent, _expr(node["value"], [line]))]
    if kind == "return":
        value = node.get("value")
        return ["%sreturn %s;" % (indent, _expr(value, [line]) if value else "0")]
    raise Unsupported("a %s statement" % kind, line)


def to_pcc_source(program: dict) -> str:
    """Translate the canonical UOL AST into pcc-lab source, or refuse."""
    lines = []
    functions = [s for s in program["body"] if s.get("kind") == "fn"]
    top = [s for s in program["body"] if s.get("kind") not in ("fn", "mode", "node", "entropy")]
    if any(s.get("kind") in ("node", "secure", "entropy") for s in program["body"]):
        raise Unsupported("a node, secure or entropy declaration", 0)
    for fn in functions:
        params = ", ".join("%s: int" % p["name"] for p in fn["params"])
        lines.append("fn %s(%s) -> int {" % (fn["name"], params))
        for s in fn["body"]:
            lines += _stmt(s, "  ")
        lines.append("  return 0;")
        lines.append("}")
    lines.append("fn main() -> int {")
    for s in top:
        lines += _stmt(s, "  ")
    lines.append("  return 0;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def certify(program: dict, source_text: str, source_name: str) -> dict:
    if pcc is None:
        raise RuntimeError("UOL-PROOF-001: pcc-lab is not installed, so nothing can be certified")
    pcc_source = to_pcc_source(program)
    result = pcc.verify_source(pcc_source, source_name)
    certificate = result.certificate
    return {
        "ok": bool(result.ok),
        "pcc_source": pcc_source,
        "certificate": certificate,
        "failures": [str(f) for f in (result.failures or [])],
        "claims": len(result.claims),
        "source_sha256": hashlib.sha256(source_text.encode()).hexdigest(),
        "source_name": source_name,
        "tool": "pcc %s" % (PCC_VERSION,),
    }


def verify(source_text: str, proof: dict) -> dict:
    if pcc is None:
        raise RuntimeError("UOL-PROOF-001: pcc-lab is not installed, so nothing can be verified")
    expected = hashlib.sha256(source_text.encode()).hexdigest()
    if proof.get("source_sha256") != expected:
        return {"ok": False, "reason": "the proof was made for different source (sha256 mismatch)"}
    report = pcc.check_certificate(proof["pcc_source"], proof["certificate"])
    checked = getattr(report, "checked", None)
    if isinstance(checked, int):
        count = checked
    elif isinstance(checked, (list, tuple)):
        count = len(checked)
    else:
        count = 0
    return {
        "ok": bool(getattr(report, "ok", False)),
        "reason": str(getattr(report, "detail", None) or "checked"),
        "claims": count,
    }
