#!/usr/bin/env python3
"""UOL crypto/node sidecar.

The Rust core owns the language: lexing, parsing, the canonical AST, the
semantic checks and the interpreter. Everything that touches a secret or a
socket lives here, behind a JSON-RPC 2.0 boundary, so the compiler core never
holds key material and the node policy is enforced in one place.

Transport: one JSON object per line on stdin/stdout (stdout carries protocol
only; diagnostics go to stderr). `--http 127.0.0.1:PORT` serves the same
methods over HTTP for debugging.
"""

from __future__ import annotations

import json
import sys
import traceback

import os

import uol_abi
import uol_attest
import uol_audit
import uol_auditlog
import uol_pcc
import uol_indexer
import uol_pkg
import uol_beacon
import uol_bn254
import uol_evmproof
import uol_solproof
import uol_exposure
import uol_sigcheck
import uol_btc
import uol_bytecode
import uol_chainstate
import uol_mesh
import uol_mpt
import uol_frost
import uol_frost_dkg
import uol_frost_psbt
import uol_musig
import uol_slip39
import uol_psbt
import uol_crypto
import uol_rpc
import uol_sol
import uol_spv
import uol_tx
import uol_wait

VERSION = "0.1.0"
LOG = uol_auditlog.AuditLog(os.environ.get("UOL_AUDIT_LOG"))


def _m_health(params):
    return {"ok": True, "version": VERSION, "chains": uol_crypto.all_chains(), "methods": sorted(METHODS)}


def _m_crypto_mnemonic(params):
    words = int(params.get("words", 12))
    m = uol_crypto.generate_mnemonic(words, params.get("source"))
    LOG.append("key_access", {"what": "mnemonic.generate", "words": words,
                              "source": (params.get("source") or {}).get("kind")})
    return {"mnemonic": m, "words": len(m.split()), "language": "english"}


def _m_crypto_generated(params):
    """uol made a new phrase itself (it never comes here); the audit log says so."""
    LOG.append("key_access", {"what": "mnemonic.generate", "words": int(params.get("words", 12)),
                              "source": (params.get("source") or {}).get("kind")})
    return {}


def _m_crypto_validate(params):
    m = params.get("mnemonic", "")
    ok = uol_crypto.validate_mnemonic(m)
    return {"valid": ok, "words": len(m.split())}


def _m_wallet_derive(params):
    acct = uol_crypto.derive_account(
        params["mnemonic"], params["chain"], params.get("path"), params.get("passphrase", "")
    )
    LOG.append("key_access", {"what": "derive", "chain": acct["chain"], "path": acct["path"],
                              "address": acct["address"]})
    # the key (a handle in uol-signer, or the reference's bytes) never crosses the boundary
    acct.pop("key", None)
    return acct


def _m_wallet_derive_many(params):
    out = []
    for target in params["targets"]:
        acct = uol_crypto.derive_account(
            params["mnemonic"], target["chain"], target.get("path"), params.get("passphrase", "")
        )
        acct.pop("key", None)
        out.append(acct)
    return {"accounts": out}


def _m_crypto_sign(params):
    """A message, signed the way the chain's wallets sign one (uol_message):
    never as a bare digest, which could be a transaction's."""
    import uol_message
    out = uol_message.sign(params["mnemonic"], params["chain"], params["payload_hex"], params.get("path"))
    LOG.append("sign", {"chain": params["chain"], "scheme": out["scheme"], "address": out["address"],
                        "payload_sha256": __import__("hashlib").sha256(
                            bytes.fromhex(out["message_hex"])).hexdigest()})
    return out


def _m_crypto_sign_typed(params):
    """EIP-712 typed data, read and checked before it is signed (uol_typed)."""
    import uol_typed
    out = uol_typed.sign(params["mnemonic"], params["chain"], params["typed_data"], params.get("opts") or {})
    LOG.append("sign", {"chain": params["chain"], "scheme": "eip712", "address": out["address"],
                        "primary_type": out["primary_type"], "digest": out["digest"],
                        "approval": out["approval"]})
    return out


def _airgap():
    if os.environ.get("UOL_AIRGAP"):
        raise RuntimeError("UOL-AIRGAP-001: this run is airgapped, so no node call is allowed")


def _m_node_call(params):
    _airgap()
    LOG.append("rpc", {"method": params["method"], "urls": params["urls"]})
    # the egress rule comes first, inside uol_rpc, so a hosted provider is
    # refused by name even when the rest of the call is incomplete
    return uol_rpc.call_with_fallback(
        params.get("chain"), params["urls"], params["method"], params.get("params", []),
        float(params.get("timeout", 5.0)), params.get("network"),
    )


def _m_node_quorum(params):
    _airgap()
    LOG.append("rpc", {"method": "quorum:" + params["method"], "urls": params["urls"]})
    for url in params["urls"]:
        uol_rpc.check_url(url)  # the egress rule first, as for every node call
    return uol_mesh.quorum(
        params["chain"], params.get("network"), params["urls"], params["method"], params.get("params", []),
        float(params.get("timeout", 5.0)),
    )


def _m_node_balance(params):
    _airgap()
    LOG.append("rpc", {"method": "balance", "chain": params["chain"], "urls": params["urls"]})
    return uol_rpc.balance(
        params["chain"], params["address"], params["urls"], float(params.get("timeout", 5.0)),
        params.get("network"),
    )


def _chainstate(params, what):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": what, "chain": params["chain"], "urls": params["urls"]})
    return float(params.get("timeout", 5.0))


def _m_node_tip(params):
    timeout = _chainstate(params, "tip")
    return uol_chainstate.tip(params["chain"], params["urls"], timeout)


def _m_node_reorg(params):
    timeout = _chainstate(params, "reorg")
    out = uol_chainstate.reorg(params["chain"], params["urls"], params["record"], timeout)
    if out["reorged"]:
        LOG.append("reorg", {"chain": params["chain"], "depth": out["depth"],
                             "common_height": out["common_height"], "old_tip": out["old_tip"]})
    return out


def _m_node_health(params):
    timeout = _chainstate(params, "health")
    return uol_chainstate.health(params["chain"], params["urls"], timeout)


def _m_node_inspect(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "inspect", "chain": params["chain"], "urls": params["urls"]})
    return uol_bytecode.inspect(params["chain"], params["address"], params["urls"],
                                float(params.get("timeout", 5.0)), params.get("network"))


def _m_node_inclusion(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "inclusion", "chain": params["chain"], "txid": params["txid"]})
    return uol_spv.inclusion(params["chain"], params["urls"], params["txid"],
                             float(params.get("timeout", 10.0)), params.get("network"),
                             params.get("checkpoint"))


def _m_node_inclusion_evm(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "inclusion", "chain": params["chain"], "txid": params["txid"]})
    return uol_evmproof.inclusion(params["chain"], params["urls"], params["txid"], float(params.get("timeout", 10.0)),
                                  params.get("network"), params.get("anchor"))


def _m_node_signatures(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "signatures", "chain": params["chain"], "urls": params["urls"]})
    return uol_sigcheck.check(params["chain"], params["urls"], params["txids"], float(params.get("timeout", 5.0)),
                              params.get("network"))


def _m_node_exposure(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "exposure", "chain": params["chain"], "urls": params["urls"]})
    return uol_exposure.evm(params["chain"], params["urls"], params["addresses"], float(params.get("timeout", 5.0)),
                            params.get("network"))


def _m_node_inclusion_sol(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "inclusion", "chain": params["chain"], "txid": params["txid"]})
    return uol_solproof.inclusion(params["chain"], params["urls"], params["txid"], float(params.get("timeout", 10.0)),
                                  params.get("network"))


def _m_node_account_proof(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "account_proof", "chain": params["chain"], "address": params["address"]})
    return uol_mpt.account_proof(params["chain"], params["urls"], params["address"], params.get("slots") or [],
                                 float(params.get("timeout", 10.0)), params.get("network"), params.get("anchor"))


def _m_beacon_light_client(params):
    _airgap()
    for url in params["urls"]:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "light_client", "chain": params["chain"], "checkpoint": params["checkpoint"]})
    return uol_beacon.light_client(params["urls"], params["checkpoint"], int(params["slots_per_period"]),
                                   float(params.get("timeout", 10.0)), params.get("start_period"))


def _m_abi_read(params):
    _airgap()
    LOG.append("rpc", {"method": "read_contract", "chain": params["chain"], "address": params["address"],
                       "signature": params["signature"]})
    return uol_abi.read(params["chain"], params["urls"], params["address"], params["signature"], params.get("args"),
                        float(params.get("timeout", 5.0)), params.get("network"))


def _m_abi_events(params):
    _airgap()
    LOG.append("rpc", {"method": "events", "chain": params["chain"], "address": params["address"],
                       "signature": params["signature"]})
    return uol_abi.events(params["chain"], params["urls"], params["address"], params["signature"],
                          params.get("from"), params.get("to"), float(params.get("timeout", 10.0)),
                          params.get("network"))


def _m_node_watch(params):
    _airgap()
    rows = []
    if "address" in params:
        # a read by address: nothing is derived and no key is ever touched
        for target in params["targets"]:
            rows.append(uol_rpc.balance(
                target["chain"], params["address"], target["urls"], float(params.get("timeout", 5.0)),
                target.get("network"),
            ))
        return {"balances": rows}
    for target in params["targets"]:
        acct = uol_crypto.derive_account(params["mnemonic"], target["chain"], target.get("path"))
        bal = uol_rpc.balance(
            target["chain"], acct["address"], target["urls"], float(params.get("timeout", 5.0)),
            target.get("network"),
        )
        bal["path"] = acct["path"]
        rows.append(bal)
    return {"balances": rows}


def _m_tx_build(params):
    chain = uol_crypto.normalize_chain(params["chain"])
    urls = params.get("urls") or []
    if isinstance(params["mnemonic"], list) and uol_crypto.family_of(chain) != "btc":
        raise ValueError("UOL-MUSIG-002: several keys sign together with MuSig2, which is Bitcoin Taproot only")
    if uol_crypto.family_of(chain) == "sol":
        out = uol_sol.build(params["mnemonic"], chain, params["tx"], urls)
    elif uol_crypto.family_of(chain) in ("btc", "ltc", "doge"):
        out = uol_btc.build(params["mnemonic"], chain, params["tx"], urls)
    else:
        out = uol_tx.build(chain, params["mnemonic"], params["tx"], urls)
    LOG.append("sign", {"what": "transaction", "chain": chain, "hash": out.get("hash"),
                        "to": out.get("to"), "value": out.get("value"), "network": out.get("network")})
    return out


def _m_node_tokens(params):
    """The tokens an address holds, from the node's own logs or token accounts."""
    import uol_tokens
    _airgap()
    for url in params.get("urls") or []:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "tokens", "chain": params["chain"], "address": params["address"]})
    return uol_tokens.tokens(params["chain"], params.get("urls") or [], params["address"], params.get("options") or {},
                             params.get("network"))


def _m_node_approvals(params):
    """Who may move an address's tokens: approvals still in force, from the node's own logs."""
    import uol_approvals
    _airgap()
    for url in params.get("urls") or []:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "approvals", "chain": params["chain"], "address": params["address"]})
    return uol_approvals.approvals(params["chain"], params.get("urls") or [], params["address"],
                                   params.get("options") or {}, params.get("network"))


def _m_node_checkup(params):
    """A security checkup of one address: its own code, approvals, unasked tokens."""
    import uol_checkup
    _airgap()
    for url in params.get("urls") or []:
        uol_rpc.check_url(url)
    LOG.append("rpc", {"method": "checkup", "chain": params["chain"], "address": params["address"]})
    return uol_checkup.checkup(params["chain"], params.get("urls") or [], params["address"],
                               params.get("options") or {}, params.get("network"))


def _m_model_ask(params):
    """A local model's answer to a prompt; the log keeps digests, not the text."""
    import uol_model
    _airgap()
    out = uol_model.ask(params["url"], params.get("prompt"), params.get("options") or {})
    LOG.append("ask", {"model": params.get("model"), "url": params["url"],
                       "prompt_sha256": uol_model.digest(params.get("prompt") or ""),
                       "answer_sha256": uol_model.digest(out["text"])})
    return out


def _m_airgap_request(params):
    """Online, with no key: an eth-sign-request (ERC-4527) for an offline signer."""
    import uol_airgap
    _airgap()
    for url in params.get("urls") or []:
        uol_rpc.check_url(url)
    out = uol_airgap.request(params["chain"], params["from"], params.get("tx") or {}, params.get("urls") or [])
    LOG.append("sign_request", {"chain": params["chain"], "from": out["from"], "to": out["to"],
                                "value": out["value"], "request_id": out.get("request_id")})
    return out


def _m_airgap_sign(params):
    """Offline, with no node: sign an eth-sign-request (this runs under --airgap)."""
    import uol_airgap
    out = uol_airgap.sign(params["mnemonic"], params["chain"], params["request"], params.get("tx") or {})
    LOG.append("sign", {"what": "eth-sign-request", "chain": params["chain"], "hash": out["hash"],
                        "to": out["to"], "value": out["value"], "request_id": out.get("request_id")})
    return out


def _m_airgap_attach(params):
    """Join a signature made offline to its request, after checking who signed."""
    import uol_airgap
    out = uol_airgap.attach(params["request"], params["signature"])
    LOG.append("attach", {"hash": out["hash"], "from": out["from"], "request_id": out.get("request_id")})
    return out


def _m_stream_next(params):
    """What is new on a stream's nodes since its cursors (the loop asks again)."""
    import uol_stream
    _airgap()
    targets = params.get("targets") or []
    for t in targets:
        for url in t.get("urls") or []:
            uol_rpc.check_url(url)
    opts = params.get("options") or {}
    if not params.get("cursors") or not any(params["cursors"]):
        LOG.append("rpc", {"method": "stream", "kind": opts.get("kind"),
                           "chains": [t.get("chain") for t in targets]})
    return uol_stream.next_items(targets, params.get("cursors") or [None] * len(targets), opts,
                                 float(params.get("wait", 0)), int(params.get("most", 1)))


def _m_wallet_rotate(params):
    """Key rotation: the proof that both keys sign "old to new", and the signed
    sweep. Nothing is sent; the program broadcasts the sweep if it chooses."""
    import uol_rotate
    _airgap()
    chain = uol_crypto.normalize_chain(params["chain"])
    urls = params.get("urls") or []
    for url in urls:
        uol_rpc.check_url(url)
    out = uol_rotate.rotate(params["old"], params["new"], chain, params.get("opts") or {}, urls)
    LOG.append("key_access", {"what": "rotate", "chain": chain, "from": out["from"], "to": out["to"]})
    LOG.append("sign", {"what": "rotation", "chain": chain, "hash": out["tx"].get("hash"), "from": out["from"],
                        "to": out["to"], "value": out["tx"].get("value"), "network": out["tx"].get("network")})
    return out


def _m_wallet_verify_rotation(params):
    """Check a rotation proof offline, from public data only."""
    import uol_rotate
    return uol_rotate.verify(params.get("proof"))


def _m_psbt_create(params):
    """An unsigned PSBT, built online with no key (the air-gapped workflow)."""
    _airgap()
    chain = uol_crypto.normalize_chain(params["chain"])
    for url in params.get("urls") or []:
        uol_rpc.check_url(url)
    out = uol_psbt.create(chain, params["from"], params["tx"], params.get("urls") or [])
    LOG.append("psbt", {"what": "create", "chain": chain, "from": out["from"], "to": out["to"],
                        "value": out["value"], "fee": out["fee"]})
    return out


def _m_psbt_sign(params):
    """Sign a PSBT offline: no node is asked anything, so this runs under --airgap."""
    chain = uol_crypto.normalize_chain(params["chain"])
    out = uol_psbt.sign(params["mnemonic"], chain, params["psbt"], params.get("tx") or {})
    LOG.append("sign", {"what": "psbt", "chain": chain, "hash": out.get("hash"), "fee": out["fee"],
                        "outputs": out["outputs"], "complete": out["complete"]})
    return out


def _m_frost_round(params):
    """One signer's FROST round on a PSBT, offline: this runs under --airgap."""
    chain = uol_crypto.normalize_chain(params["chain"])
    rounds = {"nonce": uol_frost_psbt.nonce_round, "sign": uol_frost_psbt.sign_round}
    if params.get("round") not in rounds:
        raise ValueError("UOL-FROST-002: a FROST round is \"nonce\" (round 1) or \"sign\" (round 2)")
    out = rounds[params["round"]](params["share"], chain, params["psbt"], params.get("tx") or {})
    LOG.append("sign", {"what": "frost-" + params["round"], "chain": chain, "signer": out.get("identifier"),
                        "hash": out.get("hash"), "fee": out.get("fee"), "complete": out.get("complete")})
    return out


def _m_frost_deal(params):
    out = uol_frost.deal(params["chain"], params["threshold"], params["count"], params["dir"])
    LOG.append("frost", {"what": "deal", "chain": out["chain"], "address": out["address"],
                         "threshold": out["threshold"], "count": out["count"]})
    return out


def _m_node_wait(params):
    _airgap()
    chain = uol_crypto.normalize_chain(params["chain"])
    for url in params.get("urls") or []:
        uol_rpc.check_url(url)
    return uol_wait.wait(chain, params.get("urls") or [], params["tx_hash"], params.get("confirmations", 1),
                         params.get("seconds", 60), params.get("network"))


def _m_node_send_raw(params):
    _airgap()
    chain = (params.get("chain") or "").lower()
    LOG.append("broadcast", {"chain": chain, "raw_sha256": __import__("hashlib").sha256(
        params["raw_tx"].encode()).hexdigest()})
    if uol_crypto.family_of(chain) == "sol":
        # the node's own chain (sol-local for a local validator) names whom to ask
        return uol_sol.send_raw(
            params["urls"], params["raw_tx"], params.get("expect_chain") or chain, float(params.get("timeout", 20.0))
        )
    if uol_crypto.family_of(chain) == "btc":
        return uol_btc.send_raw(
            params["urls"], params["raw_tx"], params.get("expect_chain"), float(params.get("timeout", 15.0))
        )
    return uol_tx.send_raw(
        params["urls"], params["raw_tx"], params.get("expect_chain_id"), float(params.get("timeout", 10.0))
    )


def _m_node_probe(params):
    _airgap()
    return uol_rpc.probe(params["urls"], float(params.get("timeout", 3.0)))


def _m_audit_curve(params):
    return uol_audit.audit(params["curve"])


METHODS = {
    "node.tokens": _m_node_tokens,
    "node.approvals": _m_node_approvals,
    "node.checkup": _m_node_checkup,
    "model.ask": _m_model_ask,
    "airgap.request": _m_airgap_request,
    "airgap.sign": _m_airgap_sign,
    "airgap.attach": _m_airgap_attach,
    "stream.next": _m_stream_next,
    "wallet.rotate": _m_wallet_rotate,
    "wallet.verify_rotation": _m_wallet_verify_rotation,
    "health": _m_health,
    "crypto.mnemonic": _m_crypto_mnemonic,
    "crypto.generated": _m_crypto_generated,
    "crypto.validate": _m_crypto_validate,
    "crypto.sign": _m_crypto_sign,
    "crypto.sign_typed": _m_crypto_sign_typed,
    "wallet.derive": _m_wallet_derive,
    "wallet.derive_many": _m_wallet_derive_many,
    "node.call": _m_node_call,
    "node.balance": _m_node_balance,
    "node.watch": _m_node_watch,
    "node.quorum": _m_node_quorum,
    "node.probe": _m_node_probe,
    "tx.build": _m_tx_build,
    "psbt.create": _m_psbt_create,
    "node.tip": _m_node_tip,
    "node.wait": _m_node_wait,
    "node.reorg": _m_node_reorg,
    "node.health": _m_node_health,
    "node.inspect": _m_node_inspect,
    "abi.read": _m_abi_read,
    "abi.events": _m_abi_events,
    "abi.calldata": lambda params: {"data": uol_abi.calldata(params["signature"], params.get("args") or [])},
    "node.inclusion": _m_node_inclusion,
    "zk.verify_groth16": lambda params: uol_bn254.groth16_verify(params["vk"], params["proof"], params["public"]),
    "node.account_proof": _m_node_account_proof,
    "beacon.light_client": _m_beacon_light_client,
    "node.inclusion_evm": _m_node_inclusion_evm,
    "node.inclusion_sol": _m_node_inclusion_sol,
    "node.exposure": _m_node_exposure,
    "node.signatures": _m_node_signatures,
    "psbt.sign": _m_psbt_sign,
    "psbt.combine": lambda params: uol_psbt.combine(params["psbts"]),
    "frost.finalize": lambda params: uol_frost_psbt.finalize(params["group"], uol_crypto.normalize_chain(params["chain"]),
                                                           params["psbt"]),
    "shamir.split": lambda params: uol_slip39.split(params["phrase"], params["threshold"], params["count"],
                                                    params.get("passphrase") or ""),
    "shamir.guardians": lambda params: uol_slip39.guardians(params["phrase"], params["plan"],
                                                            params.get("passphrase") or ""),
    "shamir.combine": lambda params: uol_slip39.combine(params["shares"], params.get("passphrase") or ""),
    "frost.deal": _m_frost_deal,
    "frost.dkg.begin": lambda params: uol_frost_dkg.begin(params["chain"], params["threshold"], params["count"],
                                                         params["identifier"], params["dir"]),
    "frost.dkg.round2": lambda params: uol_frost_dkg.round2(params["dir"], params.get("files") or []),
    "frost.dkg.finish": lambda params: uol_frost_dkg.finish(params["dir"], params.get("files") or []),
    "frost.check": lambda params: uol_frost.check(params["path"]),
    "frost.round": _m_frost_round,
    "musig.key": lambda params: uol_musig.shared_key(uol_crypto.normalize_chain(params["chain"]), params["pubkeys"]),
    "node.send_raw": _m_node_send_raw,
    "audit.curve": _m_audit_curve,
    "indexer.history": lambda params: uol_indexer.history(
        params["chain"], params["address"], params.get("database"),
        int(params.get("limit", 50)), params.get("kinds"), params.get("before")),
    "pkg.sign": lambda params: uol_pkg.sign(
        params["dir"], params["seed"], params["name"], params["version"], params["entry"],
        params.get("registry", "local")),
    "attest.sign": lambda params: uol_attest.sign(params["path"], params["seed"]),
    "attest.verify": lambda params: uol_attest.verify(params["path"], params.get("trust"), bool(params.get("strict_pqc"))),
    "pkg.verify": lambda params: uol_pkg.verify(params["dir"], params.get("trust"), bool(params.get("strict_pqc"))),
    "pcc.certify": lambda params: uol_pcc.certify(params["program"], params["source"], params["name"]),
    "pcc.verify": lambda params: uol_pcc.verify(params["source"], params["proof"]),
    "audit.summary": lambda params: LOG.summary(),
    "audit.export": lambda params: {"path": LOG.write(params.get("path")), **LOG.summary()},
}


def handle(request):
    rid = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}
    fn = METHODS.get(method)
    if fn is None:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown method %r" % method}}
    try:
        return {"jsonrpc": "2.0", "id": rid, "result": fn(params)}
    except Exception as exc:  # noqa: BLE001 - the error text is the program's diagnostic
        # A refusal is a diagnostic with a code, not a Python traceback: the
        # caller prints the code and the message, or catches it with try, so
        # the sidecar does not print it a second time. Set UOL_SIDECAR_DEBUG=1
        # to see it here, with the traceback, when the failure is the sidecar's.
        if os.environ.get("UOL_SIDECAR_DEBUG"):
            print("sidecar: %s failed: %s" % (method, exc), file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32000, "message": "%s: %s" % (type(exc).__name__, exc)}}


def serve_stdio():
    # readline, not iteration: the signer's answers arrive on the same stdin
    # while a request is being handled (uol_signer, UOL_SIGNER=uol)
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            print("sidecar: bad request line: %s" % exc, file=sys.stderr)
            continue
        response = handle(request)
        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


def serve_http(addr: str):
    import http.server
    from urllib.parse import urlsplit

    host, _, port = addr.rpartition(":")
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("sidecar --http must bind loopback, got %r" % host)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            response = handle(json.loads(body or b"{}"))
            payload = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    http.server.HTTPServer((host, int(port)), Handler).serve_forever()


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--http":
        serve_http(sys.argv[2])
    else:
        serve_stdio()
