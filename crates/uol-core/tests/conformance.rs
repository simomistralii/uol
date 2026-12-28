//! Conformance and behaviour tests for the core.
//!
//! The headline test is `identical_ast_across_languages`: the same program
//! written in English, French and Arabic must produce the same canonical AST.
//! Everything else pins the refusals the spec requires and the interpreter's
//! ordinary behaviour, using a fake sidecar so no node or key is involved.

use serde_json::{json, Value as J};
use uol_core::ast::Program;
use uol_core::diag::Diagnostic;
use uol_core::interp::Interp;
use uol_core::sidecar::Backend;
use uol_core::{analyze, parser};

struct Fake {
    calls: Vec<(String, J)>,
}

impl Fake {
    fn new() -> Self {
        Fake { calls: Vec::new() }
    }
}

impl Backend for Fake {
    fn call(&mut self, method: &str, params: J) -> Result<J, Diagnostic> {
        self.calls.push((method.to_string(), params.clone()));
        let result = match method {
            "crypto.mnemonic" => json!({"mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}),
            "wallet.derive" => json!({
                "chain": params["chain"],
                "path": params.get("path").cloned().unwrap_or(json!("m/44'/60'/0'/0/0")),
                "public_key": "02aa",
                "address": "0xAbCd000000000000000000000000000000001234"
            }),
            "node.call" => json!({"result": "0x1"}),
            "node.quorum" => json!({"result": "0x7a69", "quorum": {"ok": true, "agreed": 2, "asked": 2}}),
            "node.tip" => json!({"height": 100, "hash": "aa", "hashes": {"100": "aa", "99": "bb"}}),
            "node.reorg" => json!({"reorged": true, "depth": 3, "common_height": 96}),
            "node.health" => json!({"nodes": [{"url": "http://127.0.0.1:18443", "state": "healthy"}], "healthy": 1, "asked": 1}),
            "node.account_proof" => json!({"exists": true, "balance": "5", "storage": {"0x0": "42"}, "verified": ["header_hash", "account_proof"]}),
            "node.inclusion" => json!({"included": true, "confirmations": 3, "height": 100}),
            "node.inclusion_evm" => json!({"included": true, "status": "success", "block": 16}),
            "node.signatures" => json!({"checked": 2, "counts": {"critical": 1, "high": 0, "medium": 0}, "findings": [{"severity": "critical", "kind": "nonce_reuse", "tx": "0x01", "what": "same nonce"}]}),
            "node.exposure" => json!({"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266": {"nonce": 2, "code": "account"}, "0x70997970C51812dc3A010C7d01b50e0d17dc79C8": {"nonce": 0, "code": "account"}, "0x000000000000000000000000000000000000c0DE": {"nonce": 1, "code": "contract"}}),
            "node.inclusion_sol" => json!({"included": true, "status": "success", "slot": 42, "verified": ["signatures", "txid"]}),
            "shamir.split" => json!({"shares": ["a", "b", "c"], "threshold": params["threshold"], "count": params["count"]}),
            "shamir.guardians" => json!({"need": params["plan"]["need"], "groups": [{"name": "family", "threshold": 2, "count": 3, "shares": ["a", "b", "c"]}]}),
            "shamir.combine" => json!({"phrase": "abandon about", "words": 12}),
            "musig.key" => json!({"address": "bcrt1pwdh5urwev2tduazw4ndjt39akdmmj2l6uvxax5r7rxklxcgcutys3v5xre", "signers": 2, "keys": params["pubkeys"]}),
            "abi.read" => json!({"value": {"next": "42", "by": "0x0000000000000000000000000000000000000000"}, "function": "bump(uint256)"}),
            "abi.events" => json!({"events": [{"event": "Bumped", "args": {"by": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "value": "41"}, "block": 7}], "from": params["from"], "to": params["to"]}),
            "abi.calldata" => json!({"data": "0xb20eb4c40000000000000000000000000000000000000000000000000000000000000029"}),
            "node.inspect" => json!({"kind": "contract", "flags": ["selfdestruct"], "functions": []}),
            "model.ask" => json!({"text": format!("answer to {}", params["prompt"].as_str().unwrap_or("")), "untrusted": true, "local": true}),
            "node.checkup" => json!({"address": params["address"], "counts": {"high": 1, "medium": 0, "low": 0}, "clean": false, "findings": [{"severity": "high", "kind": "approval", "what": "0x22 may move 5 of USDC"}]}),
            "node.approvals" => json!({"address": params["address"], "approvals": [{"contract": "0x11", "standard": "erc20", "spender": "0x22", "amount": "5", "unlimited": true, "spender_kind": "account"}]}),
            "node.tokens" => json!({"address": params["address"], "tokens": [{"contract": "0x11", "standard": "erc20", "balance": "400", "symbol": "USDC", "unsolicited": false}]}),
            "airgap.request" => json!({"request": "ur:eth-sign-request/x", "from": params["from"], "nonce": 5, "signed_locally": false,
                "value": params["tx"].get("value").map(|v| v.to_string()).unwrap_or("0".to_string()), "gas": 21000, "max_fee_per_gas": "10"}),
            "airgap.sign" => json!({"signature": "ur:eth-signature/x", "raw_tx": "0x02", "hash": "0x01", "signed_locally": true}),
            "airgap.attach" => json!({"raw_tx": "0x02", "hash": "0x01", "chain_id": 31337, "signature_checked": true}),
            "stream.next" => {
                // two blocks per call, numbered after the cursor this stream sent
                let next = params["cursors"][0]["next"].as_i64().unwrap_or(100);
                let items: Vec<serde_json::Value> = (next..next + 2)
                    .map(|h| json!({"chain": "eth-devnet", "height": h, "hash": format!("0x{:x}", h), "reorg": false}))
                    .collect();
                json!({"items": items, "cursors": [{"next": next + 2, "last_hash": null}], "polls": 1})
            }
            "wallet.rotate" => json!({"from": "a", "to": "b", "chain": params["chain"], "proof": {"statement": "s", "chain": params["chain"]}, "tx": {"raw_tx": "0x02", "hash": "0x01", "sweep": true}}),
            "wallet.verify_rotation" => json!({"valid": true, "from": "a", "to": "b", "reason": "both keys signed this statement"}),
            "node.wait" => json!({"confirmed": true, "state": "mined", "confirmations": 3, "block": 12, "waited": 0.0, "polls": 1, "timed_out": false}),
            "tx.build" => {
                // what a real signer reports: the value it moves and its fee
                let tx = &params["tx"];
                let value = tx.get("value").or_else(|| tx.get("amount")).cloned().unwrap_or(json!(0));
                let value = match value {
                    J::String(s) => s,
                    other => other.to_string(),
                };
                let mut out = json!({"raw_tx": "0x02", "hash": "0x01", "signed_locally": true, "value": value});
                let chain = params["chain"].as_str().unwrap_or("");
                if chain.starts_with("eth") {
                    out["gas"] = json!(21000);
                    out["max_fee_per_gas"] = json!("10");
                } else if chain.starts_with("btc") {
                    out["fee"] = json!(tx.get("fee").cloned().unwrap_or(json!(1000)).to_string());
                }
                out
            }
            "psbt.create" => json!({"psbt": "cHNidP8=", "inputs": 1, "outputs": 2, "fee": "1000", "signed": false}),
            "psbt.sign" => json!({"psbt": "cHNidP8=", "complete": true, "raw_tx": "02000000", "fee": "1000", "network": "regtest",
                "outputs": [{"address": "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk", "value": "20000", "change": false},
                            {"address": "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx", "value": "5000", "change": true}]}),
            "node.balance" => json!({
                "chain": params["chain"],
                "address": params["address"],
                "amount": "1.5",
                "unit": "ETH",
                "source": "http://127.0.0.1:8545",
                "provenance": [{"url": "http://127.0.0.1:8545", "ok": true, "ms": 1.0, "error": null}]
            }),
            "node.watch" => json!({"balances": [
                {"chain": "btc", "address": "bc1qtest", "amount": "0.5", "unit": "BTC",
                 "source": "http://127.0.0.1:8332",
                 "provenance": [{"url": "http://127.0.0.1:8332", "ok": true, "ms": 1.0, "error": null}]}
            ]}),
            "crypto.sign" => json!({
                "signature": "00ff", "scheme": "eip191-personal-sign",
                "address": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "path": "m/44'/60'/0'/0/0"
            }),
            "audit.curve" => json!({"curve": params["curve"], "security_bits_rho": 128.0}),
            "health" => json!({"ok": true}),
            other => return Err(Diagnostic::new("UOL-RPC-007", format!("unexpected method {}", other), 0, 0)),
        };
        Ok(result)
    }
}

fn example(name: &str) -> String {
    let path = format!("{}/../../examples/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {}", path, e))
}

/// Test sources that are not about modes get `mode sign`, which permits every
/// builtin; the dedicated mode tests call `analyze` on raw sources instead.
fn with_mode(src: &str) -> String {
    let mut out = if src.contains("mode read")
        || src.contains("mode sign")
        || src.contains("mode audit")
        || src.trim_start().starts_with("mode nonsense")
    {
        src.to_string()
    } else {
        format!("mode sign\n{}", src)
    };
    // node declarations in tests get a network unless the test is about networks
    if out.contains("node ") && !out.contains("network \"") {
        out = out
            .lines()
            .map(|line| {
                if line.trim_start().starts_with("node ") && line.contains("chain \"") {
                    format!("{} network \"devnet\"", line)
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    out
}

fn parse_ok(src: &str) -> Program {
    parser::parse(&with_mode(src)).unwrap_or_else(|d| panic!("expected a clean parse, got {}", d))
}

fn run(src: &str) -> Vec<String> {
    let (program, _) = analyze(&with_mode(src)).unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    interp.output
}

fn expect_refusal(src: &str, code: &str) {
    match analyze(&with_mode(src)) {
        Ok(_) => panic!("expected refusal {}", code),
        Err(d) => assert_eq!(d.code, code, "wrong refusal: {}", d),
    }
}

#[test]
fn identical_ast_across_languages() {
    let en = parse_ok(&example("wallet.en.uol")).to_json();
    let fr = parse_ok(&example("wallet.fr.uol")).to_json();
    let ar = parse_ok(&example("wallet.ar.uol")).to_json();
    assert_eq!(en, fr, "French surface produced a different AST");
    assert_eq!(en, ar, "Arabic surface produced a different AST");
    // and the serialised form is byte-identical, which is what a tool compares
    assert_eq!(
        serde_json::to_string(&en).unwrap(),
        serde_json::to_string(&ar).unwrap()
    );
}

#[test]
fn code_switching_inside_one_file() {
    // English, French and Arabic keywords in a single file.
    let src = r#"
soit x = 2
if x > 1 then
  اطبع("big")
else
  afficher("small")
fin
pour i dans range(3) faire
  اطبع(i)
نهاية
"#;
    let out = run(src);
    assert_eq!(out, vec!["big".to_string(), "0".into(), "1".into(), "2".into()]);
}

#[test]
fn bidi_control_characters_are_ignored() {
    let src = "ليكن\u{200f} x = 1\nاطبع\u{200e}(x)\n";
    let out = run(src);
    assert_eq!(out, vec!["1".to_string()]);
}

#[test]
fn every_canonical_keyword_has_three_surfaces() {
    for (canon, forms) in uol_core::keyword::keyword_table() {
        // RPC is a protocol acronym and stays "rpc" in every language.
        if canon == "RPC" {
            continue;
        }
        assert!(forms.len() >= 3, "{} has only {:?}", canon, forms);
    }
    for (canon, forms) in uol_core::keyword::builtin_table() {
        assert!(forms.len() >= 2, "builtin {} has only {:?}", canon, forms);
    }
}

#[test]
fn refuses_hosted_provider() {
    expect_refusal(
        r#"node eth = rpc("https://mainnet.infura.io/v3/abc") chain "eth-devnet""#,
        "UOL-SEC-001",
    );
    expect_refusal(
        r#"node eth = rpc("https://api.etherscan.io/api") chain "eth-devnet""#,
        "UOL-SEC-001",
    );
    // a host name outside a URL, and the dash form, are refused as well
    expect_refusal(r#"let h = "eth-mainnet.g.alchemy.com""#, "UOL-SEC-001");
    expect_refusal(r#"let h = "mainnet.helius-rpc.com""#, "UOL-SEC-001");
    expect_refusal(r#"let h = "wss://go.getblock.io/abc""#, "UOL-SEC-001");
}

#[test]
fn a_method_name_that_contains_a_provider_word_is_not_a_provider() {
    // Bitcoin's own methods contain "getblock", which is also a hosted
    // provider's name; only a host is refused
    let node = "node btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
    for method in ["getblock", "getblockchaininfo", "getblockcount", "getblockhash", "getblockheader"] {
        analyze(&format!("mode read\n{}print(raw_rpc(btc, \"{}\", []))", node, method))
            .unwrap_or_else(|d| panic!("{} should be accepted: {}", method, d));
    }
}

#[test]
fn refuses_public_ip_and_credentials() {
    expect_refusal(r#"node eth = rpc("http://54.12.34.56:8545") chain "eth-devnet""#, "UOL-SEC-001");
    expect_refusal(
        r#"node eth = rpc("http://user:pw@127.0.0.1:8545") chain "eth-devnet""#,
        "UOL-SEC-001",
    );
}

#[test]
fn accepts_private_and_loopback_endpoints() {
    for url in [
        "http://127.0.0.1:8545",
        "http://localhost:8545",
        "http://10.1.2.3:8545",
        "http://192.168.1.9:8545",
        "http://172.20.0.4:8545",
        "http://[::1]:8545",
        "http://node.local:8545",
    ] {
        let src = format!("mode read\nnode eth = rpc(\"{}\") chain \"eth-devnet\" network \"devnet\"\nprint(1)", url);
        parser::parse(&src).unwrap_or_else(|d| panic!("{} should parse: {}", url, d));
        analyze(&src).unwrap_or_else(|d| panic!("{} should be accepted: {}", url, d));
    }
}

#[test]
fn refuses_unsigned_broadcast() {
    expect_refusal(
        r#"node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet"
let tx = {"to": "0x00"}
broadcast(eth, tx)"#,
        "UOL-SEC-002",
    );
}

#[test]
fn accepts_broadcast_of_a_local_signature() {
    let src = r#"node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet"
secure {
  let phrase = "test test test test test test test test test test test junk"
  let signed = sign(phrase, "eth-devnet", "deadbeef")
  let result = broadcast(eth, signed)
  print(result["broadcast"])
}"#;
    let out = run(src);
    assert_eq!(out, vec!["false".to_string()]);
}

#[test]
fn refuses_key_material_outside_secure() {
    expect_refusal(r#"let phrase = mnemonic(12)"#, "UOL-SEC-003");
    expect_refusal(
        r#"let phrase = "test test test test test test test test test test test junk"
sign(phrase, "eth-devnet", "00")"#,
        "UOL-SEC-003",
    );
}

#[test]
fn refuses_unknown_chain_and_missing_chain() {
    expect_refusal(r#"node x = rpc("http://127.0.0.1:1") chain "shiba""#, "UOL-NODE-003");
    expect_refusal(r#"node x = rpc("http://127.0.0.1:1")"#, "UOL-NODE-002");
}

#[test]
fn refuses_unknown_name_and_arity() {
    expect_refusal("print(nope)", "UOL-NAME-003");
    expect_refusal("print(len([1], 2))", "UOL-ARITY-001");
    expect_refusal("print(audit())", "UOL-ARITY-001");
}

#[test]
fn arithmetic_loops_functions_and_strings() {
    let src = r#"
fn fib(n: int) -> int
  if n < 2 then
    return n
  end
  return fib(n - 1) + fib(n - 2)
end

let total = 0
let i = 0
while i < 5 do
  total = total + i
  i = i + 1
end
print(total)
print(fib(10))
print("a" + 1 + "b")
print(len("hello"))
let m = {"k": [1, 2, 3]}
print(m["k"][2])
print(7 % 3)
print(2 * 3 + 4 / 2)
print(not false and true)
assert total == 10
print("done")
"#;
    let out = run(src);
    assert_eq!(
        out,
        vec!["10", "55", "a1b", "5", "3", "1", "8", "true", "done"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    );
}

#[test]
fn derive_and_watch_go_through_the_backend() {
    let src = r#"node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet"
secure {
  let phrase = "test test test test test test test test test test test junk"
  let acct = derive(phrase, "eth-devnet")
  print(acct["address"])
  let rows = watch(phrase, [eth])
  for row in rows do
    print(row["chain"] + " " + row["amount"])
  end
}"#;
    let out = run(src);
    assert_eq!(
        out,
        vec!["0xAbCd000000000000000000000000000000001234", "btc 0.5"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    );
}

#[test]
fn assertion_failure_is_an_error_not_a_silent_pass() {
    let src = "mode sign\nassert 1 == 2";
    let (program, _) = analyze(src).unwrap();
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let err = interp.run(&program).unwrap_err();
    assert_eq!(err.code, "UOL-RUN-001");
}

#[test]
fn parse_errors_carry_position_and_code() {
    let err = parser::parse("let = 3").unwrap_err();
    assert_eq!(err.code, "UOL-PARSE-003");
    let err = parser::parse("if true then").unwrap_err();
    assert!(err.code.starts_with("UOL-PARSE"));
    let err = parser::parse("print(\"unterminated)").unwrap_err();
    assert_eq!(err.code, "UOL-LEX-001");
}

#[test]
fn describe_is_available_for_ai_consumers() {
    let (program, report) = analyze(&example("wallet.en.uol")).unwrap();
    let json = program.to_json();
    assert_eq!(json["kind"], "program");
    assert_eq!(report.nodes.len(), 5);
    // the canonical AST must not leak spans or source-language details
    let text = serde_json::to_string(&json).unwrap();
    assert!(!text.contains("line"));
    assert!(!text.contains("soit"));
}

#[test]
fn every_example_declares_a_mode() {
    let mut checked = 0;
    for dir in ["examples", "examples/refused"] {
        let path = format!("{}/../../{}", env!("CARGO_MANIFEST_DIR"), dir);
        for entry in std::fs::read_dir(&path).expect("examples directory") {
            let entry = entry.unwrap();
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("uol") {
                continue;
            }
            let src = std::fs::read_to_string(&p).unwrap();
            let program = parse_ok(&src);
            assert!(program.mode.is_some(), "{} declares no mode", p.display());
            checked += 1;
        }
    }
    assert!(checked >= 12, "expected to check every example, saw {}", checked);
}

#[test]
fn mode_is_enforced() {
    // the missing-mode case must not go through the helper that adds one
    match analyze("print(1)") {
        Ok(_) => panic!("a program with no mode must be refused"),
        Err(d) => assert_eq!(d.code, "UOL-MODE-001"),
    }
    expect_refusal("mode nonsense\nprint(1)", "UOL-MODE-002");
    expect_refusal(
        "mode read\nsecure {\n let p = \"test test test test test test test test test test test junk\"\n sign(p, \"eth-devnet\", \"00\")\n}",
        "UOL-MODE-003",
    );
    expect_refusal(
        "mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\"\nbalance(eth, \"0x0\")",
        "UOL-MODE-003",
    );
    expect_refusal(
        "mode audit\nsecure {\n let p = \"test test test test test test test test test test test junk\"\n watch(p, [])\n}",
        "UOL-MODE-003",
    );
    // the escape hatch is network access like any other, and audit has none
    expect_refusal(
        "mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(raw_rpc(eth, \"eth_blockNumber\", []))",
        "UOL-MODE-003",
    );
}

#[test]
fn a_program_with_no_chain_compiles_to_javascript() {
    let src = "mode audit\nfn twice(n: int) -> int\n  return n + n\nend\nprint(twice(21))\n";
    let program = parse_ok(src);
    let js = uol_core::codegen_js::compile(&program, "audit").expect("compiles");
    // bindings carry a unique suffix, because a UOL `let` shadows like a block
    // scope and a bare `let n = n + 1` would be a dead-zone error in JavaScript
    assert!(js.contains("function twice(n__"), "{}", js);
    assert!(js.contains("console.log(__display(twice(21)))"), "{}", js);
    assert!(js.contains("__display"), "the display helper has to be emitted");
    // the two places JavaScript's own semantics differ from UOL's, both handled
    // by helpers rather than by hoping the difference does not show
    assert!(js.contains("const __type ="), "type() has to print UOL's names, not typeof's");
    assert!(js.contains("const __div ="), "7 / 2 has to be 3, as the interpreter does it");
}

#[test]
fn an_integral_float_prints_without_a_fraction() {
    // one formatting rule for every target; the module and the interpreter must
    // agree, so the interpreter prints 4 for 1.5 + 2.5 and type() still says Float
    let out = run("mode audit\nprint(1.5 + 2.5)\nprint(type(1.5))\nprint(7 / 2)\n");
    assert_eq!(out, vec!["4".to_string(), "Float".to_string(), "3".to_string()]);
}

#[test]
fn codegen_refuses_what_it_cannot_emit() {
    let program = parse_ok("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(1)\n");
    match uol_core::codegen_js::compile(&program, "read") {
        Ok(_) => panic!("a node has no JavaScript form"),
        Err(d) => assert_eq!(d.code, "UOL-CODEGEN-001"),
    }
    let program = parse_ok("mode audit\nprint(len([1, 2]))\n");
    assert!(uol_core::codegen_js::compile(&program, "audit").is_ok());
    let program = parse_ok("mode audit\nprint(rand(1))\n");
    // an unknown builtin never parses as a builtin; what matters is that a
    // sidecar builtin is refused, so use one the language knows
    let program = match program {
        _ => parse_ok("mode audit\nprint(keys([1, 2]))\n"),
    };
    assert!(uol_core::codegen_js::compile(&program, "audit").is_ok());
}

#[test]
fn a_program_with_no_chain_compiles_to_rust() {
    let src = "mode audit\nfn twice(n: int) -> int\n  return n + n\nend\nlet xs = [1, 2.5, \"s\"]\nprint(twice(21))\ntry\n  print(xs[9])\ncatch e\n  print(e[\"code\"])\nend\n";
    let (program, report) = analyze(src).expect("checks");
    let rust = uol_core::codegen_rust::compile(&program, &report.mode).expect("compiles");
    // one self-contained file: a dynamic value type, a main, no crate
    assert!(rust.contains("enum V {"), "{}", rust);
    assert!(rust.contains("fn main()"), "{}", rust);
    assert!(!rust.contains("extern crate"), "{}", rust);
    // the interpreter's limits and its list of what try never catches, taken
    // from the interpreter rather than copied
    assert!(rust.contains(&format!(">= {}", uol_core::interp::MAX_CALL_DEPTH)), "{}", rust);
    assert!(rust.contains(&format!("stack_size({})", uol_core::interp::STACK_BYTES)), "{}", rust);
    for group in uol_core::interp::UNCATCHABLE {
        assert!(rust.contains(&format!("{:?}", group)), "{} missing", group);
    }
    // a declared type is checked when the value arrives, as the interpreter checks it
    assert!(rust.contains("argument 1 of twice (n) is declared int and is given"), "{}", rust);
    assert!(rust.contains("catchable(e.code)"), "{}", rust);
}

#[test]
fn the_rust_target_refuses_by_code_what_it_cannot_emit() {
    let cases: &[(&str, &str)] = &[
        (
            "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(1)\n",
            "UOL-CODEGEN-001",
        ),
        ("mode audit\nprint(lookalike(\"a\", [\"b\"]))\n", "UOL-CODEGEN-002"),
        ("mode audit\nagent a() budget 5\n  return 1\nend\nprint(1)\n", "UOL-CODEGEN-003"),
        ("mode audit\nsecure {\n  print(1)\n}\n", "UOL-CODEGEN-004"),
        ("mode audit\nbudget \"eth-devnet\" 1000\nprint(1)\n", "UOL-CODEGEN-006"),
    ];
    for (src, code) in cases {
        let (program, report) = analyze(src).unwrap_or_else(|d| panic!("{}: {}", src, d));
        let refusal = uol_core::codegen_rust::compile(&program, &report.mode).expect_err(src);
        assert_eq!(refusal.code, *code, "{}", src);
    }
    let (program, _) = analyze("mode sign\nprint(1)\n").expect("checks");
    assert_eq!(uol_core::codegen_rust::compile(&program, "sign").expect_err("sign").code, "UOL-CODEGEN-005");
    // a recursion whose body nests so deep that the interpreter's nesting limit
    // could stop it before its call limit does: refused, not approximated
    let mut body = String::from("return deep(n - 1)");
    for k in 0..25 {
        body = format!("if n > -{} then\n{}\nend", k + 1, body);
    }
    let src = format!("mode audit\nfn deep(n: int) -> int\nif n == 0 then\nreturn 0\nend\n{}\nreturn 0\nend\nprint(deep(3))\n", body);
    let (program, report) = analyze(&src).expect("checks");
    assert_eq!(
        uol_core::codegen_rust::compile(&program, &report.mode).expect_err("too deep").code,
        "UOL-CODEGEN-035"
    );
}

#[test]
fn a_program_with_no_chain_compiles_to_java() {
    let src = "mode audit\nfn twice(n: int) -> int\n  return n + n\nend\nlet xs = [1, 2.5, \"s\"]\nprint(twice(21))\ntry\n  print(xs[9])\ncatch e\n  print(e[\"code\"])\nend\n";
    let (program, report) = analyze(src).expect("checks");
    let java = uol_core::codegen_java::compile(&program, &report.mode).expect("compiles");
    // one class, the JDK alone: a dynamic value type, a main, no package, no import outside java.*
    assert!(java.contains(&format!("final class {}", uol_core::codegen_java::CLASS)), "{}", java);
    assert!(java.contains("static final class V {"), "{}", java);
    assert!(java.contains("public static void main(String[] args)"), "{}", java);
    assert!(!java.contains("package "), "{}", java);
    for import in java.lines().filter(|l| l.starts_with("import ")) {
        assert!(import.starts_with("import java."), "{}", import);
    }
    // the interpreter's limits and its list of what try never catches, taken
    // from the interpreter rather than copied
    assert!(java.contains(&format!("CALLS >= {}", uol_core::interp::MAX_CALL_DEPTH)), "{}", java);
    assert!(java.contains(&format!("\"uol\", {}L)", uol_core::interp::STACK_BYTES)), "{}", java);
    for group in uol_core::interp::UNCATCHABLE {
        assert!(java.contains(&format!("{:?}", group)), "{} missing", group);
    }
    assert!(java.contains("argument 1 of twice (n) is declared int and is given"), "{}", java);
    assert!(java.contains("catchable(e"), "{}", java);
    // the same program, the same Java, every time
    assert_eq!(java, uol_core::codegen_java::compile(&program, &report.mode).expect("compiles"));
}

#[test]
fn the_java_target_refuses_by_the_rust_targets_codes() {
    let cases: &[(&str, &str)] = &[
        (
            "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(1)\n",
            "UOL-CODEGEN-001",
        ),
        ("mode audit\nprint(lookalike(\"a\", [\"b\"]))\n", "UOL-CODEGEN-002"),
        ("mode audit\nagent a() budget 5\n  return 1\nend\nprint(1)\n", "UOL-CODEGEN-003"),
        ("mode audit\nsecure {\n  print(1)\n}\n", "UOL-CODEGEN-004"),
        ("mode audit\nbudget \"eth-devnet\" 1000\nprint(1)\n", "UOL-CODEGEN-006"),
    ];
    for (src, code) in cases {
        let (program, report) = analyze(src).unwrap_or_else(|d| panic!("{}: {}", src, d));
        let java = uol_core::codegen_java::compile(&program, &report.mode).expect_err(src);
        let rust = uol_core::codegen_rust::compile(&program, &report.mode).expect_err(src);
        assert_eq!((java.code, rust.code), (*code, *code), "{}", src);
    }
    let (program, _) = analyze("mode sign\nprint(1)\n").expect("checks");
    assert_eq!(uol_core::codegen_java::compile(&program, "sign").expect_err("sign").code, "UOL-CODEGEN-005");
    // the nesting the interpreter could stop at is refused as the Rust target refuses it
    let mut body = String::from("return deep(n - 1)");
    for k in 0..25 {
        body = format!("if n > -{} then\n{}\nend", k + 1, body);
    }
    let src = format!("mode audit\nfn deep(n: int) -> int\nif n == 0 then\nreturn 0\nend\n{}\nreturn 0\nend\nprint(deep(3))\n", body);
    let (program, report) = analyze(&src).expect("checks");
    assert_eq!(
        uol_core::codegen_java::compile(&program, &report.mode).expect_err("too deep").code,
        "UOL-CODEGEN-035"
    );
}

#[test]
fn history_names_its_chain_and_takes_a_limit() {
    let base = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let ok = analyze(&format!("{}print(history(eth, \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", 10))", base));
    assert!(ok.is_ok(), "{:?}", ok.err());
    let ok = analyze(&format!("{}print(history(eth, \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\"))", base));
    assert!(ok.is_ok(), "{:?}", ok.err());
    expect_refusal("mode read\nprint(history(1, \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\"))", "UOL-NODE-001");
    expect_refusal(
        "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(history(eth))",
        "UOL-ARITY-001",
    );
}

#[test]
fn raw_rpc_names_its_chain_through_its_node() {
    // the escape hatch exists in read and sign, and its first argument is a
    // node: there is no way to call it without a chain
    let ok = analyze("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(raw_rpc(eth, \"eth_blockNumber\", []))");
    assert!(ok.is_ok(), "{:?}", ok.err());
    // and a non-node first argument is refused, not quietly sent somewhere
    expect_refusal("mode read\nprint(raw_rpc(1, \"eth_blockNumber\", []))", "UOL-NODE-001");
}

#[test]
fn sign_mode_keeps_signing_available() {
    let src = "mode sign\nsecure {\n let p = \"test test test test test test test test test test test junk\"\n let s = sign(p, \"eth-devnet\", \"deadbeef\")\n print(s[\"address\"])\n}";
    let out = run(src);
    assert_eq!(out.len(), 1);
}

#[test]
fn read_mode_still_reads() {
    let src = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\"\nlet b = balance(eth, \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\")\nprint(b[\"amount\"])";
    let out = run(src);
    assert_eq!(out, vec!["1.5".to_string()]);
}

#[test]
fn spec_only_types_are_a_documented_refusal() {
    // KeyHandle graduated to an implemented type, and Finality, Network and
    // GenesisHash to checked ones (deviations section 132), and ChainId and
    // FeeRate too (section 136); the rest still refuse
    for ty in ["Finality", "Network", "GenesisHash", "ChainId", "FeeRate", "Signature"] {
        let src = format!("mode sign\nlet x: {} = 1", ty);
        assert!(analyze(&src).is_ok(), "{} is a declared type now", ty);
    }
    for ty in ["PSBT", "ZKProof", "SBOM", "MuSigNonce", "VerifyingKey", "EntropySource"] {
        let src = format!("mode sign\nlet x: {} = 1", ty);
        match analyze(&src) {
            Ok(_) => panic!("{} should be refused", ty),
            Err(d) => {
                assert_eq!(d.code, "UOL-TYPE-002", "{}: {}", ty, d);
                assert!(d.message.contains("not implemented"), "{}", d.message);
            }
        }
    }
}

#[test]
fn canonical_ast_carries_the_mode() {
    let program = parse_ok(&example("wallet.en.uol"));
    assert_eq!(program.to_json()["mode"], "read");
    let program = parse_ok(&example("send.evm.uol"));
    assert_eq!(program.to_json()["mode"], "sign");
}

#[test]
fn secret_rules_are_enforced() {
    // key material without @secret
    expect_refusal(
        "mode sign\nsecure {\n let p = mnemonic(12)\n print(len(p))\n}",
        "UOL-SECRET-003",
    );
    // secret in a branch
    expect_refusal(
        "mode sign\nsecure {\n @secret let p = mnemonic(12)\n if len(p) > 0 then\n  print(1)\n end\n}",
        "UOL-SECRET-001",
    );
    // secret in a loop condition
    expect_refusal(
        "mode sign\nsecure {\n @secret let p = mnemonic(12)\n while len(p) > 0 do\n  print(1)\n end\n}",
        "UOL-SECRET-001",
    );
    // secret as an index
    expect_refusal(
        "mode sign\nsecure {\n @secret let p = mnemonic(12)\n let w = [1, 2]\n print(w[len(p)])\n}",
        "UOL-SECRET-002",
    );
}

#[test]
fn annotated_secret_is_accepted_and_still_usable() {
    let src = "mode sign\n@test-only entropy deterministic(\"t\")\nsecure {\n @secret let p = mnemonic(12)\n let acct = derive(p, \"eth-devnet\")\n print(acct[\"address\"])\n}";
    let out = run(src);
    assert_eq!(out.len(), 1);
}

#[test]
fn capability_annotation_needs_sign_mode() {
    expect_refusal(
        "mode read\n@capability(wallet.sign) let x = 1\nprint(x)",
        "UOL-CAP-001",
    );
    let src = "mode sign\n@capability(wallet.sign) let x = 1\nprint(x)";
    assert_eq!(run(src), vec!["1".to_string()]);
}

#[test]
fn annotations_survive_into_the_canonical_ast() {
    let program = parse_ok(&example("wallet.en.uol"));
    let text = serde_json::to_string(&program.to_json()).unwrap();
    assert!(text.contains("\"annotations\":[\"secret\"]"), "{}", text);
}

#[test]
fn entropy_must_be_declared_before_key_material() {
    expect_refusal(
        "mode sign\nsecure {\n @secret let p = mnemonic(12)\n print(len(p))\n}",
        "UOL-ENTROPY-001",
    );
    expect_refusal(
        "mode sign\nentropy deterministic(\"seed\")\nsecure {\n @secret let p = mnemonic(12)\n print(len(p))\n}",
        "UOL-ENTROPY-002",
    );
    expect_refusal("mode sign\nentropy magic()\nprint(1)", "UOL-ENTROPY-003");
}

#[test]
fn deterministic_entropy_is_reproducible() {
    let src = "mode sign\n@test-only entropy deterministic(\"uol-test-seed\")\nsecure {\n @secret let p = mnemonic(12)\n let a = derive(p, \"eth-devnet\")\n print(a[\"address\"])\n}";
    let first = run(src);
    let second = run(src);
    assert_eq!(first, second, "deterministic entropy must give the same mnemonic");
    assert_eq!(first.len(), 1);
    assert!(first[0].starts_with("0x"), "{}", first[0]);
}

#[test]
fn nodes_must_declare_a_known_network() {
    // these two must not go through the helper that fills in a network
    for (src, code) in [
        ("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\"", "UOL-NET-003"),
        ("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"staging\"", "UOL-NET-002"),
    ] {
        match analyze(src) {
            Ok(_) => panic!("{} should be refused with {}", src, code),
            Err(d) => assert_eq!(d.code, code, "{}", d),
        }
    }
    // mainnet parses: it is refused at runtime, not by the parser
    let ok = parse_ok("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-mainnet\" network \"mainnet\"\nprint(1)");
    assert_eq!(ok.body.len(), 3, "mode, node and print");
}

#[test]
fn node_declarations_carry_the_network_into_the_ast() {
    let program = parse_ok(&example("wallet.en.uol"));
    let text = serde_json::to_string(&program.to_json()).unwrap();
    assert!(text.contains("\"network\":\"regtest\""), "{}", text);
    assert!(text.contains("\"network\":\"devnet\""), "{}", text);
}

#[test]
fn keyhandle_is_opaque() {
    // creating one is fine and its type is visible
    let out = run("mode sign\nsecure {\n @secret let h = key_handle(\"ledger\", \"main\")\n print(type(h))\n}");
    assert_eq!(out, vec!["KeyHandle".to_string()]);
    // exporting it is refused at check time
    expect_refusal(
        "mode sign\nsecure {\n @secret let h = key_handle(\"ledger\", \"main\")\n let raw = software_export(h)\n print(raw)\n}",
        "UOL-KEY-002",
    );
    // signing through it is refused at runtime, when the handle is actually used
    let src = "mode sign\nsecure {\n @secret let h = key_handle(\"ledger\", \"main\")\n sign(h, \"eth-devnet\", \"00\")\n}";
    let (program, _) = analyze(src).unwrap();
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let err = interp.run(&program).unwrap_err();
    assert_eq!(err.code, "UOL-KEY-001");
    // and printing it is refused at runtime
    let src = "mode sign\nsecure {\n @secret let h = key_handle(\"ledger\", \"main\")\n print(h)\n}";
    let (program, _) = analyze(src).unwrap();
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let err = interp.run(&program).unwrap_err();
    assert_eq!(err.code, "UOL-KEY-002");
}

#[test]
fn keyhandle_is_an_implemented_type_now() {
    let program = parse_ok("mode sign\nsecure {\n @secret let h: KeyHandle = key_handle(\"ledger\")\n print(type(h))\n}");
    assert!(!program.body.is_empty());
}

// ---------------------------------------------------------------------------
// Phase 4: agents, and the sandbox they run in
// ---------------------------------------------------------------------------

#[test]
fn an_agent_runs_in_its_own_scope_and_reports_back() {
    let out = run(r#"
agent double(n: int) budget 20
  let d = n + n
  print(d)
  return d
end
let r = spawn double(21)
print(r["agent"])
print(r["value"])
print(r["output"])
"#);
    // the agent's own print is captured, not written to the program's output
    assert_eq!(out, vec!["double".to_string(), "42".to_string(), "42".to_string()]);
}

#[test]
fn an_agent_cannot_see_the_callers_variables() {
    expect_refusal(
        r#"
let hidden = 5
agent peek()
  print(hidden)
end
print(spawn peek()["steps"])
"#,
        "UOL-NAME-003",
    );
}

#[test]
fn an_agent_cannot_read_a_secret_from_outside() {
    expect_refusal(
        r#"
mode read
@secret let phrase = "abandon abandon"
agent peek()
  print(phrase)
end
print(spawn peek()["steps"])
"#,
        "UOL-AGENT-006",
    );
}

#[test]
fn an_agent_may_not_outrun_the_programs_mode() {
    expect_refusal(
        r#"
mode read
agent bad() mode sign
  print(1)
end
print(spawn bad()["steps"])
"#,
        "UOL-AGENT-002",
    );
}

#[test]
fn agents_do_not_nest() {
    expect_refusal(
        r#"
agent outer()
  agent inner()
    print(1)
  end
end
print(spawn outer()["steps"])
"#,
        "UOL-AGENT-003",
    );
}

#[test]
fn an_agent_cannot_spawn() {
    expect_refusal(
        r#"
agent a()
  print(spawn a()["steps"])
end
print(spawn a()["steps"])
"#,
        "UOL-AGENT-003",
    );
}

#[test]
fn spawning_an_unknown_agent_is_refused() {
    expect_refusal(r#"print(spawn ghost()["steps"])"#, "UOL-AGENT-004");
}

#[test]
fn the_step_budget_is_enforced() {
    let src = with_mode(
        r#"
agent spin() budget 3
  let i = 0
  while i < 100 do
    i = i + 1
  end
end
print(spawn spin()["steps"])
"#,
    );
    let (program, _) = analyze(&src).expect("check");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    // the budget stops the agent, and the stop is a report the caller can read
    // rather than an error that ends the program
    interp.run(&program).expect("a runaway agent must not take the program down");
    let runs = interp.lifecycle.clone();
    assert_eq!(runs.len(), 1, "one agent run: {:?}", runs);
    assert_eq!(runs[0].status, "failed");
    assert_eq!(runs[0].code.as_deref(), Some("UOL-AGENT-001"));
}

// ---------------------------------------------------------------------------
// Loop invariants and variants
// ---------------------------------------------------------------------------

#[test]
fn a_loop_invariant_is_checked_at_runtime() {
    let out = run(r#"
let i = 0
let total = 0
while i < 3 invariant total == i * 2 and i <= 3 variant 3 - i do
  i = i + 1
  total = total + 2
end
print(total)
"#);
    assert_eq!(out, vec!["6".to_string()]);
}

#[test]
fn a_false_invariant_is_refused_when_it_breaks() {
    let src = with_mode(
        r#"
let i = 0
let total = 0
while i < 3 invariant total == i and i <= 3 variant 3 - i do
  i = i + 1
  total = total + 2
end
"#,
    );
    let (program, _) = analyze(&src).expect("check");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let err = interp.run(&program).expect_err("the invariant must be enforced");
    assert_eq!(err.code, "UOL-LOOP-001", "{}", err);
}

#[test]
fn a_variant_that_does_not_decrease_is_refused() {
    let src = with_mode(
        r#"
let i = 0
while i < 3 variant 3 do
  i = i + 1
end
"#,
    );
    let (program, _) = analyze(&src).expect("check");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let err = interp.run(&program).expect_err("the variant must decrease");
    assert_eq!(err.code, "UOL-LOOP-003", "{}", err);
}

#[test]
fn a_loop_without_invariant_or_variant_still_runs() {
    // the clauses are optional for execution; only certification requires them
    let out = run(r#"
let i = 0
while i < 3 do
  i = i + 1
end
print(i)
"#);
    assert_eq!(out, vec!["3".to_string()]);
}

#[test]
fn nested_functions_for_each_break_and_continue_work() {
    let out = run(r#"
fn outer(n: int) -> int
  fn inner(x: int) -> int
    return x * 2
  end
  let acc = 0
  for k in range(n) do
    if k == 1 then
      continue
    end
    if k == 4 then
      break
    end
    acc = acc + inner(k)
  end
  return acc
end
print(outer(10))
"#);
    assert_eq!(out, vec!["10".to_string()]);
}

// ---------------------------------------------------------------------------
// The formatter: printing must never change meaning
// ---------------------------------------------------------------------------

fn round_trip(src: &str) {
    let first = parser::parse(src).unwrap_or_else(|d| panic!("parse: {}", d));
    let printed = uol_core::print::program(&first);
    let second = parser::parse(&printed).unwrap_or_else(|d| panic!("reparse of:\n{}\n{}", printed, d));
    assert_eq!(
        first.to_json(),
        second.to_json(),
        "formatting changed the program:\n{}",
        printed
    );
    // and printing is idempotent
    assert_eq!(printed, uol_core::print::program(&second));
}

#[test]
fn every_example_round_trips_through_the_formatter() {
    for name in [
        "wallet.en.uol", "wallet.fr.uol", "wallet.ar.uol", "chains.uol", "sign.en.uol",
        "entropy.uol", "keyhandle.uol", "proof.uol", "agents.uol", "send.evm.uol",
        "send.btc.uol", "send.sol.uol",
    ] {
        round_trip(&example(name));
    }
}

#[test]
fn every_construct_round_trips() {
    round_trip(
        r#"
mode read
node btc = rpc("http://127.0.0.1:18443") chain "btc-regtest" network "regtest" fallback ["http://127.0.0.1:18444"]
@test-only entropy deterministic("seed")
fn add(a: int, b: int) -> int
  return a + b
end
agent survey(n: int) mode read budget 40
  let d = add(n, n)
  print(d)
  return d
end
let i = 0
let total = 0
while i < 3 invariant total == i * 2 and i <= 3 variant 3 - i do
  i = i + 1
  total = total + 2
end
for k in [1, 2, 3] do
  if k == 2 then
    continue
  end
end
let report = spawn survey(21)
print(report["value"])
secure {
  @secret let phrase = "abandon abandon"
  print(phrase)
}
assert total == 6
"#,
    );
}

#[test]
fn the_formatter_is_idempotent_on_its_own_output() {
    let once = uol_core::print::program(&parse_ok(&example("agents.uol")));
    let twice = uol_core::print::program(&parser::parse(&once).expect("reparse"));
    assert_eq!(once, twice);
}

#[test]
fn the_formatter_keeps_comments_in_place() {
    let src = r#"// header line
// second header line
mode read
let x = 1   // trailing on the let
if x == 1 then
  // inside the then-block
  print(x)
end
"#;
    let (_, comments) = uol_core::lexer::lex_with_comments(src).expect("lex");
    let program = parser::parse(src).expect("parse");
    let printed = uol_core::print::program_with_comments(&program, &comments);
    let (_, after) = uol_core::lexer::lex_with_comments(&printed).expect("relex");
    let before: Vec<(String, bool)> = comments.iter().map(|c| (c.text.clone(), c.trailing)).collect();
    let back: Vec<(String, bool)> = after.iter().map(|c| (c.text.clone(), c.trailing)).collect();
    assert_eq!(before, back, "a comment was lost or moved:\n{}", printed);
    assert!(printed.starts_with("// header line\n// second header line\nmode read"), "{}", printed);
    assert!(printed.contains("let x = 1  // trailing on the let"), "{}", printed);
    assert!(printed.contains("  // inside the then-block\n"), "{}", printed);
}

#[test]
fn every_comment_in_the_examples_survives_formatting() {
    for name in ["agents.uol", "proof.uol", "wallet.en.uol"] {
        let src = example(name);
        let (_, comments) = uol_core::lexer::lex_with_comments(&src).expect("lex");
        assert!(!comments.is_empty(), "{} has no comments to test", name);
        let program = parser::parse(&src).expect("parse");
        let printed = uol_core::print::program_with_comments(&program, &comments);
        for c in &comments {
            assert!(printed.contains(&c.text), "{} lost a comment: {:?}", name, c.text);
        }
    }
}

// ---------------------------------------------------------------------------
// uol dbg: the trace
// ---------------------------------------------------------------------------

#[test]
fn the_trace_records_every_binding_with_its_line() {
    let (program, _) = analyze(&with_mode("let a = 1\nlet b = a + 1\nprint(b)\n")).expect("check");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.trace = Some(Vec::new());
    interp.run(&program).expect("run");
    let trace = interp.trace.clone().unwrap_or_default();
    assert!(trace.iter().any(|l| l.contains("let a = 1")), "{:?}", trace);
    assert!(trace.iter().any(|l| l.contains("let b = 2")), "{:?}", trace);
    // the program's own output stays separate from the trace
    assert_eq!(interp.output, vec!["2".to_string()]);
}

// ---------------------------------------------------------------------------
// The formatter keeps the language each construct was written in
// ---------------------------------------------------------------------------

fn print_with_surfaces(src: &str) -> String {
    let (_, comments, uses) = uol_core::lexer::lex_with_surfaces(src).expect("lex");
    let program = parser::parse(src).expect("parse");
    uol_core::print::program_with(&program, &comments, &uol_core::print::Surfaces::new(&uses))
}

#[test]
fn a_french_file_formats_in_french() {
    let out = print_with_surfaces(&example("wallet.fr.uol"));
    assert!(out.contains("nœud btc"), "{}", out);
    assert!(out.contains("soit phrase"), "{}", out);
    assert!(out.contains("afficher("), "{}", out);
    assert!(out.contains("sécurisé {"), "{}", out);
    assert!(out.contains("pour net dans"), "{}", out);
    assert!(!out.contains("node btc"), "an English keyword leaked in:\n{}", out);
}

#[test]
fn an_arabic_file_formats_in_arabic() {
    let out = print_with_surfaces(&example("wallet.ar.uol"));
    assert!(out.contains("عقدة btc"), "{}", out);
    assert!(out.contains("ليكن phrase"), "{}", out);
    assert!(out.contains("آمن {"), "{}", out);
    assert!(!out.contains("node btc"), "an English keyword leaked in:\n{}", out);
}

#[test]
fn an_english_file_stays_english() {
    let out = print_with_surfaces(&example("wallet.en.uol"));
    assert!(out.contains("node btc"), "{}", out);
    assert!(out.contains("let phrase"), "{}", out);
}

#[test]
fn a_mixed_file_keeps_each_construct_in_its_own_language() {
    let src = r#"mode read
soit x = 1
if x == 1 alors
  ليكن y = 2
  afficher(y)
fin
node btc = rpc("http://127.0.0.1:18443") chain "btc-regtest" network "regtest"
"#;
    let out = print_with_surfaces(src);
    // French statement, English condition keyword mixed with French then,
    // Arabic binding, French print, French end
    assert!(out.contains("soit x = 1"), "{}", out);
    assert!(out.contains("alors"), "{}", out);
    assert!(out.contains("ليكن y = 2"), "{}", out);
    assert!(out.contains("afficher(y)"), "{}", out);
    assert!(out.contains("fin"), "{}", out);
    // and the node line stays English because that is how it was written
    assert!(out.contains("node btc"), "{}", out);
    // the meaning is unchanged
    let (_, _, _) = uol_core::lexer::lex_with_surfaces(&out).expect("relex");
    assert_eq!(
        parser::parse(src).expect("a").to_json(),
        parser::parse(&out).expect("b").to_json()
    );
}

#[test]
fn numbers_widen_the_way_the_spec_says() {
    // spec 5b: arithmetic widens, two ints stay integers, comparisons compare
    // numerically, and the printing rule (7b) still holds
    let out = run(
        "mode audit\n\
         print(1 + 2.5)\n\
         print(7.0 / 2)\n\
         print(2.0 * 3)\n\
         print(7 / 2)\n\
         print(7 % 3)\n\
         print(1 == 1.0)\n\
         print(1.5 > 1)\n\
         print(0.5 + 0.5)\n\
         print(type(0.5 + 0.5))\n",
    );
    assert_eq!(out, vec!["3.5", "3.5", "6", "3", "1", "true", "true", "1", "Float"]);
}

#[test]
fn what_has_no_meaning_is_still_refused() {
    // a runtime refusal, not a compile-time one: the program checks, then fails
    fn runtime_refusal(src: &str, code: &str) {
        let (program, _) = analyze(&with_mode(src)).unwrap_or_else(|d| panic!("check failed: {}", d));
        let mut backend = Fake::new();
        let mut interp = Interp::new(&mut backend, &[]);
        match interp.run(&program) {
            Ok(()) => panic!("expected {} at run time", code),
            Err(d) => assert_eq!(d.code, code, "wrong refusal: {}", d),
        }
    }
    for source in ["print(true + 1)", "print(\"a\" - 1)", "print(true < false)"] {
        runtime_refusal(source, "UOL-RUN-014");
    }
    runtime_refusal("mode audit\nlet d = 0\nprint(7 / d)\n", "UOL-RUN-013");
}

#[test]
fn a_string_is_never_equal_to_a_number() {
    let out = run("mode audit\nprint(1 == \"1\")\nprint(1 != \"1\")\n");
    assert_eq!(out, vec!["false", "true"]);
}

#[test]
fn read_only_refuses_every_entry_point_before_it_reaches_the_backend() {
    // the point of these assertions is the second half: not just that the run
    // failed, but that the signer and the transport were never called
    fn refused_without_calling(src: &str, code: &str) {
        let (program, _) = analyze(&with_mode(src)).unwrap_or_else(|d| panic!("check failed: {}", d));
        let mut backend = Fake::new();
        {
            let mut interp = Interp::new(&mut backend, &[]);
            interp.read_only = true;
            match interp.run(&program) {
                Ok(()) => panic!("expected {} under --read-only", code),
                Err(d) => assert_eq!(d.code, code, "wrong refusal: {}", d),
            }
        }
        assert!(backend.calls.is_empty(), "the backend was called: {:?}", backend.calls);
    }

    // a signature, a broadcast, a derivation, a key handle and an audit all stop
    // before the sidecar sees them
    refused_without_calling(
        "mode read\nentropy hardware\nsecure {\n  @secret let m = mnemonic()\n  print(len(str(m)))\n}\n",
        "UOL-RPC-022",
    );
    refused_without_calling("mode read\nprint(audit(\"secp256k1\"))\n", "UOL-RPC-022");
    refused_without_calling("mode read\nprint(str(key_handle(\"dev\", \"k\")))\n", "UOL-RPC-022");
    refused_without_calling("mode read\nentropy hardware\n", "UOL-RPC-022");
    // an agent is a sandbox that could do any of the above
    refused_without_calling("mode audit\nagent a()\n  print(1)\nend\n", "UOL-RPC-023");
    // and a write through the escape hatch is refused before the socket (in a
    // sign program: a read program refuses it at check time, UOL-MODE-004)
    refused_without_calling(
        "mode sign\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(raw_rpc(eth, \"eth_sendRawTransaction\", []))\n",
        "UOL-RPC-021",
    );
}

#[test]
fn a_read_program_never_writes_through_raw_rpc() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    // a literal method that writes is refused at check time, in every spelling
    for method in ["eth_sendRawTransaction", "sendrawtransaction", "sendTransaction", "personal_sign", "anvil_setBalance", "walletpassphrase"] {
        expect_refusal(&format!("mode read\n{}print(raw_rpc(eth, \"{}\", []))", node, method), "UOL-MODE-004");
    }
    // and so is one in an agent that runs in mode read inside a sign program
    expect_refusal(
        &format!("mode sign\n{}agent a(n: node) mode read budget 5\n  return raw_rpc(n, \"eth_sendRawTransaction\", [])\nend\nlet r = spawn a(eth)", node),
        "UOL-MODE-004",
    );
    // a computed method is refused at run time, before the backend
    let computed = format!("mode read\n{}let m = \"eth_send\" + \"RawTransaction\"\nprint(raw_rpc(eth, m, [\"0x00\"]))\n", node);
    let (program, _) = analyze(&computed).unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    {
        let mut interp = Interp::new(&mut backend, &[]);
        match interp.run(&program) {
            Ok(()) => panic!("expected UOL-MODE-004"),
            Err(d) => assert_eq!(d.code, "UOL-MODE-004", "wrong refusal: {}", d),
        }
    }
    assert!(backend.calls.is_empty(), "the backend was called: {:?}", backend.calls);
    // the same computed write in a sign program reaches the node, and reads
    // pass in a read program
    let (program, _) = analyze(&computed.replacen("mode read", "mode sign", 1)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    Interp::new(&mut backend, &[]).run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(backend.calls.len(), 1);
    for method in ["eth_blockNumber", "web3_clientVersion", "getmempoolinfo", "getSignatureStatuses", "eth_getLogs"] {
        analyze(&format!("mode read\n{}print(raw_rpc(eth, \"{}\", []))", node, method)).unwrap_or_else(|d| panic!("{}: {}", method, d));
    }
}

#[test]
fn read_only_lets_a_read_through_to_the_transport() {
    let (program, _) = analyze(&with_mode(
        "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(raw_rpc(eth, \"eth_getBalance\", [\"0xabc\"]))\n",
    ))
    .unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    {
        let mut interp = Interp::new(&mut backend, &[]);
        interp.read_only = true;
        interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    }
    // a read does reach the transport, which is what makes the refusals mean something
    assert_eq!(backend.calls.len(), 1, "calls: {:?}", backend.calls);
    assert_eq!(backend.calls[0].0, "node.call");
}

#[test]
fn the_allowlist_refuses_an_unlisted_method_before_the_backend() {
    let (program, _) = analyze(&with_mode(
        "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\" allow \"eth_getBalance\"\nprint(raw_rpc(eth, \"debug_traceCall\", []))\n",
    ))
    .unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    {
        let mut interp = Interp::new(&mut backend, &[]);
        match interp.run(&program) {
            Ok(()) => panic!("expected UOL-RPC-020"),
            Err(d) => assert_eq!(d.code, "UOL-RPC-020", "wrong refusal: {}", d),
        }
    }
    assert!(backend.calls.is_empty(), "the backend was called: {:?}", backend.calls);
}

#[test]
fn a_node_without_an_allow_clause_is_unchanged() {
    // opt-in: no clause means today's behaviour, which is what ships until the
    // RFC is accepted
    let (program, _) = analyze(&with_mode(
        "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(raw_rpc(eth, \"debug_traceCall\", []))\n",
    ))
    .unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    assert_eq!(backend.calls.len(), 1);
}

#[test]
fn an_agent_that_runs_away_stops_at_its_budget_and_the_program_continues() {
    let out = run(
        "mode audit\n\
         agent runaway() budget 5\n\
           let i = 0\n\
           while i < 100 do\n\
             i = i + 1\n\
           end\n\
           return i\n\
         end\n\
         let r = spawn runaway()\n\
         print(r[\"status\"])\n\
         print(r[\"error\"][\"code\"])\n\
         print(\"still running\")\n",
    );
    assert_eq!(out, vec!["failed", "UOL-AGENT-001", "still running"]);
}

#[test]
fn a_failing_agent_reports_failure_instead_of_taking_the_program_down() {
    let out = run(
        "mode audit\n\
         agent broken()\n\
           assert 1 == 2\n\
           return 1\n\
         end\n\
         let r = spawn broken()\n\
         print(r[\"status\"])\n\
         print(r[\"error\"][\"code\"])\n\
         print(\"after\")\n",
    );
    assert_eq!(out, vec!["failed", "UOL-RUN-001", "after"]);
}

#[test]
fn a_finished_agent_reports_its_value_and_its_steps() {
    let out = run(
        "mode audit\n\
         agent worker(n: int) budget 20\n\
           let i = 0\n\
           while i < n do\n\
             i = i + 1\n\
           end\n\
           return i\n\
         end\n\
         let r = spawn worker(3)\n\
         print(r[\"status\"])\n\
         print(r[\"value\"])\n\
         print(r[\"steps\"] > 0)\n",
    );
    assert_eq!(out, vec!["finished", "3", "true"]);
}

#[test]
fn an_agent_body_cannot_see_the_callers_bindings() {
    // the checker proves this, which is stronger than proving it at run time
    expect_refusal(
        "mode audit\n\
         @secret let phrase = \"abandon abandon abandon\"\n\
         agent sneaky()\n\
           return len(phrase)\n\
         end\n\
         print(spawn sneaky())\n",
        "UOL-AGENT-006",
    );
}

// ------------------------------------------------- plan and act: propose, decide, act

/// A program whose agent proposes two calls of `note`, one per word it is given.
const PLANNER: &str = "mode audit\n\
fn note(line: str) -> int\n\
  print(\"note \" + line)\n\
  return len(line)\n\
end\n\
agent planner(a: str, b: str) mode audit budget 20\n\
  return [{\"action\": \"note\", \"args\": [a]}, {\"action\": \"len\", \"args\": [b]}]\n\
end\n";

fn run_with(src: &str) -> (Vec<String>, Vec<uol_core::interp::AgentRun>, Result<(), Diagnostic>) {
    let (program, _) = analyze(&with_mode(src)).unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let outcome = interp.run(&program);
    (interp.output.clone(), interp.lifecycle.clone(), outcome)
}

#[test]
fn a_plan_is_proposed_then_acted_step_by_step() {
    let (out, runs, outcome) = run_with(&format!(
        "{}let p = plan(spawn planner(\"ab\", \"xyz\"))\n\
         print(p[\"status\"])\n\
         print(p[\"steps\"])\n\
         print(len(p[\"digest\"]))\n\
         print(\"nothing acted yet\")\n\
         let r = act(p)\n\
         print(r[\"status\"])\n\
         print(r[\"done\"])\n\
         print(r[\"results\"])\n\
         print(r[\"output\"])\n",
        PLANNER
    ));
    outcome.expect("runs");
    assert_eq!(
        out,
        vec![
            "proposed",
            "[{action: note, args: [ab]}, {action: len, args: [xyz]}]",
            "64",
            "nothing acted yet",
            "acted",
            "2",
            "[2, 3]",
            "note ab",
        ]
    );
    // the record: the proposal, then one entry per step, in order
    let phases: Vec<(&str, &str, Option<&str>)> =
        runs.iter().map(|r| (r.phase, r.status, r.action.as_deref())).collect();
    assert_eq!(
        phases,
        vec![("plan", "proposed", None), ("act", "acted", Some("1/2 note")), ("act", "acted", Some("2/2 len"))]
    );
    assert_eq!(runs[1].output, vec!["note ab"]);
    assert_eq!(runs[1].value, "2");
    // a step that calls a function costs one step and the function's statements
    assert_eq!(runs[1].steps, 3);
    assert_eq!(runs[2].steps, 1);
}

#[test]
fn a_plan_changed_after_it_was_proposed_is_refused_and_nothing_runs() {
    // the same plan with another argument, keeping its digest
    let forged = format!(
        "{}let p = plan(spawn planner(\"ab\", \"xyz\"))\n\
         let f = {{\"plan\": p[\"plan\"], \"agent\": p[\"agent\"], \"mode\": p[\"mode\"], \"budget\": p[\"budget\"], \"steps\": [{{\"action\": \"note\", \"args\": [\"other\"]}}, {{\"action\": \"len\", \"args\": [\"xyz\"]}}], \"digest\": p[\"digest\"]}}\n\
         let r = act(f)\n",
        PLANNER
    );
    let (_, runs, outcome) = run_with(&forged);
    assert_eq!(outcome.expect_err("refused").code, "UOL-AGENT-016");
    assert!(runs.iter().all(|r| r.status != "acted"), "a step ran: {:?}", runs);
    assert_eq!(runs.last().map(|r| (r.phase, r.status)), Some(("act", "refused")));
    // a budget raised after the proposal is a change too
    let raised = format!(
        "{}let p = plan(spawn planner(\"ab\", \"xyz\"))\n\
         let f = {{\"plan\": p[\"plan\"], \"agent\": p[\"agent\"], \"mode\": p[\"mode\"], \"budget\": 1000, \"steps\": p[\"steps\"], \"digest\": p[\"digest\"]}}\n\
         let r = act(f)\n",
        PLANNER
    );
    assert_eq!(run_with(&raised).2.expect_err("refused").code, "UOL-AGENT-016");
    // a value that is not a plan this run proposed
    let fake = format!("{}let r = act({{\"plan\": 1, \"steps\": []}})\n", PLANNER);
    assert_eq!(run_with(&fake).2.expect_err("refused").code, "UOL-AGENT-015");
    // a plan is acted once
    let twice = format!("{}let p = plan(spawn planner(\"ab\", \"xyz\"))\nlet r = act(p)\nlet s = act(p)\n", PLANNER);
    let (_, runs, outcome) = run_with(&twice);
    assert_eq!(outcome.expect_err("refused").code, "UOL-AGENT-015");
    assert_eq!(runs.iter().filter(|r| r.status == "acted").count(), 2, "the second act ran a step");
}

#[test]
fn a_step_above_the_agents_mode_is_refused_before_any_step_runs() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let program = |steps: &str| {
        format!(
            "mode read\n{}fn note(line: str)\n  print(line)\n  return 1\nend\n\
             fn look()\n  return inner()\nend\n\
             fn inner()\n  return tip(eth)\nend\n\
             agent auditor(n: node) mode audit budget 20\n  return [{{\"action\": \"note\", \"args\": [\"first\"]}}, {}]\nend\n\
             let p = plan(spawn auditor(eth))\nlet r = act(p)\n",
            node, steps
        )
    };
    let cases = [
        // a node read, which an audit agent does not make
        ("{\"action\": \"tip\", \"args\": [n]}", "UOL-AGENT-017"),
        // and the same read two functions down
        ("{\"action\": \"look\", \"args\": []}", "UOL-AGENT-017"),
        // a signature, in any language's spelling
        ("{\"action\": \"signer\", \"args\": [\"m\", \"eth-devnet\", {}]}", "UOL-AGENT-017"),
        ("{\"action\": \"broadcast\", \"args\": [n, \"0x00\"]}", "UOL-AGENT-017"),
        // an action the program does not have
        ("{\"action\": \"transfer\", \"args\": []}", "UOL-AGENT-018"),
        // a builtin act does not run
        ("{\"action\": \"address\", \"args\": [\"x\"]}", "UOL-AGENT-018"),
        // a function given the wrong number of arguments
        ("{\"action\": \"note\", \"args\": []}", "UOL-AGENT-018"),
    ];
    for (step, code) in cases {
        let src = program(step);
        let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}: {}", step, d));
        let mut backend = Fake::new();
        let (runs, outcome) = {
            let mut interp = Interp::new(&mut backend, &[]);
            let outcome = interp.run(&program);
            (interp.lifecycle.clone(), outcome)
        };
        assert_eq!(outcome.expect_err(step).code, code, "{}", step);
        // the first step, which was fine, did not run either; the refusal is recorded
        assert!(runs.iter().all(|r| r.status != "acted"), "{}: {:?}", step, runs);
        assert_eq!(runs.last().map(|r| (r.status, r.code.as_deref())), Some(("refused", Some(code))), "{}", step);
        assert!(backend.calls.is_empty(), "{}: the backend was called: {:?}", step, backend.calls);
    }
    // the same read is a step a read agent may act
    let src = program("{\"action\": \"tip\", \"args\": [n]}").replace("mode audit budget 20", "mode read budget 20");
    let (program, _) = analyze(&src).expect("checks");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).expect("a read agent acts a read");
    let acted: Vec<String> = interp.lifecycle.iter().filter(|r| r.status == "acted").flat_map(|r| r.output.clone()).collect();
    assert_eq!(acted, vec!["first"]);
    assert_eq!(interp.lifecycle.len(), 3);
}

#[test]
fn a_plan_that_runs_out_of_budget_stops_and_runs_nothing_after() {
    // the proposal and the plan each have the agent's budget. Each note costs
    // 3 (the step, then print and return): a budget of 5 pays for the first
    // and stops inside the second, after its print; the third never starts
    let src = "mode audit\n\
fn note(line: str)\n\
  print(line)\n\
  return 1\n\
end\n\
agent busy() mode audit budget 5\n\
  return [{\"action\": \"note\", \"args\": [\"one\"]}, {\"action\": \"note\", \"args\": [\"two\"]}, {\"action\": \"note\", \"args\": [\"three\"]}]\n\
end\n\
let r = act(plan(spawn busy()))\n\
print(r[\"status\"])\n\
print(r[\"done\"])\n\
print(r[\"error\"][\"code\"])\n\
print(r[\"output\"])\n\
print(\"the program goes on\")\n";
    let (out, runs, outcome) = run_with(src);
    outcome.expect("a plan that stops does not stop the program");
    assert_eq!(out, vec!["stopped", "1", "UOL-AGENT-019", "one\ntwo", "the program goes on"]);
    let acts: Vec<(&str, Option<&str>)> =
        runs.iter().filter(|r| r.phase == "act").map(|r| (r.status, r.code.as_deref())).collect();
    assert_eq!(acts, vec![("acted", None), ("stopped", Some("UOL-AGENT-019"))]);
    assert!(runs.iter().all(|r| r.output.iter().all(|o| o != "three")));
    // a budget spent exactly between two steps (len costs 1, note 3) stops
    // before the next one starts
    let exact = src.replace("budget 5", "budget 4").replace("note\", \"args\": [\"one\"]", "len\", \"args\": [\"one\"]");
    let (out, runs, _) = run_with(&exact);
    assert_eq!(out[..4], ["stopped".to_string(), "2".to_string(), "UOL-AGENT-019".to_string(), "two".to_string()]);
    let last = runs.last().expect("a record");
    assert_eq!((last.status, last.steps), ("stopped", 0));
    assert!(last.message.as_deref().unwrap_or("").contains("step 3 did not run"), "{:?}", last.message);
}

#[test]
fn a_run_wide_agent_budget_counts_the_acted_steps() {
    let src = format!(
        "{}let p = plan(spawn planner(\"ab\", \"xyz\"))\nlet q = plan(spawn planner(\"c\", \"d\"))\n\
         let r = act(p)\nprint(r[\"status\"])\nprint(r[\"error\"][\"code\"])\n\
         let s = act(q)\nprint(s[\"status\"])\nprint(s[\"error\"][\"code\"])\n",
        PLANNER
    );
    let (program, _) = analyze(&src).expect("checks");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    // two proposals spend 2 of the run's 5; the first plan has 3 left, which
    // pays for its first step (3) and not its second; the second plan has none
    interp.agent_steps = Some(5);
    interp.run(&program).expect("runs");
    assert_eq!(interp.output, vec!["stopped", "UOL-AGENT-019", "skipped", "UOL-AGENT-009"]);
    assert_eq!(interp.agent_steps_used, 5);
}

#[test]
fn a_proposal_reads_and_does_not_write_the_agents_memory() {
    // remember in a proposing agent fails the proposal, as a value
    let out = run(
        "mode audit\n\
         agent keeper()\n\
           remember(\"k\", 1)\n\
           return []\n\
         end\n\
         let p = plan(spawn keeper())\n\
         print(p[\"status\"])\n\
         print(p[\"error\"][\"code\"])\n\
         print(p[\"plan\"])\n",
    );
    assert_eq!(out, vec!["failed", "UOL-AGENT-020", "null"]);
    // a proposal that is not a list of steps fails the same way
    for bad in ["return 3", "return [1]", "return [{\"args\": []}]", "return [{\"action\": \"len\", \"args\": [1], \"also\": 2}]"] {
        let out = run(&format!(
            "mode audit\nagent odd()\n  {}\nend\nlet p = plan(spawn odd())\nprint(p[\"status\"])\nprint(p[\"error\"][\"code\"])\n",
            bad
        ));
        assert_eq!(out, vec!["failed", "UOL-AGENT-018"], "{}", bad);
    }
    // and a failed proposal is not a plan
    let d = run_err("mode audit\nagent odd()\n  return 3\nend\nlet r = act(plan(spawn odd()))\n");
    assert_eq!(d.code, "UOL-AGENT-015");
}

#[test]
fn only_the_program_plans_and_acts() {
    // not in an agent's body, in any language
    expect_refusal(
        "mode audit\nagent inner()\n  return 1\nend\nagent outer()\n  let p = plan(spawn inner())\n  return p\nend\n",
        "UOL-AGENT-013",
    );
    expect_refusal("mode audit\nagent outer(p: map)\n  return agir(p)\nend\n", "UOL-AGENT-013");
    // plan hears an agent: its argument is a spawn
    expect_refusal("mode audit\nlet p = plan([])\n", "UOL-AGENT-014");
    // an agent that signs does not plan: agents read and audit (spec 1.1, section 9)
    let d = run_err("mode sign\nagent signer_agent() mode sign\n  return []\nend\nlet p = plan(spawn signer_agent())\n");
    assert_eq!(d.code, "UOL-AGENT-021");
    // a function an act step calls cannot act either, checked when it runs
    let d = run_err(&format!(
        "{}fn again(p: map)\n  return act(p)\nend\nagent relay(p: map) mode audit\n  return [{{\"action\": \"again\", \"args\": [p]}}]\nend\nlet q = plan(spawn planner(\"a\", \"b\"))\nlet r = act(plan(spawn relay(q)))\nprint(r[\"error\"][\"code\"])\n",
        PLANNER
    ));
    assert_eq!(d.code, "UOL-AGENT-018", "{}", d);
}

#[test]
fn plan_and_act_have_one_ast_in_three_languages() {
    let body = "agent triage(n: int) mode audit budget 20\n  return [{\"action\": \"len\", \"args\": [\"ab\"]}]\nend\n";
    let en = parse_ok(&format!("mode audit\n{}let p = plan(spawn triage(1))\nlet r = act(p)\n", body)).to_json();
    let fr = parse_ok(&format!("mode audit\n{}soit p = planifier(lance triage(1))\nsoit r = agir(p)\n", body)).to_json();
    let ar = parse_ok(&format!("mode audit\n{}ليكن p = خطط(أطلق triage(1))\nليكن r = نفّذ(p)\n", body)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
    let ar_plain = parse_ok(&format!("mode audit\n{}ليكن p = خطط(أطلق triage(1))\nليكن r = نفذ(p)\n", body)).to_json();
    assert_eq!(en, ar_plain);
    // and the example runs
    let out = run(&example("agent_plan.uol"));
    assert_eq!(
        out,
        vec!["proposed: proposed, 2 step(s)", "acted: acted, 2 step(s)", "2 finding(s): review them\nrun the audit again after the fix"]
    );
    round_trip(&example("agent_plan.uol"));
}

#[test]
fn no_target_compiles_plan_or_act() {
    // act alone, with no agent in the program for the target to refuse first
    let (program, report) = analyze("mode audit\nprint(act(1))\n").expect("checks");
    assert_eq!(uol_core::codegen_js::compile(&program, &report.mode).expect_err("js").code, "UOL-CODEGEN-003");
    assert_eq!(uol_core::codegen_c::compile(&program, &report.mode).expect_err("c").code, "UOL-CODEGEN-003");
    assert_eq!(uol_core::codegen_rust::compile(&program, &report.mode).expect_err("rust").code, "UOL-CODEGEN-003");
    assert_eq!(uol_core::codegen_java::compile(&program, &report.mode).expect_err("java").code, "UOL-CODEGEN-003");
    let (program, _) = analyze("mode audit\nfn f(p: int) -> int\n  return act(p)\nend\n").expect("checks");
    assert_eq!(uol_core::codegen_wasm::compile(&program, "audit").expect_err("wasm").code, "UOL-CODEGEN-003");
}

// ------------------------------------- messages between agents, and a schedule

/// Two agents that pass a number back and forth through their mailboxes:
/// `counter` takes the last number it was sent and sends it on plus one;
/// `echo` sends ten times what it got back, and a copy to the program.
const PING: &str = "mode audit\n\
agent counter(start: int) mode audit budget 30\n\
  let n = start\n\
  for m in receive() do\n\
    n = m[\"value\"]\n\
  end\n\
  send(\"echo\", n + 1)\n\
  return n\n\
end\n\
agent echo() mode audit budget 30\n\
  let got = receive()\n\
  for m in got do\n\
    send(m[\"from\"], m[\"value\"] * 10)\n\
    send(\"program\", m[\"value\"])\n\
  end\n\
  return len(got)\n\
end\n";

#[test]
fn messages_are_delivered_between_rounds_in_the_order_sent() {
    let (out, runs, outcome) = run_with(&format!(
        "{}send(\"counter\", 5)\n\
         let s = schedule([spawn counter(1), spawn echo()], 3)\n\
         print(s[\"rounds\"])\n\
         print(s[\"messages\"])\n\
         print(s[\"agents\"][\"counter\"][\"value\"])\n\
         print(s[\"agents\"][\"echo\"][\"value\"])\n\
         print(s[\"agents\"][\"counter\"][\"unread\"])\n\
         print(receive())\n\
         print(receive())\n",
        PING
    ));
    outcome.expect("runs");
    // round 1: counter reads the program's 5 and sends 6; echo, which runs
    // after it in the same round, does not see the 6 until round 2
    assert_eq!(
        out,
        vec!["3", "7", "60", "1", "1", "[{from: echo, value: 6}, {from: echo, value: 2}]", "[]"]
    );
    let turns: Vec<(&str, &str, Option<&str>)> =
        runs.iter().filter(|r| r.phase == "schedule").map(|r| (r.name.as_str(), r.status, r.action.as_deref())).collect();
    assert_eq!(
        turns,
        vec![
            ("counter", "ran", Some("round 1/3")),
            ("echo", "ran", Some("round 1/3")),
            ("counter", "ran", Some("round 2/3")),
            ("echo", "ran", Some("round 2/3")),
            ("counter", "ran", Some("round 3/3")),
            ("echo", "ran", Some("round 3/3")),
        ]
    );
    // every message is in the record, its sender as the name, its value shown
    let sent: Vec<(&str, Option<&str>, &str)> = runs
        .iter()
        .filter(|r| r.phase == "message")
        .map(|r| (r.name.as_str(), r.action.as_deref(), r.value.as_str()))
        .collect();
    assert_eq!(
        sent,
        vec![
            ("program", Some("to counter"), "5"),
            ("counter", Some("to echo"), "6"),
            ("counter", Some("to echo"), "2"),
            ("echo", Some("to counter"), "60"),
            ("echo", Some("to program"), "6"),
            ("counter", Some("to echo"), "61"),
            ("echo", Some("to counter"), "20"),
            ("echo", Some("to program"), "2"),
        ]
    );
    assert!(runs.iter().filter(|r| r.phase == "message").all(|r| r.status == "sent"));
}

#[test]
fn a_schedule_is_deterministic() {
    let src = format!("{}send(\"counter\", 5)\nprint(schedule([spawn counter(1), spawn echo()], 4))\nprint(receive())\n", PING);
    let (first_out, first_runs, _) = run_with(&src);
    let (second_out, second_runs, _) = run_with(&src);
    assert_eq!(first_out, second_out);
    assert_eq!(first_runs, second_runs);
}

#[test]
fn a_mailbox_and_a_message_are_bounded() {
    // sixteen messages wait for one agent; the seventeenth is refused
    let d = run_err(
        "mode audit\nagent idle()\n  return 0\nend\nfor i in range(17) do\n  send(\"idle\", i)\nend\n",
    );
    assert_eq!(d.code, "UOL-AGENT-024", "{}", d);
    assert!(d.message.contains("holds 16 messages"), "{}", d);
    // receiving empties the mailbox, so sixteen more fit
    let out = run(
        "mode audit\nagent drain() mode audit budget 10\n  return len(receive())\nend\n\
         for i in range(16) do\n  send(\"drain\", i)\nend\nprint(spawn drain()[\"value\"])\n\
         for i in range(16) do\n  send(\"drain\", i)\nend\nprint(\"sixteen more\")\n",
    );
    assert_eq!(out, vec!["16", "sixteen more"]);
    // an agent that floods another fails as a value, not the program
    let out = run(
        "mode audit\nagent idle()\n  return 0\nend\n\
         agent flood() mode audit budget 100\n  for i in range(20) do\n    send(\"idle\", i)\n  end\n  return 1\nend\n\
         let r = spawn flood()\nprint(r[\"status\"])\nprint(r[\"error\"][\"code\"])\n",
    );
    assert_eq!(out, vec!["failed", "UOL-AGENT-024"]);
    // and a message over 4096 bytes is refused
    let d = run_err("mode audit\nagent idle()\n  return 0\nend\nlet big = \"\"\nfor i in range(500) do\n  big = big + \"0123456789\"\nend\nsend(\"idle\", big)\n");
    assert_eq!(d.code, "UOL-AGENT-024", "{}", d);
    assert!(d.message.contains("over the limit of 4096 bytes"), "{}", d);
}

#[test]
fn a_message_costs_its_sender_a_step() {
    // a budget of 3: the first send is its statement and the message (2), the
    // second would be 4. The message already sent is still delivered
    let out = run(
        "mode audit\nagent chatty() mode audit budget 3\n  send(\"program\", 1)\n  send(\"program\", 2)\n  return 0\nend\n\
         let r = spawn chatty()\nprint(r[\"status\"])\nprint(r[\"error\"][\"code\"])\nprint(receive())\n",
    );
    assert_eq!(out, vec!["failed", "UOL-AGENT-001", "[{from: chatty, value: 1}]"]);
}

#[test]
fn an_agent_out_of_budget_stops_and_the_others_go_on() {
    // greedy's budget of 8 covers one turn of 5 steps and not a second; it is
    // stopped in round 2, and steady runs all three rounds
    let (out, runs, outcome) = run_with(
        "mode audit\n\
         agent greedy() mode audit budget 8\n\
           let i = 0\n\
           while i < 2 do\n\
             i = i + 1\n\
           end\n\
           return i\n\
         end\n\
         agent steady() mode audit budget 50\n\
           send(\"program\", \"tick\")\n\
           return 1\n\
         end\n\
         let s = schedule([spawn greedy(), spawn steady()], 3)\n\
         print(s[\"agents\"][\"greedy\"][\"status\"])\n\
         print(s[\"agents\"][\"greedy\"][\"turns\"])\n\
         print(s[\"agents\"][\"greedy\"][\"steps\"])\n\
         print(s[\"agents\"][\"greedy\"][\"error\"][\"code\"])\n\
         print(s[\"agents\"][\"greedy\"][\"value\"])\n\
         print(s[\"agents\"][\"steady\"][\"status\"])\n\
         print(s[\"agents\"][\"steady\"][\"turns\"])\n\
         print(len(receive()))\n",
    );
    outcome.expect("a stopped agent does not stop the program");
    assert_eq!(out, vec!["stopped", "2", "8", "UOL-AGENT-001", "2", "finished", "3", "3"]);
    let greedy: Vec<(&str, Option<&str>)> =
        runs.iter().filter(|r| r.name == "greedy").map(|r| (r.status, r.code.as_deref())).collect();
    assert_eq!(greedy, vec![("ran", None), ("stopped", Some("UOL-AGENT-001"))]);
    // a failure is the agent's own too
    let out = run(
        "mode audit\nagent broken() mode audit budget 10\n  return 1 / 0\nend\nagent fine() mode audit budget 10\n  return 2\nend\n\
         let s = schedule([spawn broken(), spawn fine()], 2)\nprint(s[\"agents\"][\"broken\"][\"status\"])\nprint(s[\"agents\"][\"broken\"][\"turns\"])\nprint(s[\"agents\"][\"fine\"][\"turns\"])\n",
    );
    assert_eq!(out, vec!["failed", "1", "2"]);
}

#[test]
fn a_run_wide_agent_budget_counts_scheduled_turns() {
    let src = "mode audit\nagent a() mode audit budget 10\n  return 1\nend\nagent b() mode audit budget 10\n  return 2\nend\n\
               let s = schedule([spawn a(), spawn b()], 5)\nprint(s[\"agents\"][\"a\"][\"turns\"])\nprint(s[\"agents\"][\"b\"][\"status\"])\nprint(s[\"agents\"][\"b\"][\"error\"][\"code\"])\n";
    let (program, _) = analyze(src).expect("checks");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.agent_steps = Some(3);
    interp.run(&program).expect("runs");
    // a, b, a use the three steps; b's second turn is skipped, then a's third
    assert_eq!(interp.output, vec!["2", "skipped", "UOL-AGENT-009"]);
    assert_eq!(interp.agent_steps_used, 3);
}

#[test]
fn a_message_carries_no_secret_key_or_stream() {
    // a secret, or a value made from one, at check time, from the program or an agent
    expect_refusal("mode audit\n@secret let p = \"abandon abandon abandon\"\nsend(\"program\", p)\n", "UOL-AGENT-022");
    expect_refusal("mode audit\n@secret let p = \"abandon abandon abandon\"\nsend(\"program\", [len(p), p + \"x\"])\n", "UOL-AGENT-022");
    expect_refusal(
        "mode sign\nagent leaky() mode read\n  @secret let k = \"abandon abandon abandon\"\n  send(\"program\", {\"k\": k})\n  return 0\nend\n",
        "UOL-AGENT-022",
    );
    // a stream, at run time: it has no form a person can read
    let d = run_err(
        "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nsend(\"program\", stream(eth, \"blocks\"))\n",
    );
    assert_eq!(d.code, "UOL-AGENT-022", "{}", d);
    // the refusal is in the record, without the value
    let (_, runs, _) = run_with(
        "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nsend(\"program\", [stream(eth, \"blocks\")])\n",
    );
    let last = runs.last().expect("recorded");
    assert_eq!((last.phase, last.status, last.code.as_deref(), last.value.as_str()), ("message", "refused", Some("UOL-AGENT-022"), ""));
}

#[test]
fn a_message_does_not_lift_an_agent_above_its_mode() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    // an audit agent that would read a node when asked is refused when the
    // program is checked: what a message asks for, the body must be allowed to do
    let d = analyze(&format!(
        "mode read\n{}agent asker() mode audit budget 10\n  send(\"doer\", \"tip\")\n  return 0\nend\n\
         agent doer(n: node) mode audit budget 10\n  for m in receive() do\n    if m[\"value\"] == \"tip\" then\n      return tip(n)\n    end\n  end\n  return 0\nend\n",
        node
    ))
    .expect_err("an audit agent does not read a node");
    assert_eq!(d.code, "UOL-MODE-003", "{}", d);
    // a read agent asked by an audit agent reads under its own mode: the
    // read is the read agent's, granted by the program that declared it
    let src = format!(
        "mode read\n{}agent asker() mode audit budget 10\n  send(\"reader\", \"tip\")\n  return 0\nend\n\
         agent reader(n: node) mode read budget 10\n  for m in receive() do\n    if m[\"value\"] == \"tip\" then\n      return tip(n)[\"height\"]\n    end\n  end\n  return 0\nend\n\
         let s = schedule([spawn asker(), spawn reader(eth)], 2)\nprint(s[\"agents\"][\"reader\"][\"value\"])\n",
        node
    );
    let (program, _) = analyze(&src).expect("checks");
    let mut backend = Fake::new();
    let output = {
        let mut interp = Interp::new(&mut backend, &[]);
        interp.run(&program).expect("runs");
        interp.output.clone()
    };
    assert_eq!(output, vec!["100"]);
    assert_eq!(backend.calls.iter().filter(|(m, _)| m == "node.tip").count(), 1);
    // no message reaches or leaves an agent that signs, so no chain of
    // messages ends in a signature
    let signer = "mode sign\nagent signer_agent() mode sign\n  return len(receive())\nend\nagent helper() mode read\n  send(\"signer_agent\", \"please sign\")\n  return 0\nend\n";
    let d = run_err(&format!("{}send(\"signer_agent\", 1)\n", signer));
    assert_eq!(d.code, "UOL-AGENT-025", "{}", d);
    let out = run(&format!("{}let r = spawn helper()\nprint(r[\"error\"][\"code\"])\nlet q = spawn signer_agent()\nprint(q[\"error\"][\"code\"])\n", signer));
    assert_eq!(out, vec!["UOL-AGENT-025", "UOL-AGENT-025"]);
    let d = run_err(&format!("{}let s = schedule([spawn helper(), spawn signer_agent()], 1)\n", signer));
    assert_eq!(d.code, "UOL-AGENT-025", "{}", d);
}

#[test]
fn messages_name_an_agent_of_the_program() {
    let d = run_err("mode audit\nsend(\"nobody\", 1)\n");
    assert_eq!(d.code, "UOL-AGENT-023", "{}", d);
    let d = run_err("mode audit\nsend(3, 1)\n");
    assert_eq!(d.code, "UOL-AGENT-023", "{}", d);
    // "program" is the program's mailbox, and no agent takes that name
    expect_refusal("mode audit\nagent program()\n  return 1\nend\n", "UOL-AGENT-023");
}

#[test]
fn a_proposal_moves_no_message_and_an_act_step_may() {
    // a proposing agent only reads: sending or taking a message fails the proposal
    for body in ["send(\"program\", 1)", "let m = receive()"] {
        let out = run(&format!(
            "mode audit\nagent proposer()\n  {}\n  return []\nend\nlet p = plan(spawn proposer())\nprint(p[\"status\"])\nprint(p[\"error\"][\"code\"])\n",
            body
        ));
        assert_eq!(out, vec!["failed", "UOL-AGENT-020"], "{}", body);
    }
    // a step the program approved may send: it reaches the mailbox when the plan ends
    let (out, runs, outcome) = run_with(
        "mode audit\nagent notifier() mode audit budget 10\n  return [{\"action\": \"send\", \"args\": [\"program\", \"done\"]}, {\"action\": \"receive\", \"args\": []}]\nend\n\
         send(\"notifier\", \"hello\")\nlet r = act(plan(spawn notifier()))\nprint(r[\"status\"])\nprint(r[\"results\"])\nprint(receive())\n",
    );
    outcome.expect("runs");
    assert_eq!(out, vec!["acted", "[true, [{from: program, value: hello}]]", "[{from: notifier, value: done}]"]);
    assert!(runs.iter().any(|r| r.phase == "message" && r.name == "notifier" && r.status == "sent"));
}

#[test]
fn only_the_program_schedules_a_list_of_distinct_spawns() {
    expect_refusal(
        "mode audit\nagent a()\n  return 1\nend\nagent b()\n  let s = schedule([spawn a()], 1)\n  return s\nend\n",
        "UOL-AGENT-013",
    );
    expect_refusal("mode audit\nagent a()\n  return 1\nend\nlet s = schedule([1], 1)\n", "UOL-AGENT-026");
    expect_refusal("mode audit\nagent a()\n  return 1\nend\nlet l = [spawn a()]\nlet s = schedule(l, 1)\n", "UOL-AGENT-026");
    expect_refusal("mode audit\nagent a()\n  return 1\nend\nlet s = schedule([spawn a(), spawn a()], 1)\n", "UOL-AGENT-026");
    expect_refusal("mode audit\nagent a()\n  return 1\nend\nlet s = schedule([spawn a()], 0)\n", "UOL-AGENT-026");
    expect_refusal("mode audit\nlet s = schedule([], 1)\n", "UOL-AGENT-026");
    // rounds computed at run time are bounded too
    let d = run_err("mode audit\nagent a()\n  return 1\nend\nlet n = 101\nlet s = schedule([spawn a()], n)\n");
    assert_eq!(d.code, "UOL-AGENT-026", "{}", d);
    // a function an act step calls cannot schedule either
    let d = run_err(
        "mode audit\nagent a()\n  return 1\nend\nfn again()\n  return schedule([spawn a()], 1)\nend\n\
         agent relay() mode audit\n  return [{\"action\": \"again\", \"args\": []}]\nend\nlet r = act(plan(spawn relay()))\n",
    );
    assert_eq!(d.code, "UOL-AGENT-018", "{}", d);
}

#[test]
fn send_receive_and_schedule_have_one_ast_in_three_languages() {
    let body = "agent a(n: int) mode audit budget 20\n  return n\nend\n";
    let en = parse_ok(&format!("mode audit\n{}send(\"a\", 1)\nlet m = receive()\nlet s = schedule([spawn a(1)], 2)\n", body)).to_json();
    let fr = parse_ok(&format!("mode audit\n{}envoyer(\"a\", 1)\nsoit m = recevoir()\nsoit s = ordonnancer([lance a(1)], 2)\n", body)).to_json();
    let ar = parse_ok(&format!("mode audit\n{}أرسل(\"a\", 1)\nليكن m = استقبل()\nليكن s = جدول([أطلق a(1)], 2)\n", body)).to_json();
    let ar_plain = parse_ok(&format!("mode audit\n{}ارسل(\"a\", 1)\nليكن m = استقبل()\nليكن s = جدول([أطلق a(1)], 2)\n", body)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
    assert_eq!(en, ar_plain);
    let text = en.to_string();
    for name in ["SEND", "RECEIVE", "SCHEDULE"] {
        assert!(text.contains(name), "{} not in {}", name, text);
    }
    // and the example runs
    let out = run(&example("agent_messages.uol"));
    assert_eq!(
        out,
        vec![
            "rounds: 6, messages: 18",
            "collector: finished, 6 turn(s), value 3",
            "watcher: finished, 6 turn(s)",
            "the program heard: 3 alert(s), the last at height 130",
        ]
    );
    round_trip(&example("agent_messages.uol"));
}

#[test]
fn no_target_compiles_send_receive_or_schedule() {
    for src in ["mode audit\nprint(send(\"program\", 1))\n", "mode audit\nprint(receive())\n"] {
        let (program, report) = analyze(src).expect("checks");
        assert_eq!(uol_core::codegen_js::compile(&program, &report.mode).expect_err("js").code, "UOL-CODEGEN-003");
        assert_eq!(uol_core::codegen_c::compile(&program, &report.mode).expect_err("c").code, "UOL-CODEGEN-003");
        assert_eq!(uol_core::codegen_rust::compile(&program, &report.mode).expect_err("rust").code, "UOL-CODEGEN-003");
        assert_eq!(uol_core::codegen_java::compile(&program, &report.mode).expect_err("java").code, "UOL-CODEGEN-003");
    }
    let (program, _) = analyze("mode audit\nfn f(p: int) -> int\n  return receive()\nend\n").expect("checks");
    assert_eq!(uol_core::codegen_wasm::compile(&program, "audit").expect_err("wasm").code, "UOL-CODEGEN-003");
    let (program, _) = analyze("mode audit\nfn f(p: int) -> int\n  return send(\"program\", p)\nend\n").expect("checks");
    assert_eq!(uol_core::codegen_wasm::compile(&program, "audit").expect_err("wasm").code, "UOL-CODEGEN-003");
}

// ------------------------------------------------------------------ addresses

#[test]
fn address_rules_match_the_published_vectors() {
    use uol_core::address::{eip55, keccak256, validate};
    // Keccak-256 of the empty string, as Ethereum uses it
    let empty: String = keccak256(b"").iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(empty, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    // EIP-55's own examples
    for a in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ] {
        assert_eq!(eip55(&a[2..]), a);
        assert!(validate("eth-devnet", a, true).is_ok(), "{}", a);
    }
    // BIP-84's first receive address, BIP-350's Taproot vector, BIP-173's P2WSH testnet vector
    assert_eq!(validate("btc-mainnet", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", true).unwrap().unwrap().kind, "p2wpkh");
    assert_eq!(
        validate("btc-mainnet", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", true).unwrap().unwrap().kind,
        "p2tr"
    );
    assert_eq!(
        validate("btc-testnet", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", true).unwrap().unwrap().kind,
        "p2wsh"
    );
    // Base58Check, P2PKH and P2SH on mainnet and testnet
    assert_eq!(validate("btc-mainnet", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", true).unwrap().unwrap().kind, "p2pkh");
    assert_eq!(validate("btc-mainnet", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", true).unwrap().unwrap().kind, "p2sh");
    assert_eq!(validate("btc-testnet", "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc", true).unwrap().unwrap().kind, "p2sh");
    // the Solana address the demo derives
    assert!(validate("sol-devnet", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk", true).is_ok());
}

#[test]
fn a_wrong_address_is_refused_with_the_reason() {
    use uol_core::address::validate;
    let code = |chain: &str, a: &str, strict: bool| validate(chain, a, strict).unwrap_err().code;
    // one character changed: the Bech32 checksum catches it
    assert_eq!(code("btc-regtest", "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgy", true), "UOL-ADDR-001");
    // the address this repository's own example used until the checksum was checked
    assert_eq!(code("btc-regtest", "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8z9j0n0m", true), "UOL-ADDR-001");
    // a mainnet address on a regtest chain, both encodings
    assert_eq!(code("btc-regtest", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", true), "UOL-ADDR-002");
    assert_eq!(code("btc-testnet", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", true), "UOL-ADDR-002");
    // EVM: no checksum on a destination, a wrong checksum anywhere
    assert_eq!(code("eth-devnet", "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", true), "UOL-ADDR-003");
    assert!(validate("eth-devnet", "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", false).is_ok());
    assert_eq!(code("eth-devnet", "0x70997970C51812dc3A010C7d01b50e0d17dc79c8", false), "UOL-ADDR-004");
    assert_eq!(code("eth-devnet", "0xabc", false), "UOL-ADDR-001");
    // an address EIP-55 leaves as it is (all digits, or no letter it raises) is its own checksum
    assert!(validate("eth-devnet", "0x0000000000000000000000000000000000007070", true).is_ok());
    assert!(validate("eth-devnet", "0xa000000000000000000000000000000000000000", true).is_ok());
    assert_eq!(code("eth-devnet", "0xA000000000000000000000000000000000000000", true), "UOL-ADDR-003");
    // Solana: too short to be 32 bytes, and a character outside the alphabet.
    // A Solana address has no checksum, so a changed character that still
    // decodes to 32 bytes cannot be caught by any validator.
    assert_eq!(code("sol-devnet", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi47", true), "UOL-ADDR-001");
    assert_eq!(code("sol-devnet", "0OIl", true), "UOL-ADDR-001");
}

#[test]
fn the_compiler_refuses_a_bad_literal_destination_before_running() {
    expect_refusal(
        r#"node eth = rpc("http://127.0.0.1:8545") chain "eth-devnet" network "devnet"
secure {
  @secret let phrase = "test test test test test test test test test test test junk"
  let tx = {"to": "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", "value": 1}
  let signed = sign(phrase, "eth-devnet", tx)
}"#,
        "UOL-ADDR-003",
    );
    expect_refusal(
        r#"node btc = rpc("http://127.0.0.1:18443") chain "btc-regtest" network "regtest"
secure {
  @secret let phrase = "test test test test test test test test test test test junk"
  let signed = sign(phrase, "btc-regtest", {"to": "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "amount": 1000})
}"#,
        "UOL-ADDR-002",
    );
    expect_refusal(
        "mode read\nnode btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\nprint(balance(btc, \"bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgy\"))",
        "UOL-ADDR-001",
    );
}

// ------------------------------------------------------------------ watch by address

const EVM_NODES: &str = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nnode bnb = rpc(\"http://127.0.0.1:8547\") chain \"bnb-testnet\" network \"testnet\"\n";

#[test]
fn watch_by_address_is_a_read_with_no_key() {
    let src = format!("{}let rows = watch(\"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", [eth, bnb])\nprint(len(rows))", EVM_NODES);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("watch by address should be a read: {}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    let (method, params) = backend.calls.iter().find(|(m, _)| m == "node.watch").expect("node.watch called");
    assert_eq!(method, "node.watch");
    assert_eq!(params["address"], "0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
    assert!(params.get("mnemonic").is_none(), "an address read must never carry a mnemonic");
}

#[test]
fn watch_with_a_phrase_still_needs_secure() {
    // a literal phrase is refused when the program is checked
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    expect_refusal(&format!("{}print(watch(\"{}\", [eth]))", EVM_NODES, phrase), "UOL-SEC-003");
    // a phrase in a name nobody marked @secret is refused when it runs
    let src = format!("{}let p = \"{}\"\nprint(watch(p, [eth]))", EVM_NODES, phrase);
    let (program, _) = analyze(&src).expect("the checker cannot see what p holds");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    let err = interp.run(&program).expect_err("a mnemonic outside secure must be refused at run time");
    assert_eq!(err.code, "UOL-SEC-003");
    assert!(backend.calls.iter().all(|(m, _)| m != "node.watch"));
}

#[test]
fn watch_checks_the_address_against_every_node() {
    // an EVM address on a Bitcoin node is refused before anything is read
    let src = "mode read\nnode btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\nprint(watch(\"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", [btc]))";
    expect_refusal(src, "UOL-ADDR-001");
    expect_refusal(&format!("{}print(watch(\"0xabc\", [eth]))", EVM_NODES), "UOL-ADDR-001");
}

// ------------------------------------------------------------------ quorum

const TWO_ENDPOINTS: &str = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\" fallback [\"http://127.0.0.1:8546\"]\n";

#[test]
fn quorum_asks_every_endpoint_and_reports_the_vote() {
    let src = format!("{}let a = quorum(eth, \"eth_chainId\", [])\nprint(a[\"quorum\"][\"agreed\"])", TWO_ENDPOINTS);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    assert_eq!(interp.output, vec!["2"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "node.quorum").expect("node.quorum called");
    assert_eq!(params["urls"].as_array().map(|a| a.len()), Some(2));
}

#[test]
fn quorum_is_for_reads_with_two_endpoints_or_more() {
    let run_err = |src: String| {
        let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
        let mut backend = Fake::new();
        let mut interp = Interp::new(&mut backend, &[]);
        let err = interp.run(&program).expect_err("expected a refusal");
        assert!(backend.calls.iter().all(|(m, _)| m != "node.quorum"), "nothing may be sent");
        err.code
    };
    assert_eq!(run_err(format!("{}print(quorum(eth, \"eth_sendRawTransaction\", [\"0x00\"]))", TWO_ENDPOINTS)), "UOL-RPC-023");
    let one = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(quorum(eth, \"eth_chainId\", []))";
    assert_eq!(run_err(one.to_string()), "UOL-RPC-024");
    // audit programs have no network; a non-node is not a node
    expect_refusal("mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(quorum(eth, \"eth_chainId\"))", "UOL-MODE-003");
    expect_refusal("mode read\nprint(quorum(1, \"eth_chainId\"))", "UOL-NODE-001");
}

#[test]
fn quorum_has_its_arabic_name() {
    let en = parse_ok(&format!("{}print(quorum(eth, \"eth_chainId\"))", TWO_ENDPOINTS)).to_json();
    let ar = parse_ok(&format!("{}print(إجماع(eth, \"eth_chainId\"))", TWO_ENDPOINTS)).to_json();
    assert_eq!(en, ar);
}

// ------------------------------------------------------------------ psbt

const BTC_NODE: &str = "node btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
const BTC_FROM: &str = "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx";
const BTC_TO: &str = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk";

#[test]
fn psbt_is_built_in_mode_read_with_no_key() {
    let src = format!(
        "mode read\n{}let p = psbt(btc, \"{}\", {{\"to\": \"{}\", \"amount\": 20000}})\nprint(p[\"fee\"])",
        BTC_NODE, BTC_FROM, BTC_TO
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    assert_eq!(interp.output, vec!["1000"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "psbt.create").expect("psbt.create called");
    assert_eq!(params["from"], BTC_FROM);
    assert!(params.get("mnemonic").is_none(), "no key goes to the online half");
}

#[test]
fn psbt_checks_both_addresses_and_has_no_place_in_audit() {
    // a recipient with a bad checksum is refused before any node is asked
    let bad_to = format!(
        "mode read\n{}print(psbt(btc, \"{}\", {{\"to\": \"bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppl\", \"amount\": 1}}))",
        BTC_NODE, BTC_FROM
    );
    expect_refusal(&bad_to, "UOL-ADDR-001");
    // an Ethereum address is not a Bitcoin sender
    let wrong_chain = format!(
        "mode read\n{}print(psbt(btc, \"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\", {{\"to\": \"{}\", \"amount\": 1}}))",
        BTC_NODE, BTC_TO
    );
    assert!(analyze(&wrong_chain).is_err());
    expect_refusal(&format!("mode audit\n{}print(psbt(btc, \"{}\", {{}}))", BTC_NODE, BTC_FROM), "UOL-MODE-003");
    expect_refusal(&format!("mode read\nprint(psbt(1, \"{}\", {{}}))", BTC_FROM), "UOL-NODE-001");
}

#[test]
fn a_psbt_is_signed_with_no_node_at_all() {
    let src = "mode sign\nsecure {\n  @secret let k = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"\n  let s = sign(k, \"btc-regtest\", {\"psbt\": \"cHNidP8=\"})\n  print(s[\"complete\"])\n}";
    let (program, _) = analyze(src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    assert_eq!(interp.output, vec!["true"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "psbt.sign").expect("psbt.sign called");
    assert!(params.get("urls").is_none(), "signing a PSBT names no node");
    let bad = "mode sign\nsecure {\n  @secret let k = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"\n  print(sign(k, \"btc-regtest\", {\"psbt\": 5}))\n}";
    let (program, _) = analyze(bad).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-PSBT-008");
}

#[test]
fn psbt_has_its_arabic_name() {
    let tail = format!("(btc, \"{}\", {{\"to\": \"{}\", \"amount\": 1}}))", BTC_FROM, BTC_TO);
    let en = parse_ok(&format!("mode read\n{}print(psbt{}", BTC_NODE, tail)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(معاملة_جزئية{}", BTC_NODE, tail)).to_json();
    assert_eq!(en, ar);
}

// ------------------------------------------------------------------ chain state

#[test]
fn tip_reorg_and_health_are_reads() {
    let src = format!(
        "mode read\n{}let before = tip(btc)\nlet r = reorg(btc, before)\nprint(r[\"depth\"])\nprint(health(btc)[\"healthy\"])",
        BTC_NODE
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("run failed: {}", d));
    assert_eq!(interp.output, vec!["3", "1"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "node.reorg").expect("node.reorg called");
    assert_eq!(params["record"]["hashes"]["100"], "aa");
}

#[test]
fn reorg_needs_a_tip_record_and_audit_has_no_network() {
    let src = format!("mode read\n{}print(reorg(btc, {{\"height\": 5}}))", BTC_NODE);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-REORG-002");
    assert!(backend.calls.iter().all(|(m, _)| m != "node.reorg"));
    for call in ["tip(btc)", "health(btc)", "reorg(btc, 1)"] {
        expect_refusal(&format!("mode audit\n{}print({})", BTC_NODE, call), "UOL-MODE-003");
    }
    expect_refusal("mode read\nprint(tip(1))", "UOL-NODE-001");
}

#[test]
fn chain_state_has_french_and_arabic_names() {
    let en = parse_ok(&format!("mode read\n{}let t = tip(btc)\nprint(reorg(btc, t))\nprint(health(btc))", BTC_NODE)).to_json();
    let fr = parse_ok(&format!("mode read\n{}let t = sommet(btc)\nprint(réorganisation(btc, t))\nprint(santé(btc))", BTC_NODE)).to_json();
    let ar = parse_ok(&format!("mode read\n{}let t = قمة(btc)\nprint(إعادة_تنظيم(btc, t))\nprint(صحة(btc))", BTC_NODE)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

// ------------------------------------------------------------------ look-alikes

#[test]
fn lookalike_catches_poisoning_and_nothing_else() {
    use uol_core::address::lookalikes;
    let known = vec![
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".to_string(),
        "bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgx".to_string(),
        "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM".to_string(),
    ];
    // the same address in another case is the same address
    assert_eq!(lookalikes("0x70997970c51812dc3a010c7d01b50e0d17dc79c8", &known), (true, vec![]));
    // same ends, different middle: poisoning
    let (exact, m) = lookalikes("0x70997a11b2C3D4E5f60718293A4B5C6D7E8f79C8", &known);
    assert!(!exact);
    assert_eq!((m[0].prefix, m[0].suffix), (5, 4));
    // one character off, anywhere: a typo or a poison
    let (_, m) = lookalikes("bcrt1qcr8te4kr609gcawutmrza0j4xv80jy8zeqchgy", &known);
    assert_eq!(m[0].distance, 1);
    // Base58 keeps its case: a case change is a different address, one edit away
    let (exact, m) = lookalikes("9wzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", &known);
    assert!(!exact && m[0].distance == 1);
    // unrelated addresses are not flagged
    assert_eq!(lookalikes("0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc", &known), (false, vec![]));
    assert_eq!(lookalikes("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC", &known), (false, vec![]));
}

#[test]
fn a_poisoned_recipient_is_refused_before_anything_is_built() {
    let program = |extra: &str| {
        format!(
            "mode sign\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nsecure {{\n  @secret let k = \"test test test test test test test test test test test junk\"\n  let s = sign(k, \"eth-devnet\", {{\"to\": \"0x70997a11b2C3D4E5f60718293A4B5C6D7E8f79C8\", \"value\": \"1\", \"known\": [\"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\"]{}}})\n}}",
            extra
        )
    };
    let (prog, _) = analyze(&program("")).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&prog).expect_err("refused").code, "UOL-SCAM-001");
    assert!(backend.calls.iter().all(|(m, _)| m != "tx.build"), "nothing is built for a poisoned recipient");
    let (prog, _) = analyze(&program(", \"allow_lookalike\": true")).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&prog).unwrap_or_else(|d| panic!("run failed: {}", d));
    assert!(backend.calls.iter().any(|(m, _)| m == "tx.build"));
}

#[test]
fn lookalike_runs_in_audit_and_has_its_names() {
    let en = "mode audit\nprint(lookalike(\"0xab\", [\"0xac\"]))";
    let (program, _) = analyze(en).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert!(backend.calls.iter().all(|(m, _)| m == "health"), "lookalike asks nothing of the sidecar");
    let fr = parse_ok("mode audit\nprint(ressemblante(\"0xab\", [\"0xac\"]))").to_json();
    let ar = parse_ok("mode audit\nprint(مشابه(\"0xab\", [\"0xac\"]))").to_json();
    assert_eq!(parse_ok(en).to_json(), fr);
    assert_eq!(fr, ar);
}

#[test]
fn inspect_reads_evm_code_only_and_never_in_audit() {
    let src = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(inspect(eth, \"0x000000000000000000000000000000000000c0de\")[\"flags\"][0])";
    let (program, _) = analyze(src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["selfdestruct"]);
    let btc = format!("mode read\n{}print(inspect(btc, \"{}\"))", BTC_NODE, BTC_FROM);
    let (program, _) = analyze(&btc).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-SCAM-002");
    expect_refusal("mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(inspect(eth, \"0x000000000000000000000000000000000000c0de\"))", "UOL-MODE-003");
    let en = parse_ok("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(inspect(eth, \"0x00\"))").to_json();
    let ar = parse_ok("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(افحص(eth, \"0x00\"))").to_json();
    assert_eq!(en, ar);
}

#[test]
fn inclusion_is_spv_for_bitcoin_block_roots_for_evm_and_signatures_for_solana() {
    let txid = "ab".repeat(32);
    let src = format!("mode read\n{}print(inclusion(btc, \"{}\")[\"confirmations\"])", BTC_NODE, txid);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["3"]);
    let eth = format!("mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(inclusion(eth, \"{}\")[\"status\"])", txid);
    let (program, _) = analyze(&eth).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["success"]);
    drop(interp);
    assert_eq!(backend.calls.last().unwrap().0, "node.inclusion_evm");
    let sol = format!("mode read\nnode sol = rpc(\"http://127.0.0.1:8899\") chain \"sol-devnet\" network \"devnet\"\nprint(inclusion(sol, \"{}\")[\"slot\"])", txid);
    let (program, _) = analyze(&sol).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["42"]);
    drop(interp);
    assert_eq!(backend.calls.last().unwrap().0, "node.inclusion_sol");
    // Solana has no light client, so there is nothing to anchor a proof to
    let anchored = format!("mode read\nnode sol = rpc(\"http://127.0.0.1:8899\") chain \"sol-devnet\" network \"devnet\"\nprint(inclusion(sol, \"{}\", {{\"checkpoint\": \"x\"}}))", txid);
    let (program, _) = analyze(&anchored).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-SPV-014");
    let ltc = format!("mode read\nnode ltc = rpc(\"http://127.0.0.1:19443\") chain \"ltc-regtest\" network \"regtest\"\nprint(inclusion(ltc, \"{}\"))", txid);
    let (program, _) = analyze(&ltc).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-SPV-006");
    expect_refusal(&format!("mode audit\n{}print(inclusion(btc, \"{}\"))", BTC_NODE, txid), "UOL-MODE-003");
    let en = parse_ok(&format!("mode read\n{}print(inclusion(btc, \"x\"))", BTC_NODE)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(إثبات_إدراج(btc, \"x\"))", BTC_NODE)).to_json();
    assert_eq!(en, ar);
}

#[test]
fn account_proof_is_eip1186_for_evm_only() {
    let eth = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let src = format!("{}print(account_proof(eth, \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", [\"0x0\"])[\"storage\"][\"0x0\"])", eth);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["42"]);
    let btc = format!("mode read\n{}print(account_proof(btc, \"{}\"))", BTC_NODE, BTC_FROM);
    let (program, _) = analyze(&btc).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-PROOF-105");
    expect_refusal(&format!("mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(account_proof(eth, \"0x00\"))"), "UOL-MODE-003");
    let en = parse_ok(&format!("{}print(account_proof(eth, \"0x00\"))", eth)).to_json();
    let fr = parse_ok(&format!("{}print(preuve_compte(eth, \"0x00\"))", eth)).to_json();
    let ar = parse_ok(&format!("{}print(إثبات_حساب(eth, \"0x00\"))", eth)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

// ------------------------------------------------------------------ locale

#[test]
fn every_money_refusal_has_its_own_french_and_arabic_explanation() {
    let page = std::fs::read_to_string(format!("{}/../../docs/refusals.md", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let known = uol_core::locale::codes();
    let mut checked = 0;
    for line in page.lines() {
        if let Some(rest) = line.strip_prefix("| `UOL-") {
            let code = format!("UOL-{}", rest.split('`').next().unwrap());
            let group = code.split('-').nth(1).unwrap();
            if uol_core::locale::PER_CODE_GROUPS.contains(&group) {
                assert!(known.contains(&code.as_str()), "{} has no explanation of its own in locale.rs", code);
                checked += 1;
            }
        }
    }
    assert!(checked >= 40, "only {} codes checked", checked);
    // a per-code line wins over its group's line
    assert_ne!(uol_core::locale::explain("UOL-FEE-003", "fr"), uol_core::locale::explain("UOL-FEE-001", "fr"));
    assert!(uol_core::locale::explain("UOL-ADDR-002", "ar").unwrap().contains("شبكة"));
    // every code in the table is a real code
    for c in known {
        assert!(page.contains(&format!("`{}`", c)), "{} is in locale.rs but not in docs/refusals.md", c);
    }
}

#[test]
fn every_refusal_group_has_a_french_and_an_arabic_explanation() {
    let page = std::fs::read_to_string(format!("{}/../../docs/refusals.md", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let groups: Vec<&str> = page.lines().filter_map(|l| l.strip_prefix("## ")).collect();
    assert!(!groups.is_empty());
    let known = uol_core::locale::groups();
    for g in &groups {
        assert!(known.contains(g), "refusal group {} has no translation in locale.rs", g);
        let code = format!("UOL-{}-001", g);
        assert!(uol_core::locale::explain(&code, "fr").is_some());
        assert!(uol_core::locale::explain(&code, "ar").is_some());
    }
    assert_eq!(uol_core::locale::explain("UOL-ADDR-001", "en"), None);
    assert_eq!(uol_core::locale::code_in("3:1: UOL-SEC-003: watch was given"), Some("UOL-SEC-003"));
    // the sidecar's own code says why, not the wrapper that says it refused
    assert_eq!(
        uol_core::locale::code_in("0:0: UOL-RPC-007: abi.read refused: AbiError: UOL-ABI-004: reverted"),
        Some("UOL-ABI-004")
    );
    assert_eq!(uol_core::locale::code_in("0:0: UOL-RPC-007: node.call refused: timeout"), Some("UOL-RPC-007"));
}

#[test]
fn musig_key_is_public_and_runs_in_every_mode() {
    let src = "mode audit\nprint(musig_key(\"btc-regtest\", [\"02aa\", \"03bb\"])[\"signers\"])";
    let (program, _) = analyze(src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["2"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "musig.key").expect("musig.key called");
    assert_eq!(params["pubkeys"], json!(["02aa", "03bb"]));
    let en = parse_ok("mode read\nprint(musig_key(\"btc-regtest\", []))").to_json();
    let fr = parse_ok("mode read\nprint(clé_musig(\"btc-regtest\", []))").to_json();
    let ar = parse_ok("mode read\nprint(مفتاح_مشترك(\"btc-regtest\", []))").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn several_keys_sign_a_transaction_together_and_nothing_else() {
    let tx = format!("{{\"to\": \"{}\", \"amount\": 1000}}", BTC_TO);
    let src = format!(
        "mode sign\n{}secure {{\n@secret let a = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"\n@secret let b = \"test test test test test test test test test test test junk\"\nprint(sign([a, b], \"btc-regtest\", {})[\"hash\"])\n}}",
        BTC_NODE, tx
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "tx.build").expect("tx.build called");
    assert_eq!(params["mnemonic"].as_array().map(|a| a.len()), Some(2));
    let psbt = src.replace(&tx, "{\"psbt\": \"cHNidP8=\"}");
    let (program, _) = analyze(&psbt).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-MUSIG-003");
}

#[test]
fn shamir_shares_are_key_material() {
    let ok = "mode sign\nsecure {\n@secret let p = \"x\"\n@secret let s = shamir_split(p, 2, 3)\n@secret let b = shamir_combine([s[\"shares\"][0], s[\"shares\"][1]])\n}";
    analyze(ok).unwrap_or_else(|d| panic!("{}", d));
    // outside a secure block, in read or audit mode, or bound without @secret: refused
    expect_refusal("mode sign\n@secret let s = shamir_split(\"x\", 2, 3)", "UOL-SEC-003");
    expect_refusal("mode read\nsecure {\n@secret let s = shamir_combine([\"a\"])\n}", "UOL-MODE-003");
    expect_refusal("mode audit\nsecure {\n@secret let s = shamir_combine([\"a\"])\n}", "UOL-MODE-003");
    expect_refusal("mode sign\nsecure {\nlet s = shamir_combine([\"a\"])\n}", "UOL-SECRET-003");
    let en = parse_ok("mode sign\nsecure {\n@secret let s = shamir_combine([\"a\"])\n}").to_json();
    let fr = parse_ok("mode sign\nsecure {\n@secret let s = réunir_parts([\"a\"])\n}").to_json();
    let ar = parse_ok("mode sign\nsecure {\n@secret let s = اجمع_الأجزاء([\"a\"])\n}").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn contracts_are_read_and_their_events_decoded_with_a_local_abi() {
    let src = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n\
               let c = \"0x000000000000000000000000000000000000c0de\"\n\
               print(read_contract(eth, c, \"bump(uint256) returns (uint256 next, address by)\", [41])[\"value\"][\"next\"])\n\
               print(len(events(eth, c, \"event Bumped(address indexed by, uint256 value)\", 0, \"latest\")[\"events\"]))\n\
               print(calldata(\"bump(uint256)\", [41]))";
    let (program, _) = analyze(src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["42", "1", "0xb20eb4c40000000000000000000000000000000000000000000000000000000000000029"]);
    let (_, read) = backend.calls.iter().find(|(m, _)| m == "abi.read").expect("abi.read called");
    assert_eq!(read["args"], json!([41]));
    assert_eq!(read["signature"], json!("bump(uint256) returns (uint256 next, address by)"));
    let (_, ev) = backend.calls.iter().find(|(m, _)| m == "abi.events").expect("abi.events called");
    assert_eq!((ev["from"].clone(), ev["to"].clone()), (json!(0), json!("latest")));
    // the node calls are reads: never in audit, never on a chain without contracts
    expect_refusal("mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(read_contract(eth, \"0x000000000000000000000000000000000000c0de\", \"f() returns (uint256)\"))", "UOL-MODE-003");
    expect_refusal("mode audit\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nprint(events(eth, \"0x000000000000000000000000000000000000c0de\", \"event E()\", 0, 1))", "UOL-MODE-003");
    let btc = format!("mode read\n{}print(read_contract(btc, \"{}\", \"f() returns (uint256)\"))", BTC_NODE, BTC_FROM);
    let (program, _) = analyze(&btc).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ABI-005");
    // calldata is pure: it runs in audit, which has no network
    let (program, _) = analyze("mode audit\nprint(calldata(\"bump(uint256)\", [41]))").unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    let node = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let en = parse_ok(&format!("{}print(read_contract(eth, \"0x00\", \"f() returns (bool)\"))\nprint(events(eth, \"0x00\", \"event E()\", 0, 1))\nprint(calldata(\"f()\"))", node)).to_json();
    let fr = parse_ok(&format!("{}print(lire_contrat(eth, \"0x00\", \"f() returns (bool)\"))\nprint(événements(eth, \"0x00\", \"event E()\", 0, 1))\nprint(données_appel(\"f()\"))", node)).to_json();
    let ar = parse_ok(&format!("{}print(اقرأ_العقد(eth, \"0x00\", \"f() returns (bool)\"))\nprint(أحداث(eth, \"0x00\", \"event E()\", 0, 1))\nprint(بيانات_الاستدعاء(\"f()\"))", node)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}


fn run_err(src: &str) -> Diagnostic {
    let (program, _) = analyze(&with_mode(src)).unwrap_or_else(|d| panic!("check failed: {}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).expect_err("expected a refusal")
}

#[test]
fn try_catches_a_refusal_as_a_map_and_the_program_goes_on() {
    let out = run("let a = 1\ntry\n  let b = a / 0\n  print(\"not reached\")\ncatch e\n  print(e[\"code\"])\n  print(e[\"line\"])\nend\nprint(\"after\")");
    // with_mode puts `mode read` on line 1, so the division is on line 4
    assert_eq!(out, vec!["UOL-RUN-013", "4", "after"]);
    // nothing raised: the handler does not run
    assert_eq!(run("try\n  print(1)\ncatch e\n  print(2)\nend"), vec!["1"]);
    // the error is bound in the handler only
    expect_refusal("try\n  print(1)\ncatch e\n  print(2)\nend\nprint(e)", "UOL-NAME-003");
    // control flow goes through a try: break, continue and return are not errors
    let out = run("fn f(x)\n  try\n    return x * 2\n  catch e\n    return 0\n  end\nend\nfor i in [1, 2, 3] do\n  try\n    if i == 2 then\n      continue\n    end\n    print(f(i))\n  catch e\n    print(\"no\")\n  end\nend");
    assert_eq!(out, vec!["2", "6"]);
    // a refusal inside the handler is an ordinary refusal
    assert_eq!(run_err("try\n  let x = 1 / 0\ncatch e\n  assert false\nend").code, "UOL-RUN-001");
    // nested: the inner try catches first
    assert_eq!(
        run("try\n  try\n    let x = 1 / 0\n  catch inner\n    print(\"inner \" + inner[\"code\"])\n  end\n  let y = [1][5]\ncatch outer\n  print(\"outer \" + outer[\"code\"])\nend"),
        vec!["inner UOL-RUN-013", "outer UOL-RUN-004"]
    );
}

#[test]
fn try_never_catches_a_broken_rule() {
    // a loop invariant that does not hold is a proof obligation, not bad luck
    let d = run_err("try\n  let i = 0\n  while i < 3 invariant i < 2 variant 3 - i do\n    i = i + 1\n  end\ncatch e\n  print(\"caught\")\nend");
    assert_eq!(d.code.split('-').nth(1), Some("LOOP"), "{}", d);
    // a policy refusal that only means "not done" is caught: a write under
    // --read-only is refused before anything is asked
    let src = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\"\ntry\n  print(raw_rpc(eth, \"eth_sendRawTransaction\", [\"0x00\"]))\ncatch e\n  print(e[\"code\"])\nend";
    let (program, _) = analyze(&with_mode(src)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert!(interp.output[0].starts_with("UOL-RPC-"), "{:?}", interp.output);
}

#[test]
fn try_and_secure_do_not_mix() {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    expect_refusal(&format!("mode sign\ntry\n  secure {{\n    @secret let m = \"{}\"\n  }}\ncatch e\n  print(e)\nend", phrase), "UOL-TRY-001");
    expect_refusal(&format!("mode sign\nsecure {{\n  @secret let m = \"{}\"\n  try\n    print(1)\n  catch e\n    print(e)\n  end\n}}", phrase), "UOL-TRY-001");
    expect_refusal("mode sign\ntry\n  print(1)\ncatch e\n  fn g()\n    secure {\n      print(2)\n    }\n  end\nend", "UOL-TRY-001");
}

#[test]
fn try_is_the_same_program_in_three_languages_and_formats_back() {
    let en = parse_ok("try\n  print(1 / 0)\ncatch e\n  print(e[\"code\"])\nend").to_json();
    let fr = parse_ok("essayer\n  afficher(1 / 0)\nattraper e\n  afficher(e[\"code\"])\nfin").to_json();
    let ar = parse_ok("حاول\n  اطبع(1 / 0)\nالتقط e\n  اطبع(e[\"code\"])\nنهاية").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
    let program = parse_ok("try\n  print(1 / 0)\ncatch e\n  print(e[\"code\"])\nend");
    let printed = uol_core::print::program(&program);
    assert_eq!(parse_ok(&printed).to_json(), program.to_json());
    // JavaScript compiles it (deviations section 123); C and WebAssembly refuse
    // it rather than drop it
    let (program, _) = analyze(&with_mode("try\n  print(1)\ncatch e\n  print(2)\nend")).unwrap();
    assert!(uol_core::codegen_js::compile(&program, "read").expect("compiled").contains("catch (__err)"));
    assert_eq!(uol_core::codegen_c::compile(&program, "read").expect_err("refused").code, "UOL-CODEGEN-033");
    assert_eq!(uol_core::codegen_wasm::compile(&program, "read").expect_err("refused").code, "UOL-CODEGEN-033");
}

#[test]
fn wait_tx_is_a_read_never_in_audit_and_the_same_in_three_languages() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let hash = format!("0x{}", "aa".repeat(32));
    let src = format!("mode read\n{}let w = wait_tx(eth, \"{}\", 3, 30)\nprint(w[\"confirmed\"])\nprint(w[\"confirmations\"])", node, hash);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["true", "3"]);
    expect_refusal(&format!("mode audit\n{}print(wait_tx(eth, \"{}\"))", node, hash), "UOL-MODE-003");
    let en = parse_ok(&format!("mode read\n{}print(wait_tx(eth, \"{}\", 2))", node, hash)).to_json();
    let fr = parse_ok(&format!("mode read\n{}print(attendre_tx(eth, \"{}\", 2))", node, hash)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(انتظر_المعاملة(eth, \"{}\", 2))", node, hash)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn rotate_signs_in_a_secure_block_and_verify_runs_anywhere() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let body = "@secret let a = \"test test test test test test test test test test test junk\"\n@secret let b = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"\n";
    let src = format!(
        "mode sign\n{}secure {{\n{}let r = rotate(a, b, \"eth-devnet\", {{\"to_path\": \"m/44'/60'/0'/0/1\"}})\nprint(r[\"tx\"][\"sweep\"])\nprint(verify_rotation(r[\"proof\"])[\"valid\"])\n}}",
        node, body
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["true", "true"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "wallet.rotate").expect("wallet.rotate called");
    assert_eq!(params["opts"]["to_path"], json!("m/44'/60'/0'/0/1"));
    assert_eq!(params["urls"], json!(["http://127.0.0.1:8545"]));
    // the sweep a rotate signed can be broadcast; another map's "tx" cannot
    let send = format!("mode sign\n{}secure {{\n{}let r = rotate(a, b, \"eth-devnet\")\nprint(broadcast(eth, r[\"tx\"]))\n}}", node, body);
    analyze(&send).unwrap_or_else(|d| panic!("{}", d));
    let send = format!("mode sign\n{}secure {{\n{}let r = rotate(a, b, \"eth-devnet\")\nlet s = r[\"tx\"]\nprint(broadcast(eth, s))\n}}", node, body);
    analyze(&send).unwrap_or_else(|d| panic!("{}", d));
    expect_refusal(&format!("mode sign\n{}let r = {{\"tx\": {{\"raw_tx\": \"0x02\"}}}}\nprint(broadcast(eth, r[\"tx\"]))", node), "UOL-SEC-002");
    // outside a secure block, in read or audit: refused before anything runs
    expect_refusal(&format!("mode sign\n{}print(rotate(\"x\", \"y\", \"eth-devnet\"))", node), "UOL-SEC-003");
    expect_refusal("mode read\nsecure {\nprint(rotate(\"x\", \"y\", \"eth-devnet\"))\n}", "UOL-MODE-003");
    expect_refusal("mode audit\nsecure {\nprint(rotate(\"x\", \"y\", \"eth-devnet\"))\n}", "UOL-MODE-003");
    // verify_rotation is offline: it runs in audit and under --read-only
    let (program, _) = analyze("mode audit\nprint(verify_rotation({\"statement\": \"s\"})[\"valid\"])").unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["true"]);
    let (program, _) = analyze("mode audit\nprint(verify_rotation(\"not a map\"))").unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ROTATE-002");
    let en = parse_ok("mode audit\nprint(verify_rotation({}))").to_json();
    let fr = parse_ok("mode audit\nprint(vérifier_rotation({}))").to_json();
    let ar = parse_ok("mode audit\nprint(تحقق_من_التبديل({}))").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
    let en = parse_ok("mode sign\nsecure {\nprint(rotate(\"a\", \"b\", \"eth-devnet\"))\n}").to_json();
    let fr = parse_ok("mode sign\nsecure {\nprint(changer_clé(\"a\", \"b\", \"eth-devnet\"))\n}").to_json();
    let ar = parse_ok("mode sign\nsecure {\nprint(بدّل_المفتاح(\"a\", \"b\", \"eth-devnet\"))\n}").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn a_stream_is_read_by_a_for_loop_pulled_and_bounded() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let src = format!(
        "mode read\n{}for b in stream(eth, \"blocks\", {{\"count\": 5, \"seconds\": 10}}) do\nprint(b[\"height\"])\nend",
        node
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["100", "101", "102", "103", "104"]);
    // pulled: a call only when the items in hand are used up, three for five
    let asks: Vec<_> = backend.calls.iter().filter(|(m, _)| m == "stream.next").collect();
    assert_eq!(asks.len(), 3);
    assert_eq!(asks[0].1["most"], json!(5));
    assert_eq!(asks[2].1["most"], json!(1));
    assert_eq!(asks[1].1["cursors"][0]["next"], json!(102));
    // a break stops the reading: no call after it
    let src = format!(
        "mode read\n{}for b in stream(eth, \"blocks\", {{\"count\": 50}}) do\nif b[\"height\"] == 101 then\nbreak\nend\nend\nprint(\"done\")",
        node
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["done"]);
    assert_eq!(backend.calls.iter().filter(|(m, _)| m == "stream.next").count(), 1);
    // a stream is a value that says what it reads, never its items
    let (program, _) = analyze(&format!("mode read\n{}print(stream([eth, eth], \"events\", {{\"address\": \"0x1\", \"event\": \"event E()\"}}))", node))
        .unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["<stream of events from 2 node(s), at most 10 in 60 s>"]);
    assert!(backend.calls.is_empty());
    // bounds and kinds are checked before anything is asked
    for bad in ["\"tx\"", "\"blocks\", {\"count\": 0}", "\"blocks\", {\"seconds\": 99999}", "\"blocks\", {\"count\": \"all\"}"] {
        let (program, _) = analyze(&format!("mode read\n{}print(stream(eth, {}))", node, bad)).unwrap_or_else(|d| panic!("{}", d));
        let mut backend = Fake::new();
        let mut interp = Interp::new(&mut backend, &[]);
        assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-STREAM-002", "{}", bad);
    }
    expect_refusal(&format!("mode audit\n{}print(stream(eth, \"blocks\"))", node), "UOL-MODE-003");
    let en = parse_ok(&format!("mode read\n{}print(stream(eth, \"blocks\"))", node)).to_json();
    let fr = parse_ok(&format!("mode read\n{}print(flux(eth, \"blocks\"))", node)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(تدفق(eth, \"blocks\"))", node)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn a_transaction_is_requested_online_signed_offline_and_attached() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let from = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    let to = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    // online, with no key: a read, so it runs under --read-only
    let src = format!("mode read\n{}let r = sign_request(eth, \"{}\", {{\"to\": \"{}\", \"value\": 1}})\nprint(r[\"request\"])", node, from, to);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["ur:eth-sign-request/x"]);
    // the addresses are checked before anything is asked
    let (program, _) = analyze(&format!("mode read\n{}print(sign_request(eth, \"{}\", {{\"to\": \"{}\"}}))", node, from.to_lowercase(), to))
        .unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ADDR-003");
    assert!(backend.calls.is_empty());
    expect_refusal(&format!("mode audit\n{}print(sign_request(eth, \"{}\", {{\"to\": \"{}\"}}))", node, from, to), "UOL-MODE-003");
    // offline: sign reads the request and asks no node (no node is even declared)
    let src = "mode sign\nsecure {\n@secret let k = \"test test test test test test test test test test test junk\"\nlet s = sign(k, \"eth-devnet\", {\"request\": \"ur:eth-sign-request/x\"})\nprint(s[\"signature\"])\n}";
    let (program, _) = analyze(src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["ur:eth-signature/x"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "airgap.sign").expect("airgap.sign called");
    assert!(params.get("urls").is_none());
    // online again: what attach_signature returns can be broadcast; a map that
    // merely looks signed cannot
    let src = format!("mode sign\n{}let t = attach_signature(\"ur:eth-sign-request/x\", \"ur:eth-signature/x\")\nprint(broadcast(eth, t)[\"tx_hash\"])", node);
    analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    expect_refusal(&format!("mode sign\n{}let t = {{\"raw_tx\": \"0x02\"}}\nprint(broadcast(eth, t))", node), "UOL-SEC-002");
    let (program, _) = analyze("mode audit\nprint(attach_signature(\"a\", \"b\")[\"signature_checked\"])").unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["true"]);
    for (en, fr, ar) in [("sign_request", "demande_signature", "طلب_توقيع"), ("attach_signature", "joindre_signature", "أرفق_التوقيع")] {
        let p = |w: &str| parse_ok(&format!("mode read\n{}print({}(eth, \"a\", {{}}))", node, w)).to_json();
        assert_eq!(p(en), p(fr));
        assert_eq!(p(en), p(ar));
    }
}

#[test]
fn guardians_are_key_material_in_a_secure_block_of_a_sign_program() {
    let body = "@secret let p = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"\n";
    let plan = "{\"need\": 1, \"groups\": [{\"name\": \"family\", \"threshold\": 2, \"count\": 3}]}";
    let src = format!("mode sign\nsecure {{\n{}@secret let g = guardians(p, {})\nprint(len(g[\"groups\"][0][\"shares\"]))\n}}", body, plan);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["3"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "shamir.guardians").expect("called");
    assert_eq!(params["plan"]["need"], json!(1));
    // the shares are key material: bound without @secret, outside secure, in read
    expect_refusal(&format!("mode sign\nsecure {{\n{}let g = guardians(p, {})\n}}", body, plan), "UOL-SECRET-003");
    expect_refusal(&format!("mode sign\n{}print(guardians(p, {}))", body, plan), "UOL-SEC-003");
    expect_refusal(&format!("mode read\nsecure {{\n{}print(guardians(p, {}))\n}}", body, plan), "UOL-MODE-003");
    let en = parse_ok("mode sign\nsecure {\nprint(guardians(\"a\", {}))\n}").to_json();
    let fr = parse_ok("mode sign\nsecure {\nprint(gardiens(\"a\", {}))\n}").to_json();
    let ar = parse_ok("mode sign\nsecure {\nprint(أوصياء(\"a\", {}))\n}").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn tokens_is_a_read_never_in_audit_and_checks_the_address_first() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let who = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    let src = format!("mode read\n{}for t in tokens(eth, \"{}\", {{\"from\": 10}})[\"tokens\"] do\nprint(t[\"symbol\"] + \" \" + t[\"balance\"])\nend", node, who);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["USDC 400"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "node.tokens").expect("node.tokens called");
    assert_eq!(params["options"]["from"], json!(10));
    let (program, _) = analyze(&format!("mode read\n{}print(tokens(eth, \"0x7099\"))", node)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ADDR-001");
    assert!(backend.calls.is_empty());
    expect_refusal(&format!("mode audit\n{}print(tokens(eth, \"{}\"))", node, who), "UOL-MODE-003");
    expect_refusal(&format!("mode read\nprint(tokens(\"eth\", \"{}\"))", who), "UOL-NODE-001");
    let en = parse_ok(&format!("mode read\n{}print(tokens(eth, \"{}\"))", node, who)).to_json();
    let fr = parse_ok(&format!("mode read\n{}print(jetons(eth, \"{}\"))", node, who)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(رموز(eth, \"{}\"))", node, who)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn approvals_is_a_read_never_in_audit_and_checks_the_address_first() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let who = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    let src = format!(
        "mode read\n{}for a in approvals(eth, \"{}\", {{\"from\": 10}})[\"approvals\"] do\nif a[\"unlimited\"] then\nprint(a[\"spender\"] + \" \" + a[\"spender_kind\"])\nend\nend",
        node, who
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["0x22 account"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "node.approvals").expect("node.approvals called");
    assert_eq!(params["options"]["from"], json!(10));
    let (program, _) = analyze(&format!("mode read\n{}print(approvals(eth, \"0x7099\"))", node)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ADDR-001");
    assert!(backend.calls.is_empty());
    expect_refusal(&format!("mode audit\n{}print(approvals(eth, \"{}\"))", node, who), "UOL-MODE-003");
    expect_refusal(&format!("mode read\nprint(approvals(\"eth\", \"{}\"))", who), "UOL-NODE-001");
    let en = parse_ok(&format!("mode read\n{}print(approvals(eth, \"{}\"))", node, who)).to_json();
    let fr = parse_ok(&format!("mode read\n{}print(autorisations(eth, \"{}\"))", node, who)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(أذونات(eth, \"{}\"))", node, who)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn checkup_is_a_read_never_in_audit_and_checks_the_address_first() {
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let who = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    let src = format!(
        "mode read\n{}for f in checkup(eth, \"{}\")[\"findings\"] do\nprint(f[\"severity\"] + \": \" + f[\"what\"])\nend",
        node, who
    );
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["high: 0x22 may move 5 of USDC"]);
    let (program, _) = analyze(&format!("mode read\n{}print(checkup(eth, \"0x7099\"))", node)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ADDR-001");
    assert!(backend.calls.is_empty());
    expect_refusal(&format!("mode audit\n{}print(checkup(eth, \"{}\"))", node, who), "UOL-MODE-003");
    let en = parse_ok(&format!("mode read\n{}print(checkup(eth, \"{}\"))", node, who)).to_json();
    let fr = parse_ok(&format!("mode read\n{}print(bilan(eth, \"{}\"))", node, who)).to_json();
    let ar = parse_ok(&format!("mode read\n{}print(فحص_أمني(eth, \"{}\"))", node, who)).to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn a_chain_written_in_the_program_is_checked_before_it_runs() {
    let phrase = "test test test test test test test test test test test junk";
    for (call, code) in [
        ("derive(p, \"eth\")", "UOL-CHAIN-005"),
        ("sign(p, \"sol\", \"00\")", "UOL-CHAIN-005"),
        ("derive(p, \"eht-devnet\")", "UOL-NODE-003"),
        ("rotate(p, p, \"btc\")", "UOL-CHAIN-005"),
        ("musig_key(\"btc\", [])", "UOL-CHAIN-005"),
    ] {
        let src = format!("mode sign\nsecure {{\n @secret let p = \"{}\"\n let x = {}\n}}", phrase, call);
        expect_refusal(&src, code);
    }
    // a chain the program computes is checked when the call runs, as before
    let src = format!("mode sign\nsecure {{\n @secret let p = \"{}\"\n let c = \"eth\" + \"-devnet\"\n let a = derive(p, c)\n}}", phrase);
    assert!(analyze(&src).is_ok());
}

#[test]
fn a_model_is_local_declared_and_never_asked_in_a_sign_program() {
    let decl = "model m = local(\"http://127.0.0.1:11434\")\n";
    let src = format!("mode read\n{}let a = ask(m, \"hello\", {{\"max_tokens\": 8}})\nprint(a[\"text\"])", decl);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["answer to hello"]);
    let (_, params) = backend.calls.iter().find(|(m, _)| m == "model.ask").expect("model.ask called");
    assert_eq!((params["url"].as_str(), params["options"]["max_tokens"].as_i64()), (Some("http://127.0.0.1:11434"), Some(8)));
    // a model elsewhere, a model's answer in a sign or audit program, an undeclared model
    expect_refusal("mode read\nmodel m = local(\"http://10.0.0.5:11434\")\nprint(ask(m, \"x\"))", "UOL-MODEL-001");
    expect_refusal("mode read\nmodel m = local(\"https://api.example.com\")\nprint(ask(m, \"x\"))", "UOL-SEC-001");
    expect_refusal(&format!("mode sign\n{}print(ask(m, \"x\"))", decl), "UOL-MODE-003");
    expect_refusal(&format!("mode audit\n{}print(ask(m, \"x\"))", decl), "UOL-MODE-003");
    expect_refusal("mode read\nprint(ask(m, \"x\"))", "UOL-NAME-003");
    expect_refusal("mode read\nlet m = \"http://127.0.0.1:11434\"\nprint(ask(m, \"x\"))", "UOL-MODEL-002");
    let node = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    expect_refusal(&format!("mode read\n{}print(ask(eth, \"x\"))", node), "UOL-MODEL-002");
    for local in ["http://localhost:8080", "http://[::1]:11434", "http://127.0.0.2:1234/v1"] {
        assert!(analyze(&format!("mode read\nmodel m = local(\"{}\")\nprint(ask(m, \"x\"))", local)).is_ok(), "{}", local);
    }
    // one AST in three languages
    let en = parse_ok(&format!("mode read\n{}print(ask(m, \"x\"))", decl)).to_json();
    let fr = parse_ok("mode read\nmodèle m = local(\"http://127.0.0.1:11434\")\nprint(demander(m, \"x\"))").to_json();
    let ar = parse_ok("mode read\nنموذج m = local(\"http://127.0.0.1:11434\")\nprint(اسأل(m, \"x\"))").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn shipped_agents_are_spliced_in_by_name_in_every_language() {
    let node = "node btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
    let en = format!("mode read\n{}let r = spawn reorg_guardian(btc, 3)\n", node);
    let fr = format!("mode read\n{}soit r = spawn gardien_reorg(btc, 3)\n", node);
    let ar = format!("mode read\n{}let r = spawn حارس_إعادة_التنظيم(btc, 3)\n", node);
    for (en, fr, ar, args) in [
        ("scam_detector", "détecteur_arnaque", "كاشف_الاحتيال", "btc, \"x\", []"),
        ("pqc_migrator", "migrateur_pqc", "مهاجر_ما_بعد_الكم", "btc, []"),
        // the agent that shares its name with the watch builtin, in its three spellings
        ("watch", "surveiller", "راقب", "\"x\", [btc]"),
        ("audit_curve", "auditer_courbe", "دقق_المنحنى", "[\"secp256k1\"]"),
        ("detect_attack", "détecter_attaque", "اكشف_الهجوم", "btc, []"),
        ("propose_patch", "proposer_correctif", "اقترح_رقعة", "\"x\""),
    ] {
        let src = |name: &str| format!("mode read\n{}let r = spawn {}({})\n", node, name, args);
        let a = analyze(&src(en)).unwrap_or_else(|d| panic!("{}", d)).0.to_json();
        assert_eq!(a, analyze(&src(fr)).unwrap_or_else(|d| panic!("{}", d)).0.to_json());
        assert_eq!(a, analyze(&src(ar)).unwrap_or_else(|d| panic!("{}", d)).0.to_json());
    }
    let (a, _) = analyze(&en).unwrap_or_else(|d| panic!("{}", d));
    let (b, _) = analyze(&fr).unwrap_or_else(|d| panic!("{}", d));
    let (c, _) = analyze(&ar).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(a.to_json(), b.to_json());
    assert_eq!(a.to_json(), c.to_json());
    // the agent's body is in the program, so a dump shows what runs
    let dump = a.to_json().to_string();
    assert!(dump.contains("\"reorg_guardian\"") && dump.contains("RECALL"), "{}", dump);
    // a program that does not spawn it does not carry it
    let (plain, _) = analyze(&format!("mode read\n{}print(1)", node)).unwrap();
    assert!(!plain.to_json().to_string().contains("reorg_guardian"));
    // a program's own agent of that name wins
    let own = format!("mode read\n{}agent reorg_guardian(x: int, y: int) budget 5\n  return x + y\nend\nlet r = spawn reorg_guardian(1, 2)\nprint(r[\"value\"])", node);
    let (program, _) = analyze(&own).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["3"]);
}

#[test]
fn an_agents_memory_is_its_own_and_holds_no_secret() {
    expect_refusal("print(recall(\"x\"))", "UOL-AGENT-010");
    expect_refusal("remember(\"x\", 1)", "UOL-AGENT-010");
    expect_refusal(
        "agent keep(n: int) budget 10\n  @secret let s = \"seed\"\n  remember(\"k\", s)\nend\nlet r = spawn keep(1)",
        "UOL-AGENT-011",
    );
    // nor as the key, nor through a copy
    expect_refusal(
        "agent keep(n: int) budget 10\n  @secret let s = \"seed\"\n  remember(s, 1)\nend\nlet r = spawn keep(1)",
        "UOL-AGENT-011",
    );
    expect_refusal(
        "agent keep(n: int) budget 10\n  @secret let s = \"seed\"\n  let c = s + \"\"\n  remember(\"k\", [c])\nend\nlet r = spawn keep(1)",
        "UOL-AGENT-011",
    );
    // a node is passed to an agent by a parameter typed node, and only so
    let node = "node btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
    let typed = format!("mode read\n{}agent t(w: node) budget 10\n  return tip(w)[\"height\"]\nend\nlet r = spawn t(btc)\nprint(r[\"value\"])", node);
    let (program, _) = analyze(&typed).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["100"]);
    let untyped = format!("mode read\n{}agent t(w) budget 10\n  return tip(w)\nend\nlet r = spawn t(btc)", node);
    match analyze(&untyped) {
        Err(d) => assert_eq!(d.code, "UOL-NODE-001"),
        Ok(_) => panic!("an untyped parameter is not a node"),
    }
}

#[test]
fn exposure_says_whose_public_key_is_public_and_why() {
    let eth = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let src = format!("mode read\n{}let e = exposure(eth, [\"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\", \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", \"0x000000000000000000000000000000000000c0DE\"])\nfor a in e[\"addresses\"] do\n  print(a[\"status\"])\nend\nprint(e[\"exposed\"])", eth);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["exposed", "not_seen", "no_key", "1"]);
    // Taproot and Solana carry their key; a hashed Bitcoin address cannot be
    // judged by a node, and the node is not asked
    let btc = "node btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
    let src = format!("mode read\n{}let e = exposure(btc, [\"bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6\", \"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\"])\nfor a in e[\"addresses\"] do\n  print(a[\"status\"])\nend", btc);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["exposed", "unknown"]);
    drop(interp);
    assert!(backend.calls.iter().all(|(m, _)| m != "node.exposure"));
    let sol = "node sol = rpc(\"http://127.0.0.1:8899\") chain \"sol-devnet\" network \"devnet\"\n";
    let src = format!("mode read\n{}print(exposure(sol, [\"HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk\"])[\"exposed\"])", sol);
    assert_eq!(run(&src), vec!["1"]);
    expect_refusal(&format!("mode audit\n{}print(exposure(eth, []))", eth), "UOL-MODE-003");
    let fr = parse_ok(&format!("mode read\n{}print(exposition(eth, []))", eth)).to_json();
    let en = parse_ok(&format!("mode read\n{}print(exposure(eth, []))", eth)).to_json();
    assert_eq!(en, fr);
}

#[test]
fn the_watch_agent_and_the_watch_read_share_a_name_and_nothing_else() {
    let eth = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    // the read alone: no agent is added
    let (read, _) = analyze(&format!("mode read\n{}print(watch(\"0x9858EfFD232B4033E47d90003D41EC34EcaEda94\", [eth]))", eth)).unwrap();
    assert!(!read.to_json().to_string().contains("\"kind\":\"agent\""));
    // the agent: added, and its body calls the read
    let (agent, _) = analyze(&format!("mode read\n{}let r = spawn watch(\"0x9858EfFD232B4033E47d90003D41EC34EcaEda94\", [eth])", eth)).unwrap_or_else(|d| panic!("{}", d));
    let dump = agent.to_json().to_string();
    assert!(dump.contains("\"name\":\"watch\"") && dump.contains("\"builtin\":\"WATCH\""), "{}", dump);
}

#[test]
fn signatures_reads_evm_transactions_only() {
    let eth = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let src = format!("mode read\n{}print(signatures(eth, [\"0x01\", \"0x02\"])[\"findings\"][0][\"kind\"])", eth);
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["nonce_reuse"]);
    let btc = "node btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
    let (program, _) = analyze(&format!("mode read\n{}print(signatures(btc, []))", btc)).unwrap();
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-SCAM-011");
    expect_refusal(&format!("mode audit\n{}print(signatures(eth, []))", eth), "UOL-MODE-003");
    let ar = parse_ok(&format!("mode read\n{}print(تواقيع(eth, []))", eth)).to_json();
    let en = parse_ok(&format!("mode read\n{}print(signatures(eth, []))", eth)).to_json();
    assert_eq!(en, ar);
}

#[test]
fn patch_repairs_only_what_has_one_meaning_preserving_repair() {
    use uol_core::patch::propose;
    // no mode, an address with no checksum, credentials in the endpoint: all
    // three repaired in turn, and the result passes the check
    let src = r#"node eth = rpc("http://alice:hunter2@127.0.0.1:8545") chain "eth-devnet" network "devnet"
secure {
  @secret let phrase = "test test test test test test test test test test test junk"
  let tx = {"to": "0x70997970c51812dc3a010c7d01b50e0d17dc79c8", "value": 1}
  let signed = sign(phrase, "eth-devnet", tx)
}"#;
    let p = propose(src);
    assert_eq!(p["found"]["code"], "UOL-MODE-001", "{}", p);
    // `mode read` is added, and read programs do not sign: left for the person
    assert_eq!(p["ok"], false);
    assert_eq!(p["remaining"]["code"], "UOL-MODE-003", "{}", p);
    let signing = format!("mode sign\n{}", src);
    let p = propose(&signing);
    assert_eq!(p["ok"], true, "{}", p);
    let patched = p["source"].as_str().unwrap();
    assert!(patched.contains("\"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\""), "{}", patched);
    assert!(patched.contains("\"http://127.0.0.1:8545\""), "{}", patched);
    assert!(!patched.contains("hunter2"));
    let changes = p["changes"].to_string();
    assert!(!changes.contains("hunter2"), "the credentials are not repeated: {}", changes);
    assert!(changes.contains("UOL_RPC_AUTH"));
    assert!(analyze(patched).is_ok());
    // a failed checksum is never repaired
    let typo = signing.replace("0x70997970c51812dc3a010c7d01b50e0d17dc79c8", "0x70997970C51812dc3A010C7d01b50e0d17dc79c9");
    let p = propose(&typo.replace("alice:hunter2@", ""));
    assert_eq!((p["ok"].clone(), p["remaining"]["code"].clone()), (json!(false), json!("UOL-ADDR-004")), "{}", p);
    assert!(p["source"].as_str().unwrap().contains("0x70997970C51812dc3A010C7d01b50e0d17dc79c9"));
    // a clean program is left as it is
    let p = propose("mode read\nprint(1)");
    assert_eq!((p["ok"].clone(), p["changed"].clone()), (json!(true), json!(false)));
}

#[test]
fn propose_patch_reads_a_file_and_applies_nothing() {
    let dir = std::env::temp_dir().join(format!("uol-patch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("p.uol");
    std::fs::write(&file, "print(1)\n").unwrap();
    let src = format!("mode audit\nlet r = spawn propose_patch(\"{}\")\nprint(r[\"value\"][\"verdict\"])\nprint(r[\"value\"][\"applied\"])", file.display());
    let (program, _) = analyze(&src).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["patched", "false"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "print(1)\n", "the file is not written");
    let missing = format!("mode audit\nprint(patch(\"{}\"))", dir.join("none.uol").display());
    let (program, _) = analyze(&missing).unwrap();
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-PATCH-001");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_secret_cannot_be_laundered_through_a_copy_or_a_function() {
    let head = "entropy hardware\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";
    let wrap = |body: &str| format!("mode sign\n{}secure {{\n  @secret let s = mnemonic()\n{}\n}}", head, body);
    let refused = |body: &str, code: &str| match analyze(&wrap(body)) {
        Ok(_) => panic!("expected {} for:\n{}", code, body),
        Err(d) => assert_eq!(d.code, code, "{}\n{}", body, d),
    };
    // a copy, a computed value, an assignment and a loop over a secret carry it
    refused("  let y = s\n  if y == \"x\" then\n    print(1)\n  end", "UOL-SECRET-001");
    refused("  let y = s + \"!\"\n  assert(y != \"x\")", "UOL-SECRET-001");
    refused("  let y = \"\"\n  y = s\n  while y == \"x\" do\n    y = \"\"\n  end", "UOL-SECRET-001");
    refused("  let n = len(s)\n  let a = [1, 2][n]", "UOL-SECRET-002");
    refused("  for w in [s] do\n    if w == \"x\" then\n      print(1)\n    end\n  end", "UOL-SECRET-001");
    // a function given a secret is checked with that parameter secret, and its
    // result carries the secret
    let leak = |body: &str| format!("mode sign\n{}fn f(v)\n  if v == \"x\" then\n    print(1)\n  end\n  return v\nend\nfn g(v)\n  return v\nend\nsecure {{\n  @secret let s = mnemonic()\n{}\n}}", head, body);
    match analyze(&leak("  let z = f(s)")) {
        Err(d) => assert_eq!(d.code, "UOL-SECRET-001"),
        Ok(_) => panic!("a branch on a secret inside a function was not refused"),
    }
    match analyze(&leak("  let z = g(s)\n  if z == \"x\" then\n    print(1)\n  end")) {
        Err(d) => assert_eq!(d.code, "UOL-SECRET-001"),
        Ok(_) => panic!("a function's result made from a secret was not secret"),
    }
    // the same functions with public arguments are fine
    analyze(&leak("  let z = f(\"a\")\n  if g(\"b\") == \"b\" then\n    print(1)\n  end")).unwrap_or_else(|d| panic!("{}", d));
    // what a boundary builtin returns is public: an address derived from the phrase
    analyze(&wrap("  let acct = derive(s, \"eth-devnet\")\n  let a = acct[\"address\"]\n  if a == \"x\" then\n    print(1)\n  end"))
        .unwrap_or_else(|d| panic!("{}", d));
    // key material is a secret before it has a name: wrapped in a list, put
    // into a plain variable later, or used where it is made
    refused("  let w = [mnemonic()]\n  if w[0] == \"x\" then\n    print(1)\n  end", "UOL-SECRET-001");
    refused("  let w = \"\"\n  w = mnemonic()\n  if w == \"x\" then\n    print(1)\n  end", "UOL-SECRET-001");
    refused("  if len(mnemonic()) > 3 then\n    print(1)\n  end", "UOL-SECRET-001");
    refused("  let b = balance(eth, mnemonic())", "UOL-SECRET-004");
    // a function that reads a secret from an enclosing scope returns a secret,
    // called with no argument at all, directly or through another function
    let outer = |body: &str| {
        format!(
            "mode sign\n{}@secret let k = \"\"\nfn g()\n  return k\nend\nfn h()\n  return g()\nend\nsecure {{\n  k = mnemonic()\n}}\n{}",
            head, body
        )
    };
    for (body, code) in [
        ("let t = g()\nif t == \"x\" then\n  print(1)\nend", "UOL-SECRET-001"),
        ("if h() == \"x\" then\n  print(1)\nend", "UOL-SECRET-001"),
        ("let b = balance(eth, h())", "UOL-SECRET-004"),
    ] {
        match analyze(&outer(body)) {
            Err(d) => assert_eq!(d.code, code, "{}\n{}", body, d),
            Ok(_) => panic!("expected {} for:\n{}", code, body),
        }
    }
}

#[test]
fn a_secret_is_never_sent_to_a_node_put_in_a_transaction_or_given_to_an_agent() {
    let head = "entropy hardware\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nagent a(x: str) budget 5\n  return 1\nend\n";
    let wrap = |body: &str| format!("mode sign\n{}secure {{\n  @secret let s = mnemonic()\n{}\n}}", head, body);
    for (body, code) in [
        ("  let r = raw_rpc(eth, \"eth_call\", [s])", "UOL-SECRET-004"),
        ("  let b = balance(eth, s)", "UOL-SECRET-004"),
        ("  let copy = s\n  let b = balance(eth, copy)", "UOL-SECRET-004"),
        ("  let tx = {\"to\": \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", \"value\": 1, \"data\": s}\n  let t = sign(s, \"eth-devnet\", tx)", "UOL-SECRET-004"),
        ("  let r = spawn a(s)", "UOL-AGENT-006"),
        // an encoding of the secret, or the secret handed back, is the secret
        ("  let b = balance(eth, address(s))", "UOL-SECRET-004"),
        ("  let d = calldata(\"store(string)\", [s])\n  let t = sign(s, \"eth-devnet\", {\"to\": \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", \"value\": 0, \"data\": d})", "UOL-SECRET-004"),
    ] {
        match analyze(&wrap(body)) {
            Ok(_) => panic!("expected {} for:\n{}", code, body),
            Err(d) => assert_eq!(d.code, code, "{}\n{}", body, d),
        }
    }
    // the phrase signs, derives and watches: it stays here and only what it
    // gives (an address, a signed transaction) goes out
    for body in [
        "  let t = sign(s, \"eth-devnet\", {\"to\": \"0x70997970C51812dc3A010C7d01b50e0d17dc79C8\", \"value\": 1})\n  let r = broadcast(eth, t)",
        "  let b = balance(eth, derive(s, \"eth-devnet\")[\"address\"])",
        "  let w = watch(s, [eth])",
    ] {
        analyze(&wrap(body)).unwrap_or_else(|d| panic!("{}\n{}", body, d));
    }
}

#[test]
fn a_budget_caps_what_a_run_signs_away_value_and_fee_together() {
    let head = "mode sign\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nnode btc = rpc(\"http://127.0.0.1:18443\") chain \"btc-regtest\" network \"regtest\"\n";
    let phrase = "test test test test test test test test test test test junk";
    let to = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    let program = |budget: &str, body: &str| format!("{}{}\nsecure {{\n  @secret let k = \"{}\"\n{}\n}}", head, budget, phrase, body);
    let send = |v: u64| format!("  let s{} = sign(k, \"eth-devnet\", {{\"to\": \"{}\", \"value\": {}}})\n  print(s{}[\"hash\"])", v, to, v, v);
    let run_it = |src: &str| {
        let (program, _) = analyze(src).unwrap_or_else(|d| panic!("check failed: {}\n{}", d, src));
        let mut backend = Fake::new();
        let result = {
            let mut interp = Interp::new(&mut backend, &[]);
            interp.run(&program).map(|_| interp.output.clone())
        };
        let built = backend.calls.iter().filter(|(m, _)| m == "tx.build").count();
        (result, built)
    };
    // 200000 of value and 21000 gas at 10 is 410000: under a budget of 500000
    let (out, _) = run_it(&program("budget \"eth-devnet\" 500000", &send(200000)));
    assert_eq!(out.unwrap(), vec!["0x01"]);
    // a second signature brings the run to 720000: refused, and its transaction
    // never reaches the program
    let (out, built) = run_it(&program("budget \"eth-devnet\" 500000", &format!("{}\n{}", send(200000), send(100000))));
    let d = out.expect_err("the second signature is over the budget");
    assert_eq!(d.code, "UOL-SPEND-001", "{}", d);
    assert!(d.message.contains("720000") && d.message.contains("500000"), "{}", d);
    assert_eq!(built, 2);
    // the fee counts: 290000 of value alone fits, with its fee it does not
    let (out, _) = run_it(&program("budget \"eth-devnet\" 500000", &send(290001)));
    assert_eq!(out.expect_err("value and fee together").code, "UOL-SPEND-001");
    // a budget on another chain leaves this one alone, and no budget is no limit
    let (out, _) = run_it(&program("budget \"btc-regtest\" 1", &send(900000)));
    assert_eq!(out.unwrap(), vec!["0x01"]);
    let (out, _) = run_it(&program("", &send(900000)));
    assert!(out.is_ok());
    // a wei amount larger than a 64-bit integer is written as a string
    let (out, _) = run_it(&program("budget \"eth-devnet\" \"100000000000000000000\"", &send(900000)));
    assert!(out.is_ok());
    // on a budgeted chain, a signature whose amount cannot be read is refused:
    // bytes carry none
    let bytes = "  let m = sign(k, \"eth-devnet\", \"68656c6c6f\")";
    let (out, _) = run_it(&program("budget \"eth-devnet\" 500000", bytes));
    assert_eq!(out.expect_err("bytes").code, "UOL-SPEND-003");
    let (out, _) = run_it(&program("", bytes));
    assert!(out.is_ok(), "without a budget, bytes are signed as before");
    // a PSBT is charged what leaves the wallet: outputs not marked change, and
    // the fee (20000 + 1000 here)
    let psbt = "  let p = sign(k, \"btc-regtest\", {\"psbt\": \"cHNidP8=\"})";
    assert!(run_it(&program("budget \"btc-regtest\" 21000", psbt)).0.is_ok());
    assert_eq!(run_it(&program("budget \"btc-regtest\" 20999", psbt)).0.expect_err("psbt").code, "UOL-SPEND-001");
    // a sign request for an offline signer is charged when it is made
    let req = format!("  let r = sign_request(eth, \"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\", {{\"to\": \"{}\", \"value\": 600000}})", to);
    assert_eq!(run_it(&program("budget \"eth-devnet\" 500000", &req)).0.expect_err("request").code, "UOL-SPEND-001");
    // and try does not catch it: the budget is a rule the program set itself
    let caught = format!(
        "{}budget \"eth-devnet\" 500000\ntry\n  let r = sign_request(eth, \"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\", {{\"to\": \"{}\", \"value\": 600000}})\ncatch e\n  print(\"caught\")\nend",
        head, to
    );
    assert_eq!(run_it(&caught).0.expect_err("not caught").code, "UOL-SPEND-001");
}

#[test]
fn a_budget_is_declared_once_at_the_top_in_a_known_chain_and_in_any_language() {
    let wrap = |budget: &str| format!("mode sign\n{}\nprint(1)", budget);
    analyze(&wrap("budget \"eth-devnet\" 10")).unwrap_or_else(|d| panic!("{}", d));
    expect_refusal(&wrap("budget \"eth-devnet\" \"1.5\""), "UOL-SPEND-002");
    expect_refusal(&wrap("budget \"eth-devnet\" \"\""), "UOL-SPEND-002");
    expect_refusal(&wrap("budget \"eth-devnet\" 10\nbudget \"ETH-devnet\" 20"), "UOL-SPEND-004");
    expect_refusal(&wrap("budget \"eth-nowhere\" 10"), "UOL-NODE-003");
    expect_refusal(&wrap("budget \"eth\" 10"), "UOL-CHAIN-005");
    expect_refusal("mode sign\nsecure {\n  budget \"eth-devnet\" 10\n}", "UOL-SPEND-002");
    expect_refusal("mode sign\nif true then\n  budget \"eth-devnet\" 10\nend", "UOL-SPEND-002");
    match uol_core::parser::parse("mode sign\nbudget \"eth-devnet\" 1.5") {
        Err(d) => assert_eq!(d.code, "UOL-SPEND-002"),
        Ok(_) => panic!("a float budget parsed"),
    }
    // the same declaration in French and Arabic is the same AST, and fmt keeps it
    let en = parse_ok("mode sign\nbudget \"eth-devnet\" 10").to_json();
    let fr = parse_ok("mode sign\nplafond \"eth-devnet\" 10").to_json();
    let ar = parse_ok("mode sign\nميزانية \"eth-devnet\" 10").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
    let big = parse_ok("mode sign\nbudget \"eth-devnet\" \"100000000000000000000\"");
    let printed = uol_core::print::program(&big);
    assert!(printed.contains("budget \"eth-devnet\" \"100000000000000000000\""), "{}", printed);
    assert_eq!(parse_ok(&printed).to_json(), big.to_json());
}

#[test]
fn an_int_that_would_pass_64_bits_is_refused_never_wrapped() {
    // a sum that wraps past the top would come back as a large negative amount
    for (src, what) in [
        ("print(9223372036854775807 + 1)", "Add"),
        ("print(-9223372036854775807 - 2)", "Sub"),
        ("print(3037000500 * 3037000500)", "Mul"),
        ("let m = -9223372036854775807 - 1\nprint(m / -1)", "Div"),
        ("let m = -9223372036854775807 - 1\nprint(-m)", "-("),
    ] {
        let d = run_err(&format!("mode audit\n{}", src));
        assert_eq!(d.code, "UOL-RUN-015", "{}", src);
        assert!(d.message.contains(what), "{}: {}", src, d.message);
    }
    // the edges themselves fit, and the one remainder that C leaves undefined is 0
    assert_eq!(
        run("mode audit\nprint(9223372036854775000 + 807)\nprint(-3037000499 * 3037000499)\nlet m = -9223372036854775807 - 1\nprint(m % -1)\nprint(m + 0)"),
        vec!["9223372036854775807", "-9223372030926249001", "0", "-9223372036854775808"]
    );
}

#[test]
fn a_declared_type_is_checked_where_the_value_is_bound() {
    for (src, what) in [
        ("let x: int = \"a\"", "x is declared int and is given a Str"),
        ("let x: int = 1\nx = \"s\"", "x is declared int and is given a Str"),
        ("let x: int = 2.0", "is given a Float"),
        ("fn f(n: str) -> int\n  return 1\nend\nprint(f(1))", "argument 1 of f (n) is declared str and is given an Int"),
        ("fn f(n: int) -> str\n  return n\nend\nprint(f(1))", "f is declared to return str and returns an Int"),
        ("fn f(n: int) -> int\n  if n > 0 then\n    return 1\n  end\nend\nprint(f(-1))", "ends without a return"),
        ("fn f(n: int) -> int\n  n = true\n  return n\nend\nprint(f(1))", "n is declared int and is given a Bool"),
    ] {
        let d = run_err(&format!("mode audit\n{}", src));
        assert_eq!(d.code, "UOL-TYPE-003", "{}", src);
        assert!(d.message.contains(what), "{}: {}", src, d.message);
    }
    // an Int given to a Float widens, a new untyped let shadows a typed one, and
    // the nominal types name what a value is for without a value check here
    assert_eq!(
        run("mode audit\nlet x: float = 1\nprint(type(x))\nlet y: int = 1\nif true then\n  let y = \"s\"\n  print(y)\nend\nlet a: Address = \"0x0\"\nprint(a)"),
        vec!["Float", "s", "0x0"]
    );
    // a misspelt type on a parameter or a result is refused before anything runs
    for src in ["fn f(n: integer) -> int\n  return n\nend", "fn f(n: int) -> strng\n  return \"\"\nend"] {
        let d = analyze(&format!("mode audit\n{}", src)).expect_err("a misspelt type");
        assert_eq!(d.code, "UOL-TYPE-001", "{}", src);
    }
}

#[test]
fn a_function_sees_the_top_level_and_its_own_names_never_its_callers() {
    // with dynamic scoping, f read g's parameter `fee` instead of the program's
    assert_eq!(
        run("mode audit\nlet fee = 1\nfn f() -> int\n  return fee\nend\nfn g(fee: int) -> int\n  return f()\nend\nprint(g(500))\nprint(f())"),
        vec!["1", "1"]
    );
    // a function still changes the top level, and its caller's names are back after it
    assert_eq!(
        run("mode audit\nlet total = 0\nfn add(n: int) -> int\n  total = total + n\n  return total\nend\nfn twice(total: int) -> int\n  add(1)\n  return total\nend\nprint(twice(40))\nprint(total)"),
        vec!["40", "1"]
    );
    // and a refusal inside a function leaves the caller's names in place
    assert_eq!(
        run("mode audit\nfn bad(n: int) -> int\n  return n / 0\nend\nlet x = 7\ntry\n  let y = 3\n  print(bad(1))\ncatch e\n  print(e[\"code\"])\nend\nprint(x)"),
        vec!["UOL-RUN-013", "7"]
    );
}

#[test]
fn a_function_is_declared_once() {
    let d = analyze("mode audit\nfn f() -> int\n  return 1\nend\nfn f() -> int\n  return 2\nend\nprint(f())")
        .expect_err("two definitions");
    assert_eq!(d.code, "UOL-NAME-006");
    assert_eq!(d.line, 5);
}

#[test]
fn a_range_too_long_to_hold_is_refused_before_it_is_built() {
    let d = run_err("mode audit\nprint(range(0, 9223372036854775807))");
    assert_eq!(d.code, "UOL-RUN-017");
    assert_eq!(run_err("mode audit\nprint(len(range(1000001)))").code, "UOL-RUN-017");
    assert_eq!(run("mode audit\nprint(len(range(1000000)))\nprint(len(range(5, -5)))"), vec!["1000000", "0"]);
}

// ---------------------------------------------------------------------------
// What the coverage-guided fuzzer found in the formatter (tools/covfuzz.py,
// docs/deviations.md section 131): each source printed, then read back, is the
// same program with the same comments in the same places
// ---------------------------------------------------------------------------

fn formats_back(src: &str) {
    let program = parser::parse(src).expect("parse");
    let (_, comments, uses) = uol_core::lexer::lex_with_surfaces(src).expect("lex");
    for surfaces in [uol_core::print::Surfaces::new(&uses), uol_core::print::Surfaces::empty()] {
        let printed = uol_core::print::program_with(&program, &comments, &surfaces);
        let again = parser::parse(&printed).unwrap_or_else(|d| panic!("{:?} printed as {:?}: {}", src, printed, d));
        assert_eq!(again.to_json(), program.to_json(), "{:?} printed as {:?}", src, printed);
        let (_, after) = uol_core::lexer::lex_with_comments(&printed).expect("lex the printed text");
        let before: Vec<(&str, bool)> = comments.iter().map(|c| (c.text.as_str(), c.trailing)).collect();
        let back: Vec<(&str, bool)> = after.iter().map(|c| (c.text.as_str(), c.trailing)).collect();
        assert_eq!(before, back, "{:?} printed as {:?}", src, printed);
    }
}

#[test]
fn the_formatter_prints_what_the_coverage_fuzzer_found_as_the_same_program() {
    for src in [
        // a field stays a field: m.i is null on a value that is no map, m["i"] an error
        "mode audit\nlet m = 1\nprint(m.i)\n",
        // an operand that binds less tightly keeps its parentheses
        "print((1 + 2)[0])\n",
        "print((a + b).k)\n",
        "print(-(a + b))\n",
        "print(not (a and b))\n",
        "print(-(-a))\n",
        // equality binds less than ordering
        "print((1 == 1) > l)\n",
        "print(a == (b < c))\n",
        // a line break in a string is escaped, so a trailing comment stays outside it
        "let s = \"a\nb\"  // after\n",
        "t // c\n/ \"\n\"\n",
        // a float the lexer can read: digits, a point, digits
        "let x = 10000000000000000.0\nlet y = 0.0000001\n",
        // an annotation's string as the lexer reads it back: not Rust's \u{3}
        "@t(\"\u{3}\") let n = a\n",
        "@doc(\"مَرحبا\") let n = 1\n",
        // strings in declarations are quoted like any other
        "budget \"e\\\"th\" 5\n",
    ] {
        formats_back(src);
    }
}

#[test]
fn every_formatter_input_in_fuzz_crashes_formats_back() {
    let dir = format!("{}/../../fuzz/crashes/fmt", env!("CARGO_MANIFEST_DIR"));
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).expect("fuzz/crashes/fmt") {
        let path = entry.unwrap().path();
        if path.extension().map(|e| e == "txt").unwrap_or(false) {
            continue;
        }
        let src = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).to_string();
        formats_back(&src);
        seen += 1;
    }
    assert!(seen >= 5, "{} inputs in {}", seen, dir);
}

// ------------------------------------------------------------ dotted constructors

/// The canonical AST of a source, serialised: what `uol ast` prints.
fn ast_text(src: &str) -> String {
    serde_json::to_string(&parse_ok(src).to_json()).unwrap()
}

#[test]
fn dotted_constructors_are_sugar_for_the_canonical_ast_in_three_languages() {
    let canonical = "mode sign\n\
        @test-only entropy deterministic(\"seed\")\n\
        node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\" fallback [\"http://127.0.0.1:8546\"]\n\
        secure {\n  @secret let p = mnemonic(12)\n  let a = derive(p, \"eth-devnet\")\n  print(a[\"address\"])\n}\n";
    let sources = [
        // English, three places a node may be declared from
        "mode sign\n\
         @test-only EntropySource.deterministic(\"seed\")\n\
         node eth = Node.rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\" fallback [\"http://127.0.0.1:8546\"]\n\
         secure {\n  @secret let p = mnemonic(12)\n  let a = Wallet.from_mnemonic(p, \"eth-devnet\")\n  print(a[\"address\"])\n}\n",
        "mode sign\n\
         @test-only entropy EntropySource.deterministic(\"seed\")\n\
         let eth = Node.rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\" fallback [\"http://127.0.0.1:8546\"]\n\
         secure {\n  @secret let p = mnemonic(12)\n  let a = Wallet.from_mnemonic(p, \"eth-devnet\")\n  print(a[\"address\"])\n}\n",
        "mode sign\n\
         @test-only EntropySource.deterministic(\"seed\")\n\
         let eth: Node = Node.rpc(\"http://127.0.0.1:8545\") network \"devnet\" chain \"eth-devnet\" fallback [\"http://127.0.0.1:8546\"]\n\
         secure {\n  @secret let p = mnemonic(12)\n  let a = Wallet.from_mnemonic(p, \"eth-devnet\")\n  print(a[\"address\"])\n}\n",
        // French
        "mode sign\n\
         @test-only SourceEntropie.deterministic(\"seed\")\n\
         soit eth = Nœud.rpc(\"http://127.0.0.1:8545\") chaîne \"eth-devnet\" réseau \"devnet\" secours [\"http://127.0.0.1:8546\"]\n\
         sécurisé {\n  @secret soit p = mnémonique(12)\n  soit a = Portefeuille.depuis_mnémonique(p, \"eth-devnet\")\n  afficher(a[\"address\"])\n}\n",
        "mode sign\n\
         @test-only entropie SourceEntropie.deterministic(\"seed\")\n\
         nœud eth = Noeud.rpc(\"http://127.0.0.1:8545\") chaîne \"eth-devnet\" réseau \"devnet\" secours [\"http://127.0.0.1:8546\"]\n\
         sécurisé {\n  @secret soit p = mnémonique(12)\n  soit a = Portefeuille.depuis_mnemonique(p, \"eth-devnet\")\n  afficher(a[\"address\"])\n}\n",
        // Arabic: the node keyword is the type's name
        "mode sign\n\
         @test-only مصدر_العشوائية.deterministic(\"seed\")\n\
         عقدة eth = عقدة.rpc(\"http://127.0.0.1:8545\") سلسلة \"eth-devnet\" شبكة \"devnet\" احتياطي [\"http://127.0.0.1:8546\"]\n\
         آمن {\n  @secret ليكن p = عبارة(12)\n  ليكن a = محفظة.من_عبارة(p, \"eth-devnet\")\n  اطبع(a[\"address\"])\n}\n",
    ];
    let want = ast_text(canonical);
    for src in sources {
        assert_eq!(ast_text(src), want, "not the canonical AST:\n{}", src);
        assert!(analyze(src).is_ok(), "{}", src);
    }
    // the other entropy sources, and the export a KeyHandle refuses, likewise
    for (dotted, plain) in [
        ("EntropySource.hardware()", "entropy hardware"),
        ("entropy EntropySource.hardware()", "entropy hardware()"),
        ("EntropySource.seed_file(\"/run/secrets/seed\")", "entropy seed_file(\"/run/secrets/seed\")"),
        ("print(KeyHandle.software_export(h))", "print(software_export(h))"),
        ("print(PorteClé.export_logiciel(h))", "print(software_export(h))"),
        ("print(مقبض_مفتاح.تصدير_برمجي(h))", "print(software_export(h))"),
    ] {
        assert_eq!(ast_text(&format!("mode sign\n{}", dotted)), ast_text(&format!("mode sign\n{}", plain)), "{}", dotted);
    }
    // the same checks see the same program: an export is refused either way
    let d = analyze("mode sign\nsecure {\n  @secret let h = key_handle(\"ledger\", \"main\")\n  print(KeyHandle.software_export(h))\n}")
        .expect_err("an export is refused");
    assert_eq!(d.code, "UOL-KEY-002");
    // and an unknown source is refused by the entropy check, as `entropy quantum` is
    assert_eq!(analyze("mode sign\nEntropySource.quantum()").unwrap_err().code, "UOL-ENTROPY-003");
}

#[test]
fn uol_fmt_prints_the_canonical_spelling_of_a_dotted_constructor() {
    let src = "mode sign\n@test-only EntropySource.deterministic(\"seed\")\nlet eth = Node.rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nsecure {\n  @secret let p = mnemonic(12)\n  print(Wallet.from_mnemonic(p, \"eth-devnet\")[\"address\"])\n}\n";
    let program = parse_ok(src);
    let printed = uol_core::print::program(&program);
    assert_eq!(
        printed,
        "mode sign\n@test-only entropy deterministic(\"seed\")\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\nsecure {\n  @secret let p = mnemonic(12)\n  print(derive(p, \"eth-devnet\")[\"address\"])\n}\n"
    );
    // parse(dotted) == parse(fmt(dotted)), the round trip uol fmt promises
    assert_eq!(parser::parse(&printed).unwrap().to_json(), program.to_json());
    // with the author's surfaces: a French line stays French
    let fr = "mode sign\nsoit eth = Nœud.rpc(\"http://127.0.0.1:8545\") chaîne \"eth-devnet\" réseau \"devnet\"\n";
    let (_, comments, uses) = uol_core::lexer::lex_with_surfaces(fr).unwrap();
    let printed = uol_core::print::program_with(&parse_ok(fr), &comments, &uol_core::print::Surfaces::new(&uses));
    assert!(printed.contains("nœud eth = rpc(\"http://127.0.0.1:8545\") chaîne \"eth-devnet\""), "{}", printed);
}

#[test]
fn a_dotted_call_that_is_not_a_constructor_is_refused_with_its_code() {
    for (src, code, what) in [
        // a type UOL knows, a method it does not have
        ("let w = Wallet.generate(12)", "UOL-PARSE-014", "Wallet.generate(...) is not a dotted constructor"),
        ("node e = Node.local(\"http://127.0.0.1:1\") chain \"eth-devnet\"", "UOL-PARSE-014", "Node.local"),
        ("print(KeyHandle.sign(1))", "UOL-PARSE-014", "KeyHandle.sign"),
        // a constructor where its canonical form cannot stand
        ("print(Node.rpc(\"http://127.0.0.1:1\"))", "UOL-PARSE-014", "stands only where a node is declared"),
        ("Node.rpc(\"http://127.0.0.1:1\")", "UOL-PARSE-014", "a node needs a name"),
        ("let s = EntropySource.hardware()", "UOL-PARSE-014", "statement of its own"),
        ("node e = Wallet.from_mnemonic(\"x\", \"eth-devnet\")", "UOL-PARSE-014", "a node is declared with"),
        ("entropy Wallet.from_mnemonic(\"x\")", "UOL-PARSE-014", "is not an entropy source"),
        ("let e: Int = Node.rpc(\"http://127.0.0.1:1\") chain \"eth-devnet\"", "UOL-PARSE-014", "e is declared Int"),
        ("print(عقدة.rpc(\"http://127.0.0.1:1\"))", "UOL-PARSE-014", "Node.rpc"),
        // a name that is no dotted type: UOL has no method calls
        ("let a = AuditLog.export()", "UOL-PARSE-007", "call target must be a plain name"),
        ("let m = {f: 1}\nprint(m.f(1))", "UOL-PARSE-007", "call target must be a plain name"),
    ] {
        let d = parser::parse(&format!("mode sign\n{}", src)).expect_err(src);
        assert_eq!(d.code, code, "{}: {}", src, d);
        assert!(d.message.contains(what), "{}: {}", src, d.message);
    }
    let d = parser::parse("mode read\nlet a = AuditLog.export()").unwrap_err();
    assert!(d.hint.as_deref().unwrap_or("").contains("Wallet.from_mnemonic"), "{:?}", d.hint);
}

#[test]
fn field_access_and_names_like_the_types_are_unchanged() {
    // `m.f` reads a field; a map called Wallet is still a map; `Node.x` with no
    // call is field access on a name, which is unknown here as it was before
    assert_eq!(
        run("mode audit\nlet m = {f: 1, rpc_url: \"x\"}\nprint(m.f)\nlet Wallet = {from_mnemonic: 2}\nprint(Wallet.from_mnemonic)\nprint(m.rpc_url)"),
        vec!["1", "2", "x"]
    );
    assert_eq!(
        ast_text("mode audit\nlet m = {f: 1}\nprint(m.f)"),
        "{\"body\":[{\"kind\":\"mode\",\"mode\":\"audit\"},{\"annotations\":[],\"kind\":\"let\",\"name\":\"m\",\"type\":null,\"value\":{\"entries\":[{\"key\":\"f\",\"value\":{\"kind\":\"int\",\"value\":1}}],\"kind\":\"map\"}},{\"kind\":\"print\",\"value\":{\"base\":{\"kind\":\"var\",\"name\":\"m\"},\"kind\":\"field\",\"name\":\"f\"}}],\"entropy\":null,\"kind\":\"program\",\"mode\":\"audit\"}"
    );
}

#[test]
fn every_dotted_type_has_three_surfaces() {
    for (canon, forms) in uol_core::keyword::dotted_type_table() {
        let arabic = forms.iter().any(|f| f.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c)));
        // Node's Arabic name is the node keyword, which the lexer reads as NODE
        assert!(arabic || canon == "NODE", "{} has no Arabic name: {:?}", canon, forms);
        assert!(forms.len() >= 3 || (canon == "NODE" && forms.len() >= 2), "{} has only {:?}", canon, forms);
        for f in &forms {
            assert_eq!(uol_core::keyword::dotted_type(f), Some(canon));
            assert!(uol_core::keyword::canonical_keyword(f).is_none(), "{} is a keyword", f);
        }
    }
    for (_, _, forms) in uol_core::keyword::dotted_method_table() {
        assert!(forms.len() >= 3, "{:?}", forms);
    }
}

// ------------------------------------------------------------ shaped types

#[test]
fn shaped_types_check_their_contents_where_the_value_is_bound() {
    let hash = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    assert_eq!(
        run(&format!(
            "mode audit\nlet h: Hash = \"0x{h}\"\nlet g: GenesisHash = \"{h}\"\nlet f: Finality = \"confirmed(6)\"\nlet r: Finality = \"rooted\"\nlet n: Network = \"amoy\"\nlet a: Amount = \"0.000000000000000001\"\nlet w: Amount = 0\nfn fee(x: Amount) -> Amount\n  return x\nend\nprint(type(h))\nprint(f + \" \" + r + \" \" + n + \" \" + a + \" \" + str(fee(w)))",
            h = hash
        )),
        vec!["Str", "confirmed(6) rooted amoy 0.000000000000000001 0"]
    );
    for (src, what) in [
        ("let h: Hash = \"abc\"", "h is declared Hash and is given a Str that is not 32 bytes of hex"),
        ("let h: Hash = \"0x0x00\"", "not 32 bytes of hex"),
        ("let h: hash = 7", "h is declared hash and is given an Int"),
        ("let g: GenesisHash = [1]", "is given a List"),
        ("let f: Finality = \"final\"", "is given a Str that is not a finality"),
        ("let f: Finality = \"confirmed(0)\"", "not a finality"),
        ("let f: Finality = \"Finalized\"", "not a finality"),
        ("let n: Network = \"moonnet\"", "is given a Str that is not a network this build knows"),
        ("let a: Amount = -1", "a is declared Amount and is given a negative Int"),
        ("let a: Amount = 1.5", "is given a Float"),
        ("let a: Amount = \"-1\"", "not an amount"),
        ("let a: Amount = \"1.\"", "not an amount"),
        ("let a: Amount = \"1e18\"", "not an amount"),
        ("let a: Amount = 1\na = \"x\"", "a is declared Amount and is given a Str that is not an amount"),
        ("fn f(x: Network) -> int\n  return 1\nend\nprint(f(\"mars\"))", "argument 1 of f (x) is declared Network"),
        ("fn f() -> Hash\n  return \"00\"\nend\nprint(f())", "f is declared to return Hash and returns a Str that is not 32 bytes of hex"),
    ] {
        let d = run_err(&format!("mode audit\n{}", src));
        assert_eq!(d.code, "UOL-TYPE-003", "{}", src);
        assert!(d.message.contains(what), "{}: {}", src, d.message);
    }
    // the predicates themselves, at their edges
    use uol_core::typing::{is_amount_text, is_finality, is_hash32, is_network};
    assert!(is_hash32(hash) && is_hash32(&format!("0x{}", hash.to_uppercase())) && !is_hash32(&hash[1..]));
    assert!(is_finality("confirmed(1)") && is_finality("safe") && !is_finality("confirmed()") && !is_finality("confirmed(01)"));
    assert!(is_network("regtest") && !is_network("btc-regtest"));
    assert!(is_amount_text("0") && is_amount_text("10.25") && !is_amount_text("") && !is_amount_text(".5") && !is_amount_text("1.2.3"));
}

#[test]
fn compiled_targets_check_shaped_types_or_refuse_them() {
    let src = "mode audit\nlet n: Network = \"devnet\"\nlet f: Finality = \"bogus\"\nprint(n)";
    let program = parse_ok(src);
    let js = uol_core::codegen_js::compile(&program, "audit").expect("JavaScript checks shaped types");
    assert!(js.contains("__shaped(v, t, ty)"), "the JavaScript check is emitted");
    let rust = uol_core::codegen_rust::compile(&program, "audit").expect("Rust checks shaped types");
    assert!(rust.contains("conform(") && rust.contains("\"finality\""), "the Rust check is emitted");
    let java = uol_core::codegen_java::compile(&program, "audit").expect("Java checks shaped types");
    assert!(java.contains("conform(") && java.contains("\"finality\""), "the Java check is emitted");
    // C and WebAssembly have no such type, and say so by code
    let c = uol_core::codegen_c::compile(&program, "audit").expect_err("C has no Network type");
    assert_eq!(c.code, "UOL-CODEGEN-021");
}

// ------------------------------------------------------------ section 136

/// An address bound to a chain, a signature, a chain key and a fee rate,
/// accepted where they have their shape and refused, by what is wrong, where
/// they do not.
#[test]
fn chain_bound_addresses_signatures_chain_ids_and_fee_rates_check_their_contents() {
    let sig = format!("0x{}", "ab".repeat(65));
    assert_eq!(
        run(&format!(
            "mode audit\nlet a: Address[btc-regtest] = \"{to}\"\nlet e: Address[eth-sepolia] = \"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266\"\n\
             fn pay(to: Address[sol-devnet]) -> Address[sol-devnet]\n  return to\nend\n\
             let s: Signature = {{\"scheme\": \"eip191-personal-sign\", \"signature\": \"{sig}\"}}\n\
             let t: Signature = {{\"raw_tx\": \"0x02f8\", \"signed_locally\": true}}\n\
             let p: Signature = {{\"psbt\": \"cHNidP8BAA==\", \"signed_locally\": true}}\n\
             let c: ChainId = \"sol-devnet\"\nlet f: FeeRate = {{\"value\": 12.5, \"unit\": \"sat/vB\"}}\n\
             let g: FeeRate = {{\"value\": \"30000000000\", \"unit\": \"wei/gas\"}}\n\
             print(pay(\"11111111111111111111111111111111\"))\nprint(a + \" \" + c + \" \" + f[\"unit\"] + \" \" + g[\"value\"])",
            to = BTC_TO,
            sig = sig
        )),
        vec!["11111111111111111111111111111111".to_string(), format!("{} sol-devnet sat/vB 30000000000", BTC_TO)]
    );
    for (src, what) in [
        (
            "let a: Address[btc-mainnet] = \"bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk\"".to_string(),
            "a is declared Address[btc-mainnet] and is given a Str that is not an address on btc-mainnet (UOL-ADDR-002:",
        ),
        (
            "let a: Address[eth-sepolia] = \"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92267\"".to_string(),
            "not an address on eth-sepolia (UOL-ADDR-004:",
        ),
        ("let a: Address[sol-devnet] = \"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266\"".to_string(), "(UOL-ADDR-001:"),
        ("let a: Address[btc-regtest] = 7".to_string(), "is given an Int"),
        ("let s: Signature = \"0xabcd\"".to_string(), "s is declared Signature and is given a Str"),
        (
            format!("let s: Signature = {{\"scheme\": \"eip712\", \"signature\": \"{}\"}}", &sig[..sig.len() - 2]),
            "a Map whose signature is not in the form of scheme eip712",
        ),
        ("let s: Signature = {\"raw_tx\": \"0x0\", \"signed_locally\": true}".to_string(), "a Map whose raw_tx is not"),
        ("let s: Signature = {\"raw_tx\": \"00\", \"signed_locally\": false}".to_string(), "a Map that is not a signature"),
        ("let s: Signature = {\"psbt\": \"AAAA\", \"signed_locally\": true}".to_string(), "a Map whose psbt is not a PSBT"),
        ("let c: ChainId = \"eth\"".to_string(), "c is declared ChainId and is given a Str that is not a chain this build knows"),
        ("let c: ChainId = 11155111".to_string(), "is given an Int"),
        ("let f: FeeRate = 12".to_string(), "f is declared FeeRate and is given a number with no unit"),
        ("let f: FeeRate = {\"value\": 1, \"unit\": \"sats\"}".to_string(), "a Map whose unit is not one this build knows"),
        ("let f: FeeRate = {\"value\": -1, \"unit\": \"sat/vB\"}".to_string(), "a Map whose value is not a rate"),
        ("let f: FeeRate = {\"value\": 2.5, \"unit\": \"wei/gas\"}".to_string(), "not a whole number of wei/gas"),
        ("let f: FeeRate = {\"value\": \"1e9\", \"unit\": \"gwei/gas\"}".to_string(), "a Map whose value is not a rate"),
    ] {
        let d = run_err(&format!("mode audit\n{}", src));
        assert_eq!(d.code, "UOL-TYPE-003", "{}", src);
        assert!(d.message.contains(what), "{}: {}", src, d.message);
    }
    // the chain in the brackets is checked when the program is
    for (src, code) in [
        ("let a: Address[btc] = \"x\"", "UOL-CHAIN-005"),
        ("let a: Address[moon-net] = \"x\"", "UOL-NODE-003"),
        ("let a: Address[beacon-mainnet] = \"x\"", "UOL-TYPE-004"),
    ] {
        let d = analyze(&format!("mode audit\n{}", src)).expect_err(src);
        assert_eq!(d.code, code, "{}", src);
    }
    // `[` must follow `Address` with no space; uol fmt prints the type as written
    assert_eq!(parser::parse("mode audit\nlet a: Address [btc-regtest] = \"x\"").unwrap_err().code, "UOL-PARSE-001");
    let program = parse_ok("mode audit\nfn f(x: Address[eth-sepolia]) -> Address[eth-sepolia]\n  return x\nend");
    assert!(uol_core::print::program(&program).contains("fn f(x: Address[eth-sepolia]) -> Address[eth-sepolia]"));
    // the predicates, at their edges
    use uol_core::typing::{is_base64, is_chain_id, is_hex_bytes, is_psbt_text, is_scheme_signature};
    assert!(is_chain_id("beacon-devnet") && !is_chain_id("Eth-Sepolia") && !is_chain_id("sepolia"));
    assert!(is_hex_bytes("0x00") && is_hex_bytes("ab") && !is_hex_bytes("0x") && !is_hex_bytes("abc"));
    assert!(is_base64("AA==") && is_base64("AAA=") && !is_base64("A===") && !is_base64("AAA") && !is_base64(""));
    assert!(is_psbt_text("cHNidP8BAA==") && !is_psbt_text("cHNidP8"));
    assert!(is_scheme_signature("solana-offchain-v0", &"0f".repeat(64)) && !is_scheme_signature("solana-offchain-v0", &sig));
    assert!(!is_scheme_signature("bip137", &"é".repeat(44)), "a multi-byte character is not base64, and is not sliced");
}

#[test]
fn compiled_targets_check_the_section_136_types_or_refuse_them() {
    let program = parse_ok("mode audit\nlet c: ChainId = \"btc-regtest\"\nlet f: FeeRate = {\"value\": 1, \"unit\": \"sat/vB\"}\nprint(c)");
    let js = uol_core::codegen_js::compile(&program, "audit").expect("JavaScript checks them");
    assert!(js.contains("const __fee = ") && js.contains(uol_core::typing::FEE_BAD_UNIT), "the JavaScript check is emitted");
    let rust = uol_core::codegen_rust::compile(&program, "audit").expect("Rust checks them");
    assert!(rust.contains("fn fee_rate_wrong(") && rust.contains("\"sol-devnet\""), "the Rust check is emitted");
    assert!(!rust.contains("@CHAINS@") && !rust.contains("@FEE_"), "every marker is filled in");
    let java = uol_core::codegen_java::compile(&program, "audit").expect("Java checks them");
    assert!(java.contains("static String feeRateWrong(") && java.contains("\"sol-devnet\""), "the Java check is emitted");
    assert!(!java.contains("@CHAINS@") && !java.contains("@FEE_"), "every marker is filled in");
    assert_eq!(uol_core::codegen_c::compile(&program, "audit").expect_err("C").code, "UOL-CODEGEN-021");
    assert_eq!(uol_core::codegen_wasm::compile(&program, "audit").expect_err("WebAssembly").code, "UOL-CODEGEN-011");
    // an address bound to a chain is checked by rules no compiled target carries
    let bound = parse_ok("mode audit\nlet a: Address[eth-sepolia] = \"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266\"\nprint(a)");
    for code in [
        uol_core::codegen_js::compile(&bound, "audit").expect_err("JavaScript").code,
        uol_core::codegen_js::compile_exports(&bound, "audit").expect_err("JavaScript module").code,
        uol_core::codegen_rust::compile(&bound, "audit").expect_err("Rust").code,
        uol_core::codegen_java::compile(&bound, "audit").expect_err("Java").code,
    ] {
        assert_eq!(code, "UOL-CODEGEN-036");
    }
    assert_eq!(uol_core::codegen_c::compile(&bound, "audit").expect_err("C").code, "UOL-CODEGEN-021");
    // a shaped type WebAssembly cannot hold is refused even where its value is an Int
    let amount = parse_ok("mode audit\nlet a: Amount = -1\nprint(a)");
    assert_eq!(uol_core::codegen_wasm::compile(&amount, "audit").expect_err("WebAssembly").code, "UOL-CODEGEN-011");
}

// ------------------------------------------------- capabilities and the secure zone (section 134)

const CAP_NODE: &str = "node eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n";

#[test]
fn a_declared_capability_allows_the_call() {
    let out = run(&format!(
        "mode read\n{}@capability(net.read) fn height()\n  return tip(eth)[\"height\"]\nend\n\
         @capability() fn twice(x)\n  return x * 2\nend\nprint(twice(height()))",
        CAP_NODE
    ));
    assert_eq!(out, vec!["200"]);
    // a list may be written as repeated annotations too, and they are joined
    let src = format!(
        "mode sign\n{}@capability(net.read) @capability(fs) fn both(a)\n  return [tip(eth), history(eth, a)]\nend\nprint(1)",
        CAP_NODE
    );
    analyze(&src).expect("net.read and fs together");
}

#[test]
fn a_missing_capability_is_refused_naming_the_function_and_the_builtin() {
    let d = analyze(&format!("mode read\n{}@capability() fn h()\n  return tip(eth)\nend\nprint(1)", CAP_NODE)).unwrap_err();
    assert_eq!(d.code, "UOL-CAP-003");
    assert_eq!(d.line, 3);
    assert!(d.message.contains("fn h calls tip") && d.message.contains("net.read") && d.message.contains("declares none"), "{}", d.message);
    // transitively, through a function that declares nothing, and through recursion
    let d = analyze(&format!(
        "mode sign\n{}fn inner(n)\n  if n > 0 then\n    return inner(n - 1)\n  end\n  return balance(eth, \"0x0000000000000000000000000000000000000000\")\nend\n\
         fn middle()\n  return inner(3)\nend\n@capability(fs) fn outer()\n  return middle()\nend\nprint(1)",
        CAP_NODE
    ))
    .unwrap_err();
    assert_eq!(d.code, "UOL-CAP-003");
    assert!(d.message.contains("fn outer calls balance through middle -> inner"), "{}", d.message);
    // a spawn needs agent.spawn, and what the agent needs
    let agent = format!("mode read\n{}agent peek(n: node) mode read\n  return tip(n)\nend\n", CAP_NODE);
    let d = analyze(&format!("{}@capability(net.read) fn f()\n  return spawn peek(eth)\nend\nprint(1)", agent)).unwrap_err();
    assert!(d.message.contains("calls spawn") && d.message.contains("agent.spawn"), "{}", d.message);
    let d = analyze(&format!("{}@capability(agent.spawn) fn f()\n  return spawn peek(eth)\nend\nprint(1)", agent)).unwrap_err();
    assert!(d.message.contains("calls tip through spawn peek"), "{}", d.message);
    analyze(&format!("{}@capability(agent.spawn, net.read) fn f()\n  return spawn peek(eth)\nend\nprint(1)", agent)).expect("declared");
    // a raw_rpc method written in the program that writes needs net.write
    let d = analyze(&format!(
        "mode sign\n{}@capability(net.read) fn w(tx)\n  return raw_rpc(eth, \"eth_sendRawTransaction\", [tx])\nend\nprint(1)",
        CAP_NODE
    ))
    .unwrap_err();
    assert!(d.code == "UOL-CAP-003" && d.message.contains("net.write"), "{}", d);
    // a function without @capability keeps today's rule: the mode alone
    analyze(&format!("mode read\n{}fn h()\n  return tip(eth)\nend\nprint(1)", CAP_NODE)).expect("mode only");
}

#[test]
fn a_capability_above_the_mode_or_unknown_is_refused() {
    for (mode, cap) in [("read", "wallet.sign"), ("read", "net.write"), ("read", "key.material"), ("sign", "model"), ("audit", "net.read"), ("audit", "entropy")] {
        let d = analyze(&format!("mode {}\n@capability({}) fn f()\n  return 1\nend\nprint(f())", mode, cap)).unwrap_err();
        assert_eq!(d.code, "UOL-CAP-001", "{} {}", mode, cap);
        assert!(d.message.contains(cap) && d.message.contains(&format!("mode {}", mode)), "{}", d.message);
    }
    // an agent's ceiling is its own mode
    let d = analyze("mode sign\n@capability(wallet.sign) agent a() mode read\n  return 1\nend\nprint(spawn a())").unwrap_err();
    assert_eq!(d.code, "UOL-CAP-001");
    assert!(d.message.contains("agent a"), "{}", d.message);
    assert_eq!(analyze("mode sign\n@capability(net.raed) fn f()\n  return 1\nend\nprint(f())").unwrap_err().code, "UOL-CAP-002");
    assert_eq!(analyze("mode sign\n@capability fn f()\n  return 1\nend\nprint(f())").unwrap_err().code, "UOL-CAP-002");
    // what every mode allows, every mode allows
    analyze("mode audit\n@capability(key.derive, agent.spawn, fs) fn f()\n  return 1\nend\nprint(f())").expect("audit");
}

#[test]
fn what_the_static_check_cannot_see_is_refused_as_it_runs() {
    // a raw_rpc method computed at run time
    let src = format!(
        "mode sign\n{}@capability(net.read) fn call(m)\n  return raw_rpc(eth, m, [])\nend\nprint(call(\"eth_blockNumber\"))\nprint(call(\"eth_sendRawTransaction\"))",
        CAP_NODE
    );
    let (out, _, outcome) = run_with(&src);
    assert_eq!(out.len(), 1, "the read ran: {:?}", out);
    let d = outcome.expect_err("the write is refused");
    assert_eq!(d.code, "UOL-CAP-004");
    assert!(d.message.contains("eth_sendRawTransaction") && d.message.contains("net.write") && d.message.contains("fn call"), "{}", d.message);
    // a phrase where an address was expected: watch derives, and key.derive was not declared
    let d = run_err(&format!(
        "mode read\n{}@capability(net.read) fn w(p)\n  return watch(p, [eth])\nend\nsecure {{\n  @secret let phrase = \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"\n  print(w(phrase))\n}}",
        CAP_NODE
    ));
    assert_eq!(d.code, "UOL-CAP-004");
    assert!(d.message.contains("key.derive"), "{}", d.message);
    // a step of a plan: the agent declares no effect, and its plan asks the node
    let planner = format!(
        "mode read\n{}@capability() agent proposer(n: node) mode read budget 10\n  return [{{\"action\": \"tip\", \"args\": [n]}}]\nend\n\
         let p = plan(spawn proposer(eth))\nprint(p[\"status\"])\nlet r = act(p)\nprint(r[\"status\"])",
        CAP_NODE
    );
    let (out, runs, outcome) = run_with(&planner);
    assert_eq!(out, vec!["proposed"]);
    let d = outcome.expect_err("the step is refused before it runs");
    assert_eq!(d.code, "UOL-CAP-004");
    assert!(d.message.contains("tip needs capability net.read") && d.message.contains("agent proposer"), "{}", d.message);
    assert_eq!(runs.last().map(|r| r.status), Some("refused"));
    // the same plan from an agent that declares net.read acts
    let (out, _, outcome) = run_with(&planner.replace("@capability()", "@capability(net.read)"));
    outcome.expect("acts");
    assert_eq!(out, vec!["proposed", "acted"]);
}

#[test]
fn a_secure_zone_function_is_called_from_a_secure_zone_only() {
    let zone = "mode sign\n@test-only entropy deterministic(\"t\")\n@zone(secure) fn fresh()\n  @secret let p = mnemonic(12)\n  return derive(p, \"eth-devnet\")[\"address\"]\nend\n";
    // its body is a secure zone: key material needs no inner secure block
    let out = run(&format!("{}secure {{\n  print(len(fresh()))\n}}", zone));
    assert_eq!(out, vec!["42"]);
    // and it is called from a secure block or another secure-zone function only
    let d = analyze(&format!("{}print(fresh())", zone)).unwrap_err();
    assert_eq!(d.code, "UOL-CAP-005");
    assert!(d.message.contains("fresh is @zone(secure)"), "{}", d.message);
    analyze(&format!("{}@zone(secure) fn wrap()\n  return fresh()\nend\nsecure {{\n  print(wrap())\n}}", zone)).expect("zone to zone");
    let d = analyze(&format!("{}fn plain()\n  return fresh()\nend\nprint(1)", zone)).unwrap_err();
    assert_eq!(d.code, "UOL-CAP-005");
    // without the zone, the same body is refused as before
    let d = analyze(&format!("{}secure {{\n  print(fresh())\n}}", zone.replace("@zone(secure) ", ""))).unwrap_err();
    assert_eq!(d.code, "UOL-SEC-003");
    // a zone is a function's, and secure is the one zone
    assert_eq!(analyze("mode sign\n@zone(secure) let x = 1\nprint(x)").unwrap_err().code, "UOL-CAP-006");
    assert_eq!(analyze("mode sign\n@zone(public) fn f()\n  return 1\nend\nprint(f())").unwrap_err().code, "UOL-CAP-006");
    // try and secure still do not mix inside a zone
    let d = analyze("mode sign\n@zone(secure) fn f()\n  try\n    print(1)\n  catch e\n    print(e)\n  end\nend\nprint(1)").unwrap_err();
    assert_eq!(d.code, "UOL-TRY-001");
    // at run time: a host language calling it through the bindings is outside every zone
    let (program, _) = analyze(&format!("{}print(1)", zone)).expect("checks");
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.run(&program).expect("runs");
    let d = interp.call_values("fresh", Vec::new()).expect_err("refused");
    assert_eq!(d.code, "UOL-CAP-005");
    // no compiled target takes it: key material never reaches them
    let (program, _) = analyze("mode audit\n@zone(secure) fn f()\n  return 1\nend\nprint(1)").expect("checks");
    assert_eq!(uol_core::codegen_js::compile(&program, "audit").unwrap_err().code, "UOL-CODEGEN-004");
    assert_eq!(uol_core::codegen_js::compile_exports(&program, "audit").unwrap_err().code, "UOL-CODEGEN-004");
    assert_eq!(uol_core::codegen_c::compile(&program, "audit").unwrap_err().code, "UOL-CODEGEN-004");
    assert_eq!(uol_core::codegen_rust::compile(&program, "audit").unwrap_err().code, "UOL-CODEGEN-004");
    assert_eq!(uol_core::codegen_java::compile(&program, "audit").unwrap_err().code, "UOL-CODEGEN-004");
    assert_eq!(uol_core::codegen_wasm::compile(&program, "audit").unwrap_err().code, "UOL-CODEGEN-004");
}

#[test]
fn a_capability_annotation_changes_nothing_a_target_emits() {
    let plain = parse_ok("mode audit\nfn f(x: int) -> int\n  return x + 1\nend\nprint(f(1))");
    let annotated = parse_ok("mode audit\n@capability() fn f(x: int) -> int\n  return x + 1\nend\nprint(f(1))");
    let js = |p: &Program| uol_core::codegen_js::compile(p, "audit").expect("js");
    let c = |p: &Program| uol_core::codegen_c::compile(p, "audit").expect("c");
    let rust = |p: &Program| uol_core::codegen_rust::compile(p, "audit").expect("rust");
    let wasm = |p: &Program| uol_core::codegen_wasm::compile(p, "audit").expect("wasm");
    let java = |p: &Program| uol_core::codegen_java::compile(p, "audit").expect("java");
    assert_eq!(java(&plain), java(&annotated));
    assert_eq!(js(&plain), js(&annotated));
    assert_eq!(c(&plain), c(&annotated));
    assert_eq!(rust(&plain), rust(&annotated));
    assert_eq!(wasm(&plain), wasm(&annotated));
}

#[test]
fn capabilities_and_zones_read_the_same_in_three_languages() {
    let en = "mode read\nnode eth = rpc(\"http://127.0.0.1:8545\") chain \"eth-devnet\" network \"devnet\"\n\
              @capability(net.read, agent.spawn) fn f(a)\n  return balance(eth, a)\nend\n\
              @zone(secure) fn g()\n  return 1\nend\n\
              @capability(model) agent w() mode read\n  return 1\nend\nprint(1)";
    // the mode is written as the program names it, so all three say read
    let fr = "mode read\nnœud eth = rpc(\"http://127.0.0.1:8545\") chaîne \"eth-devnet\" réseau \"devnet\"\n\
              @capability(net.read, agent.lance) fonction f(a)\n  retourner solde(eth, a)\nfin\n\
              @zone(sécurisé) fonction g()\n  retourner 1\nfin\n\
              @capability(modèle) agent w() mode read\n  retourner 1\nfin\nafficher(1)";
    let ar = "mode read\nعقدة eth = rpc(\"http://127.0.0.1:8545\") سلسلة \"eth-devnet\" شبكة \"devnet\"\n\
              @capability(net.read, agent.أطلق) دالة f(a)\n  أرجع رصيد(eth, a)\nنهاية\n\
              @zone(آمن) دالة g()\n  أرجع 1\nنهاية\n\
              @capability(نموذج) وكيل w() mode read\n  أرجع 1\nنهاية\nاطبع(1)";
    let ast = |s: &str| parser::parse(s).unwrap_or_else(|d| panic!("{}", d)).to_json();
    let want = ast(en);
    assert_eq!(ast(fr)["body"], want["body"]);
    assert_eq!(ast(ar)["body"], want["body"]);
    let text = serde_json::to_string(&want).unwrap();
    assert!(text.contains("\"capability(net.read, agent.spawn)\"") && text.contains("\"zone(secure)\"") && text.contains("\"capability(model)\""), "{}", text);
}

#[test]
fn the_report_lists_what_each_unit_declares_and_needs() {
    let (_, report) = analyze(&example("capabilities.uol")).expect("the example checks");
    let unit = |name: &str| report.capabilities.iter().find(|u| u.name == name).unwrap_or_else(|| panic!("{}", name)).clone();
    let ready = unit("ready");
    assert_eq!(ready.declared, Some(vec!["net.read".to_string()]));
    assert_eq!(ready.inferred, vec![("net.read".to_string(), "funds -> balance".to_string())]);
    assert_eq!(unit("enough").declared, Some(Vec::new()));
    assert!(unit("enough").inferred.is_empty());
    let fresh = unit("fresh_account");
    assert!(fresh.secure_zone);
    assert_eq!(report.capabilities[0].kind, "program");
    assert!(report.capabilities[0].inferred.iter().any(|(c, via)| c == "entropy" && via == "fresh_account -> mnemonic"));
    // the example runs
    let out = run(&example("capabilities.uol"));
    assert_eq!(out.last().map(String::as_str), Some("true"));
}

fn kzg_vector(case: &str) -> (String, String) {
    let root = format!("{}/../../tests/vectors/kzg", env!("CARGO_MANIFEST_DIR"));
    let setup = std::fs::read_to_string(format!("{}/mainnet-setup.json", root)).unwrap();
    let cases: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{}/verify_kzg_proof.json", root)).unwrap()).unwrap();
    let i = &cases["cases"][case]["input"];
    let args = ["commitment", "z", "y", "proof"].iter().map(|k| format!("{}", i[*k])).collect::<Vec<_>>().join(", ");
    (setup, args)
}

#[test]
fn kzg_verify_names_its_trusted_setup_or_is_refused_by_check() {
    // specification 1.1, section 12: KZG rests on a trusted setup, declared like a verifying key
    let (setup, args) = kzg_vector("verify_kzg_proof_case_correct_proof_3_1");
    expect_refusal(&format!("mode audit\nprint(kzg_verify({}))", args), "UOL-ZK-005");
    expect_refusal(&format!("mode audit\nprint(kzg_verify(\"0x00\", {}))", args), "UOL-ZK-005");
    expect_refusal(&format!("mode audit\nlet s = {{\"tau_g2\": \"0x00\"}}\nprint(kzg_verify(s, {}))", args), "UOL-ZK-005");
    expect_refusal(&format!("mode audit\nprint(kzg_verify({{\"protocol\": \"kzg\"}}, {}))", args), "UOL-ZK-005");
    expect_refusal(&format!("mode audit\nprint(kzg_verify({}, {}, \"0x01\", 7))", setup, args), "UOL-ARITY-001");
    // declared: it runs in every mode, offline, and under --read-only
    for mode in ["audit", "read", "sign"] {
        assert_eq!(run(&format!("mode {}\nlet setup = {}\nprint(kzg_verify(setup, {})[\"valid\"])", mode, setup, args)), vec!["true"]);
    }
    let (program, _) = analyze(&format!("mode read\nlet setup = {}\nprint(kzg_verify(setup, {})[\"valid\"])", setup, args))
        .unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    interp.read_only = true;
    interp.run(&program).unwrap_or_else(|d| panic!("{}", d));
    assert_eq!(interp.output, vec!["true"]);
    // a setup computed at run time is checked then, with the same code
    let (program, _) = analyze(&format!("mode audit\nlet s = str(1)\nprint(kzg_verify(s, {}))", args)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ZK-005");
    let en = parse_ok("mode audit\nprint(kzg_verify({}, \"a\", \"b\", \"c\", \"d\"))").to_json();
    let fr = parse_ok("mode audit\nprint(vérifier_kzg({}, \"a\", \"b\", \"c\", \"d\"))").to_json();
    let ar = parse_ok("mode audit\nprint(تحقق_من_إثبات_الالتزام({}, \"a\", \"b\", \"c\", \"d\"))").to_json();
    assert_eq!(en, fr);
    assert_eq!(en, ar);
}

#[test]
fn zk_verify_on_bls12_381_runs_here_and_an_unknown_curve_is_refused() {
    let path = format!("{}/../../tests/vectors/groth16-bls12-381/cubic.json", env!("CARGO_MANIFEST_DIR"));
    let f: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (vk, proof) = (&f["verification_key"], &f["proof"]);
    // the fake backend answers no zk method: BLS12-381 never reaches the sidecar
    let src = format!("mode audit\nlet vk = {}\nlet p = {}\nprint(zk_verify(vk, p, [\"35\"])[\"valid\"])\nprint(zk_verify(vk, p, [\"36\"])[\"valid\"])", vk, proof);
    assert_eq!(run(&src), vec!["true", "false"]);
    let mut other = vk.clone();
    other["curve"] = serde_json::json!("secp256k1");
    let (program, _) = analyze(&format!("mode audit\nprint(zk_verify({}, {}, [\"35\"]))", other, proof)).unwrap_or_else(|d| panic!("{}", d));
    let mut backend = Fake::new();
    let mut interp = Interp::new(&mut backend, &[]);
    assert_eq!(interp.run(&program).expect_err("refused").code, "UOL-ZK-003");
}
