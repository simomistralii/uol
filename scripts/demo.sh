#!/usr/bin/env bash
# Reproducible end-to-end demo: one mnemonic, five chains, three languages.
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=${BIN:-./target/release/uol}
[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 1; }

python3 scripts/mocknode.py &
MOCK=$!
trap 'kill $MOCK 2>/dev/null || true' EXIT
sleep 2

echo "== English"
"$BIN" run examples/wallet.en.uol --nodes nodes.toml | tee /tmp/uol-en.txt
echo
echo "== French (must be identical)"
"$BIN" run examples/wallet.fr.uol --nodes nodes.toml | tee /tmp/uol-fr.txt
echo
echo "== Arabic (must be identical)"
"$BIN" run examples/wallet.ar.uol --nodes nodes.toml | tee /tmp/uol-ar.txt
echo

diff /tmp/uol-en.txt /tmp/uol-fr.txt
diff /tmp/uol-en.txt /tmp/uol-ar.txt
echo "same output in all three languages"

"$BIN" ast examples/wallet.en.uol > /tmp/uol-ast-en.json
"$BIN" ast examples/wallet.fr.uol > /tmp/uol-ast-fr.json
"$BIN" ast examples/wallet.ar.uol > /tmp/uol-ast-ar.json
cmp /tmp/uol-ast-en.json /tmp/uol-ast-fr.json
cmp /tmp/uol-ast-en.json /tmp/uol-ast-ar.json
echo "byte-identical canonical AST in all three languages"

echo
echo "== the refusals"
for f in examples/refused/*.uol; do
  printf '%-45s ' "$f"
  if "$BIN" run "$f" 2>&1 | head -1; then :; fi
done
