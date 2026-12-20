#!/usr/bin/env bash
set -euo pipefail

REPO_PATH="${1:-.}"
BINARY="${LORE_BIN:-./target/release/lore}"
CLONE_POPULAR="${CLONE_POPULAR:-0}"

if [[ ! -x "$BINARY" ]]; then
  echo "Release binary not found at '$BINARY'. Building with cargo build --release..."
  cargo build --release
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

bench_repo() {
  local name="$1"
  local path="$2"
  echo ""
  echo "=== $name ($path) ==="
  printf "%-10s | %5s | %9s | %9s | %6s | %6s\n" "Depth" "Files" "Raw (KB)" "Pack (KB)" "Ratio" "Cards"
  echo "---------------------------------------------------------------"
  for tier in docs surface contracts source deep; do
    local out="$TMP_DIR/${name}-${tier}.lore"
    local json
    json="$("$BINARY" pack "$path" --name "$name" --depth "$tier" -o "$out")"
    "$BINARY" audit "$out" >/dev/null
    python3 -c '
import json, sys
d = json.loads(sys.stdin.read())
print(f"{d[\"depth\"]:<10} | {d[\"files\"]:>5} | {d[\"raw_source_bytes\"]/1024:>9.1f} | {d[\"pack_kb\"]:>9.1f} | {d[\"compression_ratio\"]:>5.2f}x | {d[\"fact_cards\"]+d[\"faqs\"]:>6}")
' <<< "$json"
  done
}

SLUG="$(basename "$(cd "$REPO_PATH" && pwd)")"
bench_repo "$SLUG" "$REPO_PATH"

if [[ "$CLONE_POPULAR" == "1" ]]; then
  for entry in "flask https://github.com/pallets/flask.git" "ripgrep https://github.com/BurntSushi/ripgrep.git"; do
    set -- $entry
    git clone --depth 1 "$2" "$TMP_DIR/$1" >/dev/null 2>&1
    bench_repo "$1" "$TMP_DIR/$1"
  done
fi
