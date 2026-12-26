#!/usr/bin/env bash
# Cross-language check: each library verifies keys, ciphertexts, sealed messages and signatures made by the others.
set -euo pipefail
cd "$(dirname "$0")"
t=$(mktemp -d)
(cd gen && go run . > "$t/go.json")
node check.mjs "$t/go.json" "$t/node.json"
python3 check.py "$t/node.json" "$t/py.json"
(cd gen && go run . -check "$t/py.json")
node check.mjs "$t/py.json"
python3 check.py "$t/go.json"
echo "interop: all libraries agree"
