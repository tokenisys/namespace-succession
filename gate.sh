#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# gate.sh : the whole check for this repository.
#
# It needs the Daml SDK and nothing else: no network, no ledger, no Python.
#
#   1. build the ledger package (the templates and the encoding; the DAR that
#      is uploaded to a participant)
#   2. build the evidence package (it takes the DAR from step 1 as a
#      data-dependency, so the scripts exercise the templates across a real
#      package boundary rather than compiling them together)
#   3. run every script: the encoding parity gate, the scenarios and the demo
#   4. print the ledger DAR's identity, from inspect-dar and never a file hash
#
# The package id printed by step 4 is the one in README.md, and the one running
# on Canton TestNet.
#
# Run: ./gate.sh
set -euo pipefail

cd "$(dirname "$0")"
ROOT=$(pwd)
DAR=".daml/dist/succession-demo-0.2.0.dar"

echo "== 1. ledger package ==============================================="
daml build
test -f "$DAR" || { echo "GATE FAIL: $DAR was not produced"; exit 1; }

echo "== 2. evidence package ============================================="
cd "$ROOT/tests"
daml build

echo "== 3. scripts ======================================================"
# `daml test` exits 0 even where a script fails, so the count is the check and
# not the exit code.
OUT=$(daml test 2>&1)
printf '%s\n' "$OUT" | grep -E "^daml/" | sort || true
OK=$(printf '%s\n' "$OUT" | grep -cE "^daml/.*: ok," || true)
BAD=$(printf '%s\n' "$OUT" | grep -E "^daml/" | grep -vc ": ok," || true)
echo "scripts ok: $OK   not ok: $BAD"
if [ "$BAD" -ne 0 ] || [ "$OK" -eq 0 ]; then
  echo "GATE FAIL: a script did not pass"
  exit 1
fi

echo "== 4. the ledger DAR ==============================================="
cd "$ROOT"
PKG=$(daml damlc inspect-dar "$DAR" 2>/dev/null \
      | sed -n 's/^succession-demo-0\.2\.0-\([0-9a-f]\{64\}\).*/\1/p' | head -1)
echo "package id  : $PKG"
echo "dar sha256  : $(shasum -a 256 "$DAR" | cut -d' ' -f1)"
echo "dar bytes   : $(wc -c < "$DAR" | tr -d ' ')"
echo "closure     : $(daml damlc inspect-dar "$DAR" 2>/dev/null \
                      | sed -n '/^DAR archive contains the following packages/,$p' \
                      | grep -cE '"[0-9a-f]{64}"') packages"
echo
echo "GATE PASS"
