#!/usr/bin/env bash
# Mnemoward, 2-minute demo on test records (no personal data).
# Run: bash mcp/demo.sh        Slow mode for screen recording: PAUSE=2 bash mcp/demo.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d -t mnemoward-demo)"
trap 'rm -rf "$TMP"' EXIT
export MNEMOWARD_VAULT="$TMP/vault" MNEMOWARD_AGENT="doctor-ai"
cli()  { node "$HERE/cli.js" "$@"; }
call() { node "$HERE/call.js" "$@" || true; }
step() { echo; echo "== $* =="; sleep "${PAUSE:-0}"; }

mkdir -p "$TMP/src/health" "$TMP/src/diary"
echo "Blood pressure log: 128/82, 131/85, 124/80 (demo values)." > "$TMP/src/health/pressure.md"
echo "Ferritin 18 ng/mL, low, recheck in 3 months (demo value)."  > "$TMP/src/health/ferritin.md"
echo "Tired after the trip, slept 5 hours (demo entry)."          > "$TMP/src/diary/2026-11-29.md"

step "1. Owner creates a vault: log, 3 witnesses, 3 key guardians (any 2 needed)"
cli init
cli import "$TMP/src/health"
cli import "$TMP/src/diary"
cli list

step "2. Owner grants an AI doctor access to health only"
cli grant doctor-ai --scopes health --max 5 --days 1
P=$(cli list | awk '/pressure.md/{print $1}'); D=$(cli list | awk '/2026-11-29.md/{print $1}')

step "3. AI doctor reads blood pressure via MCP: the request is logged first, then 2 of 3 guardians release key shares"
call vault_read "{\"ids\":[\"$P\"],\"purpose\":\"check blood pressure trend before visit\"}"

step "4. AI doctor tries the diary: denied, and the attempt is logged too"
call vault_read "{\"ids\":[\"$D\"],\"purpose\":\"context\"}"

step "5. Owner feed: who, what, why, outcome"
cli feed

step "6. Owner forgets the pressure record: each guardian destroys its key and logs a receipt"
cli forget "$P"

step "7. Another attempt: no guardian holds the key anymore"
call vault_read "{\"ids\":[\"$P\"],\"purpose\":\"one more look\"}"
cli feed

step "8. A third-party auditor checks receipts with public keys only, no vault access"
mkdir "$TMP/auditor"
cp "$MNEMOWARD_VAULT/trust.json" "$TMP/auditor/"
cp "$MNEMOWARD_VAULT/receipts/read-000000.json" "$TMP/auditor/read.json"
cp "$(ls "$MNEMOWARD_VAULT"/receipts/forget-*guardian1.json)" "$TMP/auditor/forget.json"
cli verify "$TMP/auditor/read.json"   --trust "$TMP/auditor/trust.json"
cli verify "$TMP/auditor/forget.json" --trust "$TMP/auditor/trust.json"
echo "Tamper with the purpose in the receipt:"
sed -i.bak 's/check blood pressure trend before visit/routine/' "$TMP/auditor/read.json"
cli verify "$TMP/auditor/read.json" --trust "$TMP/auditor/trust.json" || true
