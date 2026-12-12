#!/usr/bin/env bash
# ============================================================================
# subwiz-run.sh — ML subdomain PREDICTION. Feeds known subs to subwiz (transforme
# model), which predicts + resolves likely-but-undiscovered subdomains.
#   Usage: ./subwiz-run.sh [run]   (reads ~/recon/deep-<run>/final/subdomains.txt)
# ============================================================================
set -uo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
RUN="${1:-att}"
BASE="$HOME/recon/deep-$RUN/subwiz"; mkdir -p "$BASE"; LOG="$BASE/run.log"; : > "$LOG"; STATUS="$BASE/STATUS"; : > "$STATUS"
KNOWN="$HOME/recon/deep-$RUN/final/subdomains.txt"
ts(){ date '+%H:%M:%S'; }; say(){ echo "[$(ts)] $*" | tee -a "$STATUS" "$LOG"; }

command -v subwiz >/dev/null 2>&1 || { say "subwiz not installed — skip"; echo "COMPLETE $(date)" > "$BASE/.DONE"; exit 0; }
[ -s "$KNOWN" ] || { say "no known subs in $KNOWN — abort"; echo "COMPLETE $(date)" > "$BASE/.DONE"; exit 0; }
say "subwiz START | known input=$(wc -l < "$KNOWN")"

# subwiz predicts, resolves, and outputs the resolving new subdomains it found.
# (-n = number of candidate predictions to generate; try both flag styles for version drift)
timeout 3600 subwiz -i "$KNOWN" -o "$BASE/subwiz-found.txt" -n 8000 </dev/null 2>>"$LOG" \
  || timeout 3600 subwiz --input-file "$KNOWN" --output-file "$BASE/subwiz-found.txt" </dev/null 2>>"$LOG" \
  || say "subwiz run failed (see log)"
say "subwiz output rows: $(wc -l < "$BASE/subwiz-found.txt" 2>/dev/null || echo 0)"

# keep only NEW vs round-1 (subwiz already resolves, but re-confirm + diff)
if [ -s "$BASE/subwiz-found.txt" ]; then
  dnsx -l "$BASE/subwiz-found.txt" -silent </dev/null 2>>"$LOG" | sort -u > "$BASE/subwiz-resolved.txt" || cp "$BASE/subwiz-found.txt" "$BASE/subwiz-resolved.txt"
  comm -23 "$BASE/subwiz-resolved.txt" <(sort -u "$KNOWN") > "$BASE/NEW-from-subwiz.txt" 2>/dev/null || cp "$BASE/subwiz-resolved.txt" "$BASE/NEW-from-subwiz.txt"
fi
say "subwiz COMPLETE | NEW resolving predicted subs = $(wc -l < "$BASE/NEW-from-subwiz.txt" 2>/dev/null || echo 0)"
echo "COMPLETE $(date)" > "$BASE/.DONE"
