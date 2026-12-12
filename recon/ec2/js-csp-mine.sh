#!/usr/bin/env bash
# ============================================================================
# js-csp-mine.sh â€” mine live hosts' JavaScript + CSP headers for NEW in-scope hosts.
# Complements BBOT excavate: a deeper, dedicated crawl of every live app.
#   Usage: ./js-csp-mine.sh <live-hosts-file> [run]  (roots read from ~/roots.txt)
# ============================================================================
set -uo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
LIVE="${1:?usage: ./js-csp-mine.sh <live-hosts-file> [run]}"
RUN="${2:-att}"
ROOTS_FILE="${ROOTS_FILE:-$HOME/roots.txt}"
BASE="$HOME/recon/deep-$RUN/jsmine"; mkdir -p "$BASE"; LOG="$BASE/run.log"; : > "$LOG"; STATUS="$BASE/STATUS"; : > "$STATUS"
ROOTS="$(grep -vE '^\s*$|^#' "$ROOTS_FILE" 2>/dev/null | sed 's/^\*\.//; s/[[:space:]]//g' | sort -u)"
SUFFIX_RE="$(echo "$ROOTS" | sed 's/\./\\./g' | paste -sd'|' -)"
inscope(){ grep -iE "\.($SUFFIX_RE)$|^($SUFFIX_RE)$"; }
ts(){ date '+%H:%M:%S'; }; say(){ echo "[$(ts)] $*" | tee -a "$STATUS" "$LOG"; }

[ -s "$LIVE" ] || { say "no live hosts in $LIVE â€” abort"; echo "COMPLETE $(date)" > "$BASE/.DONE"; exit 0; }
awk '{print $1}' "$LIVE" | sed -E 's#^https?://##; s#/.*##' | sort -u | sed 's#^#https://#' > "$BASE/live-urls.txt"
say "js-csp-mine START | live=$(wc -l < "$BASE/live-urls.txt") | suffix=${SUFFIX_RE:0:60}..."
: > "$BASE/hosts-raw.txt"

# 1) katana â€” crawl + parse JS (jc) + jsluice-in-katana (jsl), depth 2, bounded
timeout 3600 katana -list "$BASE/live-urls.txt" -jc -jsl -d 2 -c 25 -p 25 -rl 150 -timeout 8 -silent \
  -o "$BASE/katana-urls.txt" </dev/null 2>>"$LOG" || true
say "katana urls: $(wc -l < "$BASE/katana-urls.txt" 2>/dev/null || echo 0)"
grep -oiE 'https?://[a-z0-9._-]+' "$BASE/katana-urls.txt" 2>/dev/null | sed -E 's#^https?://##' | inscope >> "$BASE/hosts-raw.txt" || true

# 2) csprecon â€” subdomains from Content-Security-Policy headers
timeout 900 csprecon -l "$BASE/live-urls.txt" -c 25 -s </dev/null 2>>"$LOG" | inscope >> "$BASE/hosts-raw.txt" || true
say "after csprecon raw=$(sort -u "$BASE/hosts-raw.txt" | wc -l)"

# 3) jsluice on discovered .js files (AST parse â†’ hostnames/endpoints regex misses)
grep -iE '\.js([?#]|$)' "$BASE/katana-urls.txt" 2>/dev/null | sort -u | head -4000 > "$BASE/jsfiles.txt"
if command -v jsluice >/dev/null 2>&1 && [ -s "$BASE/jsfiles.txt" ]; then
  while read -r u; do [ -n "$u" ] && curl -s --max-time 8 "$u" 2>/dev/null | jsluice urls 2>/dev/null; done < "$BASE/jsfiles.txt" \
    | grep -oiE 'https?://[a-z0-9._-]+|"[a-z0-9._-]+\.[a-z]{2,}"' | sed -E 's#^https?://##; s/"//g' | inscope >> "$BASE/hosts-raw.txt" || true
fi

# dedup â†’ resolve â†’ diff vs round-1 known
sort -u "$BASE/hosts-raw.txt" | tr 'A-Z' 'a-z' | grep -E '^[a-z0-9.-]+\.[a-z]{2,}$' > "$BASE/hosts-uniq.txt"
say "unique in-scope hosts referenced: $(wc -l < "$BASE/hosts-uniq.txt")"
dnsx -l "$BASE/hosts-uniq.txt" -silent </dev/null 2>>"$LOG" | sort -u > "$BASE/hosts-resolved.txt" || true
comm -23 "$BASE/hosts-resolved.txt" <(sort -u "$HOME/recon/deep-$RUN/final/subdomains.txt" 2>/dev/null) > "$BASE/NEW-from-js.txt" 2>/dev/null || cp "$BASE/hosts-resolved.txt" "$BASE/NEW-from-js.txt"
say "js-csp-mine COMPLETE | NEW resolving hosts from JS/CSP = $(wc -l < "$BASE/NEW-from-js.txt")"
echo "COMPLETE $(date)" > "$BASE/.DONE"

