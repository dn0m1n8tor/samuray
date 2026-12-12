#!/usr/bin/env bash
# round3.sh — comprehensive extra subdomain coverage (GENERIC). Linear, flock-locked, heartbeat.
# Runs AFTER deep-discovery.sh (round 1) + deep-discovery-r2.sh (round 2).
#   Usage: ./round3.sh [roots-file] [run]
#     roots-file : one apex per line (default: ~/roots.txt)
#     run        : output dir name → ~/recon/deep-<run> (default: first root's SLD)
#   Env (optional):
#     DD_NEW_ZONES="a.corp.com b.corp.com"   extra high-value zones to brute/CT (default: none)
#     DD_APK_PKGS="com.x.app com.y.app"       Android package IDs for APK host teardown (default: none → skip)
set -uo pipefail
exec 9>"$HOME/.round3.lock"; flock -n 9 || { echo "round3 already running"; exit 1; }
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin:$HOME/tools/jadx/bin"
source "$HOME/.recon_keys" 2>/dev/null || true

ROOTS="${1:-$HOME/roots.txt}"
[ -s "$ROOTS" ] || { echo "no roots file at $ROOTS"; exit 1; }
RUN="${2:-$(grep -vE '^\s*$|^#' "$ROOTS" | head -1 | sed 's/\..*//')}"
D="$HOME/recon/deep-$RUN"; R3="$HOME/recon/deep-$RUN/round3"; mkdir -p "$R3/apk"
KNOWN="$D/final/subdomains.txt"
RESV="$HOME/resolvers.txt"; RESVT="$HOME/resolvers-trusted.txt"; WL="$HOME/wordlists/seclists-110k.txt"
NEWZONES="${DD_NEW_ZONES:-}"; DD_APK_PKGS="${DD_APK_PKGS:-}"
# Cap puredns's wildcard-detection memory — unlimited (the default) is what let the equivalent
# phase in round 2 get killed at its hard cap on a 7GB box. See deep-discovery-r2.sh.
PD_WC_BATCH="${PD_WC_BATCH:-1000000}"; PD_WC_TESTS="${PD_WC_TESTS:-30}"
log(){ echo "[round3 $(date +%F_%H:%M:%S)] $*" | tee -a "$D/round3.log"; }
rm -f "$HOME/RECON-COMPLETE" "$HOME/ROUND3-DONE" "$HOME/ROUND3-ALLDONE"
( while [ ! -f "$HOME/ROUND3-DONE" ]; do touch "$R3/.heartbeat"; sleep 60; done ) & HB=$!
: > "$R3/all-cands.txt"
log "START run=$RUN roots=$ROOTS new-zones='${NEWZONES:-<none>}'"

log "A: resolve round-2 leftover candidates"
sort -u "$D-r2/work/candidates.txt" 2>/dev/null | anew "$R3/all-cands.txt" >/dev/null

log "B/C: subfinder -all -recursive on roots + new zones (deeper passive)"
{ grep -vE '^\s*$|^#' "$ROOTS"; for z in $NEWZONES; do echo "$z"; done; } | sort -u > "$R3/roots3.txt"
timeout 2700 subfinder -dL "$R3/roots3.txt" -all -recursive -silent 2>>"$D/round3.log" | anew "$R3/all-cands.txt" >/dev/null || true
log "  after subfinder: $(wc -l < "$R3/all-cands.txt")"

if [ -n "$NEWZONES" ]; then
  log "D: crt.sh CT + brute on the operator-supplied NEW zones"
  for z in $NEWZONES; do timeout 60 curl -s "https://crt.sh/?q=%25.$z&output=json" 2>/dev/null | jq -r '.[].name_value' 2>/dev/null | sed 's/^\*\.//'; done | anew "$R3/all-cands.txt" >/dev/null || true
  for z in $NEWZONES; do
    timeout 700 puredns bruteforce "$WL" "$z" -r "$RESV" --resolvers-trusted "$RESVT" -q \
      --wildcard-tests "$PD_WC_TESTS" --wildcard-batch "$PD_WC_BATCH" 2>>"$D/round3.log"
  done | anew "$R3/all-cands.txt" >/dev/null || true
  log "  after new-zone crt+brute: $(wc -l < "$R3/all-cands.txt")"
fi

log "E: VHOST/cert-grab (cero) on live-host origin IPs — finds DNS-less names"
dnsx -l "$D/final/live-hosts.txt" -a -resp-only -silent 2>>"$D/round3.log" | sort -u | head -600 > "$R3/live-ips.txt"
timeout 1200 cero -d -p 443,8443 < "$R3/live-ips.txt" 2>>"$D/round3.log" | grep -oiE '[a-z0-9._-]+\.[a-z]{2,}' | anew "$R3/all-cands.txt" >/dev/null || true
log "  after cero: $(wc -l < "$R3/all-cands.txt")"

log "F: gau URL history on top roots -> subdomains"
timeout 900 gau --subs --threads 5 $(grep -vE '^\s*$|^#' "$ROOTS" | head -25 | paste -sd' ' -) 2>>"$D/round3.log" | grep -oiE 'https?://[a-z0-9._-]+' | sed -E 's#https?://##' | anew "$R3/all-cands.txt" >/dev/null || true
log "  after gau: $(wc -l < "$R3/all-cands.txt")"

if [ -n "$DD_APK_PKGS" ]; then
  log "G: mobile APK teardown ($DD_APK_PKGS) -> backend hosts"
  cd "$R3/apk"
  for pkg in $DD_APK_PKGS; do apkeep -a "$pkg" . 2>>"$D/round3.log" || apkeep -a "$pkg" -d apk-pure . 2>>"$D/round3.log" || true; done
  for f in *.apk *.xapk; do [ -f "$f" ] && unzip -o -q "$f" -d "x_$f" 2>/dev/null; done
  find "$R3/apk" -name '*.dex' -exec strings -n 6 {} \; 2>/dev/null | grep -oiE 'https?://[a-z0-9._-]+' | sed -E 's#https?://##' > "$R3/apk-hosts.txt" || true
  base=$(find "$R3/apk" -maxdepth 2 -name '*.apk' | head -1); [ -n "$base" ] && apkleaks -f "$base" -o "$R3/apkleaks.txt" 2>>"$D/round3.log" || true
  grep -hoiE '[a-z0-9._-]+\.[a-z]{2,}' "$R3/apk-hosts.txt" "$R3/apkleaks.txt" 2>/dev/null | anew "$R3/all-cands.txt" >/dev/null || true
  cd "$HOME"
  log "  after APK: $(wc -l < "$R3/all-cands.txt")"
fi

log "CONSOLIDATE: in-scope filter -> resolve -> diff vs round1+2 -> probe live"
SUFFIX_RE="$(grep -vE '^\s*$|^#' "$ROOTS" | sed 's/^\*\.//; s/\./\\./g' | paste -sd'|' -)"
grep -iE "\.($SUFFIX_RE)\$|^($SUFFIX_RE)\$" "$R3/all-cands.txt" 2>/dev/null | tr 'A-Z' 'a-z' | sort -u > "$R3/inscope-cands.txt"
log "  in-scope candidates: $(wc -l < "$R3/inscope-cands.txt")"
dnsx -l "$R3/inscope-cands.txt" -silent 2>>"$D/round3.log" | sort -u > "$R3/resolved.txt" || true
comm -23 "$R3/resolved.txt" <(sort -u "$KNOWN" "$D/final/ROUND2-NEW-subdomains.txt" 2>/dev/null) > "$R3/NEW-round3.txt" || cp "$R3/resolved.txt" "$R3/NEW-round3.txt"
log "NEW round-3 resolving subdomains: $(wc -l < "$R3/NEW-round3.txt")"
naabu -l "$R3/NEW-round3.txt" -p 80,81,443,8080,8443,8000,8888 -silent 2>>"$D/round3.log" | httpx -silent -sc -title -td 2>>"$D/round3.log" > "$R3/NEW-live.txt" || true
log "ROUND3 COMPLETE | new-subs=$(wc -l < "$R3/NEW-round3.txt") new-live=$(wc -l < "$R3/NEW-live.txt" 2>/dev/null||echo 0)"
touch "$HOME/ROUND3-DONE"; kill $HB 2>/dev/null || true; touch "$HOME/ROUND3-ALLDONE"
