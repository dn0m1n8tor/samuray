#!/usr/bin/env bash
# ============================================================================
# deep-discovery-r2.sh — second-pass enumeration (ways 1-7 + mobile), GENERIC.
# Reads round-1 results, applies targeted/learned methods, outputs only NEW.
#
#   Usage: ./deep-discovery-r2.sh <roots-file> [round1-final-dir]
#     roots-file       : one apex per line (in-scope roots)
#     round1-final-dir : round-1 output dir (default: ~/recon/deep-<RUN>/final)
#
#   Env (all optional — script is fully generic, no target hardcoded):
#     RUN=<name>            output dir name → ~/recon/deep-<RUN>-r2  (default: first root's SLD)
#     DD_ORG="Target Inc"   organization name for the crt.sh org-SQL cert pivot (default: RUN upper)
#     DD_INTERNAL_ROOTS="a.com b.net"   OOS-but-org-owned apexes to deep-brute + vhost-brute (default: none)
#     DD_APK_PKGS="com.x.app com.y.app" mobile package IDs for APK teardown (default: none → skip)
#     DD_SEED_URL=https://www.target.com  page cewl scrapes for a content wordlist (default: https://<first-root>)
#     DD_EXTRA_SVCS="foo bar"           extra service tokens for targeted permutation
#     DD_DEEP_BRUTE=0       skip the assetnote-best-dns deep brute (default 1 = run it on every
#                           non-wildcard root, internal AND in-scope public)
#     PD_WC_BATCH=1000000   puredns --wildcard-batch; caps peak memory during wildcard detection.
#                           Do NOT set 0 (unlimited) on a small box — that is what let the
#                           permutation phase get killed at its hard cap mid-run.
#     PD_WC_TESTS=30        puredns --wildcard-tests
#     AUTO_SHUTDOWN=1  SHUTDOWN_GRACE=1200  SCOPE_COVERS_IPS=no  RATE=1000  WC_THRESH=15
# ============================================================================
set -uo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin:$HOME/tools/jadx/bin"
source "$HOME/.recon_keys" 2>/dev/null || true

ROOTS_FILE="${1:?usage: ./deep-discovery-r2.sh <roots-file> [round1-final-dir]}"
ROOTS="$(grep -vE '^\s*$|^#' "$ROOTS_FILE" | sed 's/^\*\.//; s/[[:space:]]//g' | sort -u)"
[ -n "$ROOTS" ] || { echo "no roots in $ROOTS_FILE"; exit 1; }
FIRST_ROOT="$(echo "$ROOTS" | awk 'NR==1{print}')"

RUN="${RUN:-$(echo "$FIRST_ROOT" | sed 's/\..*//')}"
R1="${2:-$HOME/recon/deep-$RUN/final}"            # round-1 output
BASE="$HOME/recon/deep-$RUN-r2"; W="$BASE/work"; RES="$BASE/final"; SHOTS="$BASE/screenshots"
mkdir -p "$W" "$RES" "$SHOTS"
STATUS="$BASE/STATUS"; LOG="$BASE/run.log"; : > "$STATUS"; : > "$LOG"

AUTO_SHUTDOWN="${AUTO_SHUTDOWN:-0}"; SHUTDOWN_GRACE="${SHUTDOWN_GRACE:-1200}"
SCOPE_COVERS_IPS="${SCOPE_COVERS_IPS:-no}"; RATE="${RATE:-1000}"
DD_ORG="${DD_ORG:-$(echo "$RUN" | tr '[:lower:]' '[:upper:]')}"
DD_INTERNAL_ROOTS="${DD_INTERNAL_ROOTS:-}"
DD_APK_PKGS="${DD_APK_PKGS:-}"
DD_SEED_URL="${DD_SEED_URL:-https://$FIRST_ROOT}"
DD_EXTRA_SVCS="${DD_EXTRA_SVCS:-}"
DD_DEEP_BRUTE="${DD_DEEP_BRUTE:-1}"   # run assetnote-best-dns against every non-wildcard root
CHROME=/usr/bin/google-chrome-stable
RESV="$HOME/resolvers.txt"; RESVT="$HOME/resolvers-trusted.txt"

# ── puredns memory ceiling ───────────────────────────────────────────────────────────────────
# To detect wildcards puredns caches every DNS answer, and with no --wildcard-batch it does the
# whole input in ONE batch, so peak memory scales with input size. Way1 pipes the permutation set
# straight in; on one real run that set was 8,085,902 lines (312MB) on a 7GB/2-vCPU box, and the
# phase was killed by the watchdog at its 7200s hard cap:
#     CAP: Way1: targeted permutation — hit 7200s hard cap, killed (continuing)
# The run still reported success with a truncated candidate set — the permutation phase is where
# non-public names come from, so that silently cost the most valuable part of round 2.
# puredns's own guidance is 1–2M per batch for a 1GB VPS; 1M is conservative and costs little.
PD_WC_BATCH="${PD_WC_BATCH:-1000000}"
PD_WC_TESTS="${PD_WC_TESTS:-30}"
WEB_PORTS="80,81,300,443,591,832,981,1311,2082,2087,2095,2096,3000,3128,3333,4243,4567,5000,5104,5601,5800,6543,7000,7001,7474,8000,8001,8008,8042,8060,8069,8080,8081,8083,8088,8090,8091,8095,8118,8123,8172,8181,8222,8243,8280,8333,8443,8500,8834,8880,8888,8983,9000,9001,9043,9060,9080,9090,9091,9200,9443,9800,9981,10000,10250,11371,12443,15672,16080,18091,20720,32000,55440"

SUFFIX_RE="$(echo "$ROOTS" | sed 's/\./\\./g' | paste -sd'|' -)"
inscope(){ grep -iE "\.($SUFFIX_RE)$|^($SUFFIX_RE)$"; }
# Internal-roots regex (for filtering live hosts to org-internal infra). Never-match if unset.
if [ -n "$DD_INTERNAL_ROOTS" ]; then
  INTERNAL_RE="$(echo "$DD_INTERNAL_ROOTS" | tr ' ' '\n' | grep . | sed 's/\./\\./g' | paste -sd'|' -)"
else
  INTERNAL_RE="__no_internal_roots__"
fi

# WILDCARD-ROOT GUARD: a random host resolving = wildcard DNS → brute/perm produce only
# catch-all noise. SKIP such roots for brute/permutation; real hosts come from passive/CT/BBOT.
# (puredns --wildcard-tests can't filter a multi-IP Cloudflare wildcard — must skip the root.)
is_wildcard(){ dig +short "zz${RANDOM}${RANDOM}probe.$1" 2>/dev/null | grep -qE '.'; }

ts(){ date '+%H:%M:%S'; }
progress(){ echo "[$(ts)] $*" | tee -a "$STATUS" "$LOG" >/dev/null; echo "[$(ts)] $*"; }

# --- WATCHDOG: per-step idle-stall + hard-cap supervision (degrades gracefully if absent) -----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WD_LOGDIR="$BASE/_watchdog"
source "$SCRIPT_DIR/watchdog.sh" 2>/dev/null || progress "   [watchdog] watchdog.sh not beside script — running WITHOUT per-step supervision"
capkey_for(){ local n; n="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  case "$n" in
    *bbot*) echo bbot;; *brute*|*vhost*) echo bruteforce;; *ffuf*) echo ffuf;;
    *regulator*|*permut*) echo regulator;; *naabu*|*port*) echo naabu;;
    *httpx*|*probe*) echo httpx;; *gowitness*|*screenshot*|*shot*) echo gowitness;;
    *resolve*|*dnsx*|*ptr*|*asn*|*re-seed*) echo dnsx;; *crt*|*cert*|*tlsx*) echo tlsx;;
    *mobile*|*apk*) echo bbot;; *) echo default;; esac; }
run(){
  local name="$1"; shift; progress ">> $name"
  if ! command -v wd_supervise >/dev/null 2>&1; then
    if "$@" >>"$LOG" 2>&1; then progress "   ok: $name"; else progress "   WARN: $name failed (continuing)"; fi; return 0; fi
  local caps idle hard; caps="$(wd_caps "$(capkey_for "$name")")"; idle="${caps%% *}"; hard="${caps##* }"
  set -m; { ( "$@" ) >>"$LOG" 2>&1 & } 2>/dev/null; local pid=$!; set +m
  wd_supervise "$pid" "$name" "$idle" "$hard" "$LOG"
  case "$WD_STATE" in
    done)    progress "   ok: $name" ;;
    error)   progress "   WARN: $name failed (continuing)" ;;
    stuck)   progress "   STUCK: $name — no progress ${idle}s, killed (continuing)" ;;
    hardcap) progress "   CAP: $name — hit ${hard}s hard cap, killed (continuing)" ;;
  esac
}

CAND="$W/candidates.txt"; : > "$CAND"
cp "$R1/subdomains.txt" "$W/round1-subs.txt" 2>/dev/null || : > "$W/round1-subs.txt"
progress "=== R2 START | run=$RUN | roots=$(echo "$ROOTS"|wc -w) | internal-roots=$(echo $DD_INTERNAL_ROOTS|wc -w) | round1 subs=$(wc -l < "$W/round1-subs.txt") ==="

# --- WAY 6: github-subdomains (code search) ---------------------------------
w6(){ for r in $ROOTS; do github-subdomains -d "$r" -t "$GITHUB_TOKEN" -o "$W/gh-$r.txt" </dev/null 2>>"$LOG"; done
  cat "$W"/gh-*.txt 2>/dev/null | inscope | anew "$CAND" >/dev/null; }
run "Way6: github-subdomains" w6

# --- WAY 3: crt.sh org-SQL pivot + CT pull ----------------------------------
w3(){
  PGPASSWORD="" psql -h crt.sh -p 5432 -U guest certwatch -tAc \
   "SELECT DISTINCT ci.NAME_VALUE FROM certificate_and_identities ci WHERE ci.CERTIFICATE_ID IN (SELECT CERTIFICATE_ID FROM certificate_and_identities WHERE NAME_TYPE='organizationName' AND NAME_VALUE ILIKE '%${DD_ORG}%') LIMIT 5000;" </dev/null 2>>"$LOG" \
   | sed 's/^\*\.//' | tr 'A-Z' 'a-z' > "$W/crt-org.txt" || true
  for r in $ROOTS; do timeout 60 curl -s "https://crt.sh/?q=%25.$r&output=json" </dev/null | jq -r '.[].name_value' 2>/dev/null | sed 's/^\*\.//'; done > "$W/crt-ct.txt"
  cat "$W/crt-org.txt" "$W/crt-ct.txt" | inscope | anew "$CAND" >/dev/null
  # NEW APEXES from org pivot (not under known roots) -> park for ownership review
  cat "$W/crt-org.txt" | grep -ivE "($SUFFIX_RE)$" | sort -u > "$RES/UNVERIFIED-apexes.txt" || true
}
run "Way3: crt.sh org-SQL ('$DD_ORG') + CT" w3

# --- WAY 7: TLS cert-SAN harvest on round-1 live hosts (multi-port) ----------
w7(){ awk '{print $1}' "$R1/live.txt" 2>/dev/null | sed -E 's#https?://##; s#/.*##' | sort -u > "$W/live-hostports.txt"
  tlsx -l "$W/live-hostports.txt" -san -cn -silent -p 443,8443,9443,8080 </dev/null 2>>"$LOG" \
   | grep -oiE "[a-z0-9._-]+\.($SUFFIX_RE)" | anew "$CAND" >/dev/null; }
run "Way7: tlsx cert-SAN harvest" w7

# --- WAY 1: targeted permutation from observed naming -----------------------
w1(){
  local regions="au hk id my ph sg nz th jp in vn cn uk us eu global apac emea"
  local envs="dev prod uat staging stg test qa sandbox preprod perf demo int sit"
  local svcs="api auth admin edge vpn git gitlab jenkins ci cd argo grafana kibana prometheus vault consul k8s kube registry harbor docker sso adfs oauth login data analytics mdm pki vdi mail smtp internal corp portal dashboard console manage app web gateway proxy cache redis db es elastic monitor logs metrics status health payments billing identity profile $DD_EXTRA_SVCS"
  : > "$W/perm.txt"
  for r in $ROOTS; do is_wildcard "$r" && { progress "      [skip wildcard root] $r — permutation would be noise"; continue; }; for p in $regions $envs $svcs; do echo "$p.$r"; done; done >> "$W/perm.txt"
  for r in $DD_INTERNAL_ROOTS; do is_wildcard "$r" && continue; for s in $svcs; do for e in $envs; do echo "$s.$e.$r"; echo "$e.$s.$r"; done; done; done >> "$W/perm.txt"
  # learned permutation from round-1 vocabulary
  alterx -l "$W/round1-subs.txt" -enrich -silent </dev/null 2>>"$LOG" | inscope >> "$W/perm.txt"
  sort -u "$W/perm.txt" | puredns resolve -r "$RESV" --resolvers-trusted "$RESVT" -q \
      --wildcard-tests "$PD_WC_TESTS" --wildcard-batch "$PD_WC_BATCH" 2>>"$LOG" \
   | inscope | anew "$CAND" >/dev/null
}
run "Way1: targeted permutation" w1

# --- WAY 5a: recursive re-seed on discovered + internal hosts ---------------
w5a(){ { awk '{print $1}' "$R1/live.txt" 2>/dev/null | sed -E 's#https?://##; s#:.*##'; cat "$CAND"; } | inscope | sort -u | head -200 > "$W/seeds.txt"
  # parallel (20-wide) + per-request timeout so a slow/rate-limited crt.sh can't wedge the phase
  cat "$W/seeds.txt" | xargs -P 20 -I{} timeout 20 curl -s "https://crt.sh/?q=%25.{}&output=json" 2>/dev/null \
   | jq -r '.[].name_value' 2>/dev/null | sed 's/^\*\.//' | inscope | anew "$CAND" >/dev/null; }
run "Way5a: recursive re-seed (crt on discovered)" w5a

# --- WAY 5b: vhost brute on internal-infra IPs (skipped if no internal roots) ----
w5b(){ [ -n "$DD_INTERNAL_ROOTS" ] || { progress "      [skip] DD_INTERNAL_ROOTS unset — no internal vhost brute"; return 0; }
  awk '{print $1}' "$R1/live.txt" 2>/dev/null | grep -iE "$INTERNAL_RE" | sed -E 's#https?://##; s#:.*##' | sort -u \
    | dnsx -a -resp-only -silent 2>>"$LOG" | sort -u | head -60 > "$W/internal-ips.txt"
  : > "$W/vhost.txt"
  while read -r ip; do for r in $DD_INTERNAL_ROOTS; do
     # -maxtime caps each ffuf; outer timeout is a hard backstop so a tarpit IP can't wedge the loop
     timeout 900 ffuf -w "$HOME/wordlists/seclists-110k.txt:FUZZ" -u "https://$ip/" -H "Host: FUZZ.$r" \
       -mc all -ac -maxtime 600 -t 30 -s -of csv -o /tmp/vh.csv </dev/null 2>/dev/null
     awk -F, 'NR>1{print $1}' /tmp/vh.csv 2>/dev/null >> "$W/vhost.txt"
  done; done < "$W/internal-ips.txt"
  cat "$W/vhost.txt" | inscope | anew "$CAND" >/dev/null; }
run "Way5b: vhost brute on internal IPs" w5b

# --- WAY 4: bigger brute (cewl content + the DEEP list on every non-wildcard root) -------
#
# WAS: assetnote-best-dns (134MB / ~10M entries) ran ONLY over $DD_INTERNAL_ROOTS, which defaults
# to empty — so on every engagement that did not set it, the deepest wordlist on the box was never
# used at all, and the in-scope public roots only ever saw cewl+seclists-110k. The comment claimed
# internal roots "reward a deeper list"; that is true, but it is not a reason to give the public
# roots a shallower one. The deep list now runs on BOTH, and DD_DEEP_BRUTE=0 opts out when the
# root count is large enough that the time cost is not worth it.
w4(){ cewl -d 1 -m 5 --lowercase -q "$DD_SEED_URL" -w "$W/cewl.txt" </dev/null 2>>"$LOG" || true
  cat "$W/cewl.txt" "$HOME/wordlists/seclists-110k.txt" 2>/dev/null | sort -u > "$W/wl-main.txt"
  : > "$W/brute.txt"
  local deep="$HOME/wordlists/assetnote-best-dns.txt"
  local pd=(-r "$RESV" --resolvers-trusted "$RESVT" -q --wildcard-tests "$PD_WC_TESTS" --wildcard-batch "$PD_WC_BATCH")
  for r in $DD_INTERNAL_ROOTS $ROOTS; do
    if is_wildcard "$r"; then progress "      [skip wildcard root] $r — brute would be noise"; continue; fi
    # cewl+seclists first (fast, content-derived), then the deep list (slow, broad)
    puredns bruteforce "$W/wl-main.txt" "$r" "${pd[@]}" </dev/null 2>>"$LOG" >> "$W/brute.txt"
    if [ "$DD_DEEP_BRUTE" = "1" ] && [ -s "$deep" ]; then
      progress "      deep brute: $(basename "$deep") ($(wc -l < "$deep") entries) vs $r"
      puredns bruteforce "$deep" "$r" "${pd[@]}" </dev/null 2>>"$LOG" >> "$W/brute.txt"
    fi
  done
  cat "$W/brute.txt" | inscope | anew "$CAND" >/dev/null; }
run "Way4: bigger brute (cewl+assetnote)" w4

# --- WAY 2: mobile APK teardown (skipped if no package IDs given) -----------
w2(){ [ -n "$DD_APK_PKGS" ] || { progress "      [skip] DD_APK_PKGS unset — no mobile teardown"; return 0; }
  mkdir -p "$W/apk"; cd "$W/apk"
  for pkg in $DD_APK_PKGS; do apkeep -a "$pkg" -d apk-pure . 2>>"$LOG" || apkeep -a "$pkg" . 2>>"$LOG" || true; done
  # unzip every apk/xapk (xapk = zip of split apks → unzip nested apks too)
  for f in *.apk *.xapk; do [ -f "$f" ] || continue; unzip -o -q "$f" -d "x_$f" 2>/dev/null
    find "x_$f" -name '*.apk' -exec sh -c 'unzip -o -q "$1" -d "$1.x" 2>/dev/null' _ {} \; ; done
  # extract hosts from all dex + xml/json strings
  find "$W/apk" -name '*.dex' -exec strings -n 6 {} \; 2>/dev/null | grep -oiE "https?://[a-z0-9._-]+" > "$W/apk/urls.txt"
  find "$W/apk" -type f \( -name '*.xml' -o -name '*.json' \) -exec grep -ohiE "https?://[a-z0-9._-]+" {} \; 2>/dev/null >> "$W/apk/urls.txt"
  # apkleaks on the primary apk for nicer endpoint/secret output
  base=$(find "$W/apk" -maxdepth 1 -name '*.apk' | head -1)
  [ -n "$base" ] && apkleaks -f "$base" -o "$W/apk/apkleaks.txt" 2>>"$LOG" || true
  cat "$W/apk/urls.txt" "$W/apk/apkleaks.txt" 2>/dev/null | grep -oiE "[a-z0-9._-]+\.[a-z]{2,}" | sort -u > "$RES/mobile-hosts-ALL.txt" || true
  cat "$RES/mobile-hosts-ALL.txt" | inscope | anew "$CAND" >/dev/null
  cd "$HOME"; }
run "Way2: mobile APK teardown" w2

# --- MERGE → resolve → DIFF vs round-1 → NEW --------------------------------
progress "   raw candidates: $(wc -l < "$CAND")"
sort -u "$CAND" | inscope > "$W/cand-inscope.txt"
dnsx -l "$W/cand-inscope.txt" -silent </dev/null 2>>"$LOG" | sort -u > "$W/cand-resolved.txt" || true
comm -23 <(sort -u "$W/cand-resolved.txt") <(sort -u "$W/round1-subs.txt") > "$RES/NEW-subdomains.txt"
progress "   NEW resolving subdomains (not in round-1): $(wc -l < "$RES/NEW-subdomains.txt")"

# --- PROBE NEW (port scan + httpx all ports) --------------------------------
probe(){ [ -s "$RES/NEW-subdomains.txt" ] || return 0
  naabu -l "$RES/NEW-subdomains.txt" -p "$WEB_PORTS" -exclude-cdn -s c -rate "$RATE" -c 50 -silent -o "$W/new-openports.txt" </dev/null >/dev/null 2>>"$LOG" || true
  httpx -l "$W/new-openports.txt" -silent -sc -title -td -server -cdn -follow-redirects -timeout 10 -threads 100 -o "$RES/NEW-live.txt" </dev/null 2>>"$LOG" || true; }
run "Probe NEW (naabu+httpx)" probe
progress "   NEW live web apps (raw): $(wc -l < "$RES/NEW-live.txt" 2>/dev/null || echo 0)"

# --- WILDCARD CATCH-ALL DEDUP (split real apps from wildcard/CDN catch-all noise) ---
WC_THRESH="${WC_THRESH:-15}"
wildcard_dedup(){ local live="$1" real="$2" wc="$3"
  [ -s "$live" ] || { : > "$real"; : > "$wc"; return; }
  sed -r 's/\x1b\[[0-9;]*m//g' "$live" > "$live.clean"
  awk '{ $1=""; print }' "$live.clean" | sort | uniq -c | sort -rn > "$W/live-signatures.txt"
  awk -v t="$WC_THRESH" -v R="$real" -v Wc="$wc" '
    { L[NR]=$0; $1=""; S[NR]=$0; c[$0]++ }
    END { for(i=1;i<=NR;i++){ s=S[i];
      g=(s ~ /\[40[0-9][],0-9 ]*\] \[cloudflare\]/ || s ~ /\[400[],0-9 ]*\] \[awselb/ || s ~ /plain HTTP request/);
      if(c[s]>=t || g) print L[i] > Wc; else print L[i] > R } }' "$live.clean"
}
wildcard_dedup "$RES/NEW-live.txt" "$RES/NEW-live-real.txt" "$RES/NEW-live-wildcard.txt"
progress "   NEW live split → REAL: $(wc -l < "$RES/NEW-live-real.txt" 2>/dev/null||echo 0) | wildcard catch-all: $(wc -l < "$RES/NEW-live-wildcard.txt" 2>/dev/null||echo 0) (thresh=$WC_THRESH)"
progress "   top catch-all sigs: $(head -3 "$W/live-signatures.txt" 2>/dev/null | sed 's/^ *//' | tr '\n' '|')"

# --- SCREENSHOT NEW ---------------------------------------------------------
shots(){ [ -s "$RES/NEW-live-real.txt" ] || return 0
  awk '{print $1}' "$RES/NEW-live-real.txt" | sort -u > "$W/new-urls.txt"
  gowitness scan file -f "$W/new-urls.txt" --screenshot-path "$SHOTS" --write-db --chrome-path "$CHROME" -t 10 </dev/null 2>>"$LOG" || true; }
run "Screenshot NEW (gowitness)" shots
progress "   NEW screenshots: $(find "$SHOTS" -name '*.jpeg'|wc -l)"

# --- CONSOLIDATE + bundle ---------------------------------------------------
if [ -n "$DD_INTERNAL_ROOTS" ]; then
  grep -iE "$INTERNAL_RE" "$RES/NEW-live-real.txt" 2>/dev/null > "$RES/NEW-internal-infra.txt" || true
else : > "$RES/NEW-internal-infra.txt"; fi
tar -czf "$HOME/dd-$RUN-r2-results.tgz" -C "$BASE" final screenshots STATUS run.log 2>/dev/null || true
echo "COMPLETE $(date)" > "$RES/.DONE"
command -v wd_summary >/dev/null 2>&1 && wd_summary | tee -a "$LOG"   # which steps stalled/capped, if any
progress "=== R2 COMPLETE | NEW subs=$(wc -l < "$RES/NEW-subdomains.txt") | NEW live REAL=$(wc -l < "$RES/NEW-live-real.txt" 2>/dev/null||echo 0) (wildcard=$(wc -l < "$RES/NEW-live-wildcard.txt" 2>/dev/null||echo 0)) shots=$(find "$SHOTS" -name '*.jpeg'|wc -l) | bundle ~/dd-$RUN-r2-results.tgz ==="

if [ "$AUTO_SHUTDOWN" = "1" ]; then
  progress "   AUTO_SHUTDOWN on — ${SHUTDOWN_GRACE}s sync window then power off."
  sleep "$SHUTDOWN_GRACE"; sudo shutdown -h now
fi
