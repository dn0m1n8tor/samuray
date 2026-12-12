#!/usr/bin/env bash
# ============================================================================
# deep-discovery.sh — standalone max-power subdomain enum + port scan + shots
# Runs ON the EC2 box. Resilient (one tool failing never aborts the run).
#
# Usage:
#   ./deep-discovery.sh <roots-file> [out-name]
#       roots-file : one apex per line (e.g. example.com, sub.example.com, ...)
#
# Env knobs:
#   DD_ATTRIBUTION=1       run Phase A (org-owned apex expansion + ownership verification) FIRST.
#                          This is the biggest single lever on total yield: on one run it turned
#                          5 seed apexes into 28 VERIFIED org-owned roots, and everything
#                          downstream is per-root. The bridge now defaults it ON.
#   DD_SHOTS=1             take gowitness screenshots (default: 0 = SKIP). Visual recon finds no
#                          subdomains and cost an hour of a 2-vCPU box on one run; turn it on for
#                          a triage pass, not an enumeration pass.
#   SCOPE_COVERS_IPS=yes   enable Phase C2b active raw-IP cert-grab (default: no)
#   AUTO_SHUTDOWN=1        power off the box after completion (default: 0)
#   SHUTDOWN_GRACE=1200    seconds to wait AFTER completion before shutdown
#                          (sync window; NOT a run time-cap) (default: 1200)
#   RATE=1000             naabu packets/sec cap (politeness)
# ============================================================================
set -uo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
source "$HOME/.recon_keys" 2>/dev/null || true

ROOTS_FILE="${1:?usage: ./deep-discovery.sh <roots-file> [out-name]}"
RUN="${2:-run}"
BASE="$HOME/recon/deep-$RUN"
RES="$BASE/final"; SHOTS="$BASE/screenshots"; WORK="$BASE/work"
mkdir -p "$RES" "$SHOTS" "$WORK"
STATUS="$BASE/STATUS"; LOG="$BASE/run.log"; : > "$STATUS"; : > "$LOG"

SCOPE_COVERS_IPS="${SCOPE_COVERS_IPS:-no}"
AUTO_SHUTDOWN="${AUTO_SHUTDOWN:-0}"
SHUTDOWN_GRACE="${SHUTDOWN_GRACE:-1200}"
RATE="${RATE:-1000}"
CHROME=/usr/bin/google-chrome-stable
WEB_PORTS="80,81,300,443,591,593,832,981,1010,1311,2082,2087,2095,2096,2480,3000,3128,3333,4243,4567,4711,4712,4993,5000,5104,5108,5280,5281,5601,5800,6543,7000,7001,7396,7474,8000,8001,8008,8014,8042,8060,8069,8080,8081,8083,8088,8090,8091,8095,8118,8123,8172,8181,8222,8243,8280,8281,8333,8337,8443,8500,8530,8531,8834,8880,8881,8888,8983,9000,9001,9043,9060,9080,9090,9091,9092,9200,9443,9502,9800,9981,10000,10250,11371,12443,15672,16080,17778,18091,18092,20720,32000,55440,55672"

# roots → egrep suffix alternation (escaped dots) to filter hostnames in-scope
ROOTS="$(grep -vE '^\s*$|^#' "$ROOTS_FILE" | sed 's/^\*\.//; s/[[:space:]]//g' | sort -u)"
SUFFIX_RE="$(echo "$ROOTS" | sed 's/\./\\./g' | paste -sd'|' -)"
inscope(){ grep -iE "\.($SUFFIX_RE)$|^($SUFFIX_RE)$"; }

ts(){ date '+%H:%M:%S'; }
progress(){ echo "[$(ts)] $*" | tee -a "$STATUS" "$LOG" >/dev/null; echo "[$(ts)] $*"; }

# --- WATCHDOG: per-step idle-stall + hard-cap supervision (degrades gracefully if absent) -----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WD_LOGDIR="$BASE/_watchdog"
source "$SCRIPT_DIR/watchdog.sh" 2>/dev/null || progress "   [watchdog] watchdog.sh not beside script — running WITHOUT per-step supervision"
# map a human step name → a wd_caps tool key (so each step gets the right generous timers)
capkey_for(){ local n; n="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  case "$n" in
    *bbot*) echo bbot;; *brute*|*vhost*) echo bruteforce;; *ffuf*) echo ffuf;;
    *regulator*|*permut*) echo regulator;; *naabu*|*port*) echo naabu;;
    *httpx*|*probe*) echo httpx;; *gowitness*|*screenshot*|*shot*) echo gowitness;;
    *resolve*|*dnsx*|*ptr*|*asn*) echo dnsx;; *crt*|*cert*|*tlsx*) echo tlsx;;
    *mobile*|*apk*) echo bbot;; *subfinder*|*wayback*|*gau*) echo bbot;; *) echo default;; esac; }
# run a step; supervise it; log failure or stall; NEVER abort the run
run(){
  local name="$1"; shift; progress ">> $name"
  if ! command -v wd_supervise >/dev/null 2>&1; then           # no watchdog → original behaviour
    if "$@" >>"$LOG" 2>&1; then progress "   ok: $name"; else progress "   WARN: $name failed (continuing)"; fi; return 0; fi
  local caps idle hard; caps="$(wd_caps "$(capkey_for "$name")")"; idle="${caps%% *}"; hard="${caps##* }"
  set -m; { ( "$@" ) >>"$LOG" 2>&1 & } 2>/dev/null; local pid=$!; set +m   # own process group; suppress job msg
  wd_supervise "$pid" "$name" "$idle" "$hard" "$LOG"
  case "$WD_STATE" in
    done)    progress "   ok: $name" ;;
    error)   progress "   WARN: $name failed (continuing)" ;;
    stuck)   progress "   STUCK: $name — no progress ${idle}s, killed (continuing)" ;;
    hardcap) progress "   CAP: $name — hit ${hard}s hard cap, killed (continuing)" ;;
  esac
}

# ---------------------------------------------------------------------------
# PHASE A (optional) — root-set expansion + ownership verification.
# Set DD_ATTRIBUTION=1 to run attribution.sh FIRST (SEC EDGAR subsidiaries,
# reverse-WHOIS, dnstwist, SPF chains, Azure-tenant, crt.sh org-SQL, favicon/org),
# then enumerate against its verified-roots.txt instead of just the seed file.
# Pass-through knobs: DD_ORG, SEC_CIK, SEC_QUERY, DD_EXCLUDE_RE, DD_TLDS.
# ---------------------------------------------------------------------------
if [ "${DD_ATTRIBUTION:-0}" = "1" ] && [ -f "$SCRIPT_DIR/attribution.sh" ]; then
  run "Phase A: attribution (root-set expansion + verify)" bash "$SCRIPT_DIR/attribution.sh" "$ROOTS_FILE" "$RUN-attrib"
  VR="$HOME/recon/attrib-$RUN-attrib/final/verified-roots.txt"
  if [ -s "$VR" ]; then
    ROOTS="$(grep -vE '^\s*$|^#' "$VR" | sed 's/^\*\.//; s/[[:space:]]//g' | sort -u)"
    SUFFIX_RE="$(echo "$ROOTS" | sed 's/\./\\./g' | paste -sd'|' -)"
    progress "   Phase A → enumerating $(echo "$ROOTS" | wc -w) VERIFIED roots (was $(grep -cvE '^\s*$|^#' "$ROOTS_FILE") seeds). Review likely/unverified in $HOME/recon/attrib-$RUN-attrib/final/"
  else
    progress "   Phase A produced no verified-roots.txt — falling back to seed roots"
  fi
elif [ "${DD_ATTRIBUTION:-0}" = "1" ]; then
  progress "   [Phase A] DD_ATTRIBUTION=1 but attribution.sh not beside script — skipping, using seed roots"
fi

progress "=== deep-discovery START | roots=$(echo "$ROOTS" | wc -w) | out=$BASE ==="
echo "$ROOTS" > "$WORK/roots.txt"
ALL="$RES/all-subs.txt"; : > "$ALL"

# ---------------------------------------------------------------------------
# PHASE B — BBOT core (passive + brute + recursion across all roots)
# ---------------------------------------------------------------------------
phase_bbot(){
  local targets; targets="$(echo "$ROOTS" | paste -sd, -)"
  bbot -t "$targets" -p subdomain-enum -y --force -o "$WORK/bbot" -n out </dev/null 2>>"$LOG" || true
  # extract DNS names from bbot output
  # BBOT writes output.ndjson (not output.json); parse it + grep the whole out/ dir as a safety net
  { cat "$WORK/bbot/out/output.ndjson" "$WORK/bbot/out/output.json" 2>/dev/null \
      | jq -r 'select(.type=="DNS_NAME") | .data' 2>/dev/null;
    grep -rhoiE "[a-z0-9._-]+\.($SUFFIX_RE)" "$WORK/bbot/out/" 2>/dev/null; } \
    | inscope | sort -u | anew "$ALL" >/dev/null
}
run "Phase B: BBOT subdomain-enum (all roots)" phase_bbot
progress "   subs after BBOT: $(wc -l < "$ALL")"

# ---------------------------------------------------------------------------
# PHASE C — edge layer BBOT doesn't cover
# ---------------------------------------------------------------------------
phase_crt(){ # crt.sh CT pull per root (keyless; complements BBOT's crt module)
  while read -r r; do
    curl -s "https://crt.sh/?q=%25.$r&output=json" </dev/null \
      | jq -r '.[].name_value' 2>/dev/null | sed 's/^\*\.//';
  done <<< "$ROOTS" | inscope | sort -u | anew "$ALL" >/dev/null
}
phase_regulator(){ # pattern-learned permutation per root (not just the first) → resolve
  [ -s "$ALL" ] || return 0
  : > "$WORK/reg-cands.txt"
  while read -r r; do [ -n "$r" ] || continue
    python3 "$HOME/tools/regulator/main.py" -t "$r" -f "$ALL" -o "$WORK/reg-$r.txt" </dev/null 2>>"$LOG" || true
    cat "$WORK/reg-$r.txt" 2>/dev/null >> "$WORK/reg-cands.txt"
  done <<< "$ROOTS"
  sort -u "$WORK/reg-cands.txt" -o "$WORK/reg-cands.txt" 2>/dev/null || true
  [ -s "$WORK/reg-cands.txt" ] || return 0
  puredns resolve "$WORK/reg-cands.txt" -r "$HOME/resolvers.txt" \
    --resolvers-trusted "$HOME/resolvers-trusted.txt" -q </dev/null 2>>"$LOG" \
    | inscope | sort -u | anew "$ALL" >/dev/null
}
phase_c2a(){ # PASSIVE ASN→CIDR→PTR (asnmap by DOMAIN per root; metabigor by ORG only if DD_ORG set)
  : > "$WORK/cidrs.txt"
  while read -r r; do [ -n "$r" ] && asnmap -silent -d "$r" </dev/null 2>>"$LOG"; done <<< "$ROOTS" \
    | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]+' >> "$WORK/cidrs.txt" || true
  if [ -n "${DD_ORG:-}" ]; then
    metabigor net --org "$DD_ORG" </dev/null 2>>"$LOG" \
      | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]+' >> "$WORK/cidrs.txt" || true
  fi
  sort -u "$WORK/cidrs.txt" -o "$WORK/cidrs.txt" 2>/dev/null || true
  if [ -s "$WORK/cidrs.txt" ]; then
    mapcidr -silent -cidr "$(paste -sd, - < "$WORK/cidrs.txt")" </dev/null 2>>"$LOG" \
      | dnsx -ptr -resp-only -silent </dev/null 2>>"$LOG" | inscope | sort -u | anew "$ALL" >/dev/null
  fi
}
phase_subfinder(){ # independent passive across ALL providers (keys in ~/.config/subfinder/provider-config.yaml), recursive
  echo "$ROOTS" | subfinder -silent -all -recursive -timeout 30 </dev/null 2>>"$LOG" \
    | inscope | sort -u | anew "$ALL" >/dev/null
}
phase_wayback(){ # host-mine historical URLs (gau + waybackurls), keyless
  echo "$ROOTS" | gau --threads 5 --subs </dev/null 2>>"$LOG" \
    | grep -oiE "https?://[a-z0-9._-]+" | sed -E 's#https?://##' | cut -d/ -f1 | cut -d: -f1 \
    | inscope | sort -u | anew "$ALL" >/dev/null
  while read -r r; do [ -n "$r" ] && echo "$r" | waybackurls </dev/null 2>>"$LOG"; done <<< "$ROOTS" \
    | grep -oiE "https?://[a-z0-9._-]+" | sed -E 's#https?://##' | cut -d/ -f1 | cut -d: -f1 \
    | inscope | sort -u | anew "$ALL" >/dev/null
}
run "Phase C1: crt.sh CT pull"          phase_crt
run "Phase C4: subfinder (-all -recursive)" phase_subfinder
run "Phase C5: wayback/gau host-mine"   phase_wayback
run "Phase C3: regulator permutation"   phase_regulator
run "Phase C2a: passive ASN/PTR"        phase_c2a
# C2b (active raw-IP cert-grab) — GATED: only if scope covers IPs/ASN
if [ "$SCOPE_COVERS_IPS" = "yes" ]; then
  phase_c2b(){ [ -s "$WORK/cidrs.txt" ] && mapcidr -silent -cidr "$(paste -sd, - < "$WORK/cidrs.txt")" </dev/null 2>>"$LOG" \
      | cero -d -p 443,8443,993,995,465,636 </dev/null 2>>"$LOG" | inscope | sort -u | anew "$ALL" >/dev/null; }
  run "Phase C2b: ACTIVE raw-IP cert-grab (scope covers IPs)" phase_c2b
else
  progress "   Phase C2b SKIPPED (domain-wildcard scope; SCOPE_COVERS_IPS!=yes)"
fi
progress "   subs after edge layer: $(wc -l < "$ALL")"

# ---------------------------------------------------------------------------
# PHASE D — resolve + wildcard guard
# ---------------------------------------------------------------------------
phase_resolve(){
  sort -u "$ALL" -o "$ALL"
  dnsx -l "$ALL" -silent -a -resp-only </dev/null 2>>"$LOG" | sort -u > "$WORK/resolved-ips.txt" || true
  dnsx -l "$ALL" -silent </dev/null 2>>"$LOG" | sort -u > "$WORK/resolved-hosts.txt" || true
}
run "Phase D: resolve (dnsx)" phase_resolve
# wildcard warning
if dig +short "zzunlikely$$.$(head -1 "$WORK/roots.txt")" | grep -q .; then
  progress "   [!] WILDCARD DNS detected on a root — brute/perm results may be noisy"
fi
progress "   resolved hosts: $(wc -l < "$WORK/resolved-hosts.txt" 2>/dev/null || echo 0)"

# ---------------------------------------------------------------------------
# PHASE D+ — PORT SCAN (naabu) → probe EVERY open port (httpx)  ★ user-requested
# ---------------------------------------------------------------------------
phase_portscan(){
  [ -s "$WORK/resolved-hosts.txt" ] || return 0
  # connect scan (non-root), exclude CDN (only 80/443 on CDN IPs), rate-capped
  naabu -l "$WORK/resolved-hosts.txt" -p "$WEB_PORTS" -exclude-cdn -s c \
        -rate "$RATE" -c 50 -silent -o "$WORK/openports.txt" </dev/null >/dev/null 2>>"$LOG" || true
}
phase_probe(){
  # probe ALL open host:port for live web apps (catches apps on 8080/8443/etc.)
  httpx -l "$WORK/openports.txt" -silent -sc -title -td -server -cdn -follow-redirects \
        -timeout 10 -threads 100 -o "$RES/live.txt" </dev/null 2>>"$LOG" || true
}
run "Phase D+: port scan (naabu, web ports, exclude-cdn)" phase_portscan
progress "   open host:port found: $(wc -l < "$WORK/openports.txt" 2>/dev/null || echo 0)"
run "Phase D+: probe all open ports (httpx)" phase_probe
progress "   LIVE web apps (raw, incl. non-standard ports): $(wc -l < "$RES/live.txt" 2>/dev/null || echo 0)"

# --- WILDCARD CATCH-ALL DEDUP: split real apps from wildcard/CDN catch-all noise ---
# Hosts sharing an identical response signature (status+title+tech+server+cdn) in a large
# cluster (>= WC_THRESH) are a wildcard catch-all (e.g. *.wildcard.tld -> Cloudflare [403]).
# Without this, brute on a wildcard root reports hundreds of fake "live" hosts.
WC_THRESH="${WC_THRESH:-15}"
wildcard_dedup(){ local live="$1" real="$2" wc="$3"
  [ -s "$live" ] || { : > "$real"; : > "$wc"; return; }
  sed -r 's/\x1b\[[0-9;]*m//g' "$live" > "$live.clean"
  awk '{ $1=""; print }' "$live.clean" | sort | uniq -c | sort -rn > "$WORK/live-signatures.txt"
  awk -v t="$WC_THRESH" -v R="$real" -v Wc="$wc" '
    { L[NR]=$0; $1=""; S[NR]=$0; c[$0]++ }
    END { for(i=1;i<=NR;i++){ s=S[i];
      g=(s ~ /\[40[0-9][],0-9 ]*\] \[cloudflare\]/ || s ~ /\[400[],0-9 ]*\] \[awselb/ || s ~ /plain HTTP request/);
      if(c[s]>=t || g) print L[i] > Wc; else print L[i] > R } }' "$live.clean"
}
wildcard_dedup "$RES/live.txt" "$RES/live-real.txt" "$RES/live-wildcard.txt"
progress "   live split → REAL: $(wc -l < "$RES/live-real.txt" 2>/dev/null||echo 0) | wildcard catch-all: $(wc -l < "$RES/live-wildcard.txt" 2>/dev/null||echo 0) (thresh=$WC_THRESH)"
progress "   top catch-all signatures: $(head -3 "$WORK/live-signatures.txt" 2>/dev/null | sed 's/^ *//' | tr '\n' '|')"

# ---------------------------------------------------------------------------
# PHASE F — visual recon (gowitness): screenshot every live host
# ---------------------------------------------------------------------------
phase_shots(){
  # screenshot only the REAL hosts (skip the wildcard catch-all duplicates → saves time)
  [ -s "$RES/live-real.txt" ] || return 0
  awk '{print $1}' "$RES/live-real.txt" | sort -u > "$WORK/live-urls.txt"
  # Per-run DB. It used to default to ~/gowitness.sqlite3, a single file in $HOME shared by every
  # run, which grew to 918MB — the largest single file on the box — and could not be attributed
  # to or pruned with any one run.
  gowitness scan file -f "$WORK/live-urls.txt" --screenshot-path "$SHOTS" \
    --write-db --write-db-uri "sqlite://$BASE/gowitness.sqlite3" \
    --chrome-path "$CHROME" -t 10 </dev/null 2>>"$LOG" || true
}
# Visual recon contributes ZERO subdomains and is the most expensive phase on a small box: on one
# real run it hit its 3600s hard cap (`CAP: Phase F: gowitness screenshots`) for 958 screenshots,
# an hour of a 2-vCPU box that enumeration needed. Screenshots are for triaging what was found,
# not for finding it, so an enumeration run skips the phase by default and a triage run asks.
DD_SHOTS="${DD_SHOTS:-0}"
if [ "$DD_SHOTS" = "1" ]; then
  run "Phase F: gowitness screenshots" phase_shots
  progress "   screenshots: $(find "$SHOTS" -name '*.jpeg' 2>/dev/null | wc -l)"
else
  progress ">> Phase F SKIPPED (DD_SHOTS!=1) — visual recon finds no subdomains; set DD_SHOTS=1 to triage visually"
fi

# ---------------------------------------------------------------------------
# CONSOLIDATION
# ---------------------------------------------------------------------------
sort -u "$ALL" -o "$RES/subdomains.txt"
# buckets are built from the REAL hosts (wildcard catch-alls excluded)
[ -f "$RES/live-real.txt" ] && awk '{print $1}' "$RES/live-real.txt" | sort -u > "$RES/live-hosts.txt"
grep -iE "dev|staging|stg|test|qa|uat|preprod|preview" "$RES/live-real.txt" 2>/dev/null > "$RES/dev-hosts.txt" || true
grep -iE "admin|internal|console|dashboard|manage|portal|vpn" "$RES/live-real.txt" 2>/dev/null > "$RES/admin-hosts.txt" || true
grep -iE "api|graphql|rest|gateway|gql" "$RES/live-real.txt" 2>/dev/null > "$RES/api-hosts.txt" || true

# result bundle for easy sync
tar -czf "$HOME/dd-$RUN-results.tgz" -C "$BASE" final screenshots STATUS run.log 2>/dev/null || true
echo "COMPLETE $(date)" > "$RES/.DONE"
command -v wd_summary >/dev/null 2>&1 && wd_summary | tee -a "$LOG"   # which steps stalled/capped, if any
progress "=== deep-discovery COMPLETE | subs=$(wc -l < "$RES/subdomains.txt") live=$(wc -l < "$RES/live-hosts.txt" 2>/dev/null || echo 0) shots=$(find "$SHOTS" -name '*.jpeg'|wc -l) ==="
progress "    bundle: $HOME/dd-$RUN-results.tgz"

# ---------------------------------------------------------------------------
# AUTO-SHUTDOWN (process-aware, post-completion grace = sync window, NOT a cap)
# ---------------------------------------------------------------------------
if [ "$AUTO_SHUTDOWN" = "1" ]; then
  progress "    AUTO_SHUTDOWN on — sync window ${SHUTDOWN_GRACE}s then power off (results safe on EBS)."
  sleep "$SHUTDOWN_GRACE"
  progress "    grace elapsed → sudo shutdown -h now"
  sudo shutdown -h now
else
  progress "    AUTO_SHUTDOWN off — box stays up; orchestrator will sync + shut down."
fi
