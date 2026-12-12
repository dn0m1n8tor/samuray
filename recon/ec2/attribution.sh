#!/usr/bin/env bash
# ============================================================================
# attribution.sh — PHASE A: root-set expansion + OWNERSHIP VERIFICATION (GENERIC)
#
# The missing front-stage for open-scope / conglomerate targets: given a few seed
# apexes, DISCOVER every other apex the org owns, VERIFY ownership, subtract the
# carve-outs, and emit a clean roots file that deep-discovery.sh then enumerates.
#
# This packages the SKILL.md "Phase A" prose (reverse-WHOIS, SEC EDGAR Exhibit-21,
# tracker-ID, dnstwist, SPF chains, Azure-tenant, crt.sh org-SQL, favicon/org via
# uncover) into ONE resilient, watchdog-supervised, keyless-first step — and adds
# the ownership-verification gate the docs call for but nothing enforced.
#
#   Usage:  ./attribution.sh <seed-roots-file> [out-name]
#             seed-roots-file : one KNOWN-GOOD apex per line (your confirmed roots)
#
#   Env knobs (all optional — no target hardcoded):
#     DD_ORG="Example Corp, Inc"  legal org string for reverse-WHOIS / crt.sh org-SQL / cert-org verify
#     SEC_CIK=0000732717           SEC EDGAR CIK (10 digits) → Exhibit-21 subsidiaries (most reliable)
#     SEC_QUERY="Example Corp"         company name to resolve a CIK if SEC_CIK unset (best-effort)
#     DD_EXCLUDE_RE='directv|levelblue|alienvault|aveng|xandr|appnexus|warnermedia|hbo|sky\.com\.mx|suppliergateway'
#                                  regex of carve-out apexes/brands → tagged EXCLUDED, never enumerated
#     DD_TLDS="com net org io co us"   TLDs to try when expanding a brand token → apex (default below)
#     DD_SEED_URL=https://www.<root>   page scraped for tracker IDs (default: https://<first root>)
#     SEC_UA="name contact:email"      User-Agent for SEC (they REQUIRE a declared UA)
#     AUTO_SHUTDOWN=1  SHUTDOWN_GRACE=1200   power off box after completion (default off)
#
#   Outputs (~/recon/attrib-<RUN>/final):
#     verified-roots.txt    seed roots + apexes with a STRONG ownership signal → feed deep-discovery.sh
#     likely-roots.txt      resolve + ownership-linked source but weaker proof → human approves → promote
#     unverified-apexes.txt resolves but no ownership signal → human review before ANY traffic
#     excluded-apexes.txt   matched DD_EXCLUDE_RE (carve-outs) → do NOT test
#     attribution-evidence.csv   apex,source(s),resolves,ns_estate_match,cert_org,verdict
# ============================================================================
set -uo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
source "$HOME/.recon_keys" 2>/dev/null || true

ROOTS_FILE="${1:?usage: ./attribution.sh <seed-roots-file> [out-name]}"
SEEDS="$(grep -vE '^\s*$|^#' "$ROOTS_FILE" | sed 's/^\*\.//; s/[[:space:]]//g' | tr 'A-Z' 'a-z' | sort -u)"
[ -n "$SEEDS" ] || { echo "no seed roots in $ROOTS_FILE"; exit 1; }
FIRST="$(echo "$SEEDS" | head -1)"

RUN="${2:-${RUN:-$(echo "$FIRST" | sed 's/\..*//')}}"
BASE="$HOME/recon/attrib-$RUN"; W="$BASE/work"; RES="$BASE/final"
mkdir -p "$W" "$RES"; STATUS="$BASE/STATUS"; LOG="$BASE/run.log"; : > "$STATUS"; : > "$LOG"

DD_ORG="${DD_ORG:-}"
SEC_CIK="${SEC_CIK:-}"
SEC_QUERY="${SEC_QUERY:-$DD_ORG}"
DD_EXCLUDE_RE="${DD_EXCLUDE_RE:-__no_exclusions__}"
DD_TLDS="${DD_TLDS:-com net org io co us info biz app dev cloud}"
DD_SEED_URL="${DD_SEED_URL:-https://$FIRST}"
SEC_UA="${SEC_UA:-asset-recon research contact:security@example.com}"
AUTO_SHUTDOWN="${AUTO_SHUTDOWN:-0}"; SHUTDOWN_GRACE="${SHUTDOWN_GRACE:-1200}"
RESV="$HOME/resolvers.txt"; RESVT="$HOME/resolvers-trusted.txt"

SUFFIX_RE="$(echo "$SEEDS" | sed 's/\./\\./g' | paste -sd'|' -)"
# registrable apex (crude last-2-labels; ccTLD SLDs like co.uk imperfect — verification gate catches it)
reg_apex(){ awk -F. '{ if (NF>=2) print tolower($(NF-1)"."$NF); else print tolower($0) }'; }
is_seed_apex(){ grep -qiE "^($SUFFIX_RE)$"; }

ts(){ date '+%H:%M:%S'; }
# console copy goes to STDERR so a phase's captured STDOUT stays pure candidate-domains
progress(){ echo "[$(ts)] $*" | tee -a "$STATUS" "$LOG" >/dev/null; echo "[$(ts)] $*" >&2; }

# --- WATCHDOG (same harness as deep-discovery.sh; degrades gracefully if absent) --------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; WD_LOGDIR="$BASE/_watchdog"
source "$SCRIPT_DIR/watchdog.sh" 2>/dev/null || progress "   [watchdog] watchdog.sh not beside script — running WITHOUT per-step supervision"
capkey_for(){ local n; n="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  case "$n" in
    *dnstwist*|*brute*) echo bruteforce;; *crt*|*cert*|*tlsx*|*sec*|*edgar*) echo tlsx;;
    *uncover*|*probe*|*http*) echo httpx;; *resolve*|*dnsx*|*verify*|*ns*) echo dnsx;;
    *) echo default;; esac; }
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

CAND="$W/candidate-apexes.txt"; : > "$CAND"           # every discovered apex (pre-verify)
SRC="$W/sources.csv"; : > "$SRC"                       # apex,source  (one line per attribution)
add_cands(){ local src="$1"; while read -r d; do [ -n "$d" ] || continue;
  d="$(echo "$d" | sed 's/^\*\.//; s#^https\?://##; s#[/:].*##; s/[[:space:]]//g' | tr 'A-Z' 'a-z')";
  # keep only real domain-looking tokens (drops IPs, junk, host:port leftovers)
  echo "$d" | grep -qE '^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$' || continue;
  echo "$d" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$' && continue;
  echo "$d" | reg_apex >> "$CAND"; echo "$d,$src" >> "$SRC"; done; }

# export globals so child shells spawned per phase (bash -c "$(declare -f fn); fn") inherit them
export SEEDS SUFFIX_RE DD_ORG DD_TLDS SEC_CIK SEC_QUERY SEC_UA DD_SEED_URL DD_EXCLUDE_RE \
       W RES LOG STATUS FIRST RESV RESVT

# runphase — run ONE discovery function exactly once (hang-capped by `timeout`), capturing its
# STDOUT domains → add_cands. Replaces the old run()+direct-call pattern that executed each phase
# TWICE (wasting time + API credits). progress() goes to stderr so stdout stays pure.
runphase(){ # runphase <name> <src> <timeout-s> <mainfn> [extra fns to declare...]
  local name="$1" src="$2" to="$3" main="$4"; shift 4
  progress ">> $name"
  timeout "$to" bash -c "$(declare -f "$main" "$@" progress ts); $main" 2>>"$LOG" | add_cands "$src"
  progress "   ok: $name"
}

progress "=== attribution START | run=$RUN | seeds=$(echo "$SEEDS"|wc -w) | org='${DD_ORG:-<unset>}' | cik='${SEC_CIK:-<unset>}' ==="
echo "$SEEDS" > "$W/seeds.txt"

# ---------------------------------------------------------------------------
# A1 — Reverse-WHOIS (org → domains). amass optional; metabigor keyless fallback.
# ---------------------------------------------------------------------------
a1_whois(){
  if command -v amass >/dev/null 2>&1; then
    for r in $SEEDS; do amass intel -d "$r" -whois </dev/null 2>>"$LOG"; done
    [ -n "$DD_ORG" ] && amass intel -org "$DD_ORG" </dev/null 2>>"$LOG" | awk '{print $NF}'
  else progress "      [a1] amass absent — relying on crt.sh org-SQL (A6) + metabigor (A7) for org pivots"; fi
  [ -n "$DD_ORG" ] || return 0
  local orgq; orgq="$(echo "$DD_ORG" | sed 's/ /+/g')"
  # Whoxy structured reverse-WHOIS (PAID, cheap) if present
  if [ -n "${WHOXY_API_KEY:-}" ]; then
    curl -s "https://api.whoxy.com/?key=$WHOXY_API_KEY&reverse=whois&company=$orgq" </dev/null 2>>"$LOG" \
      | jq -r '.search_result[].domain_name // empty' 2>/dev/null
  # WhoisXML API reverse-WHOIS (FREE tier 500/mo) — best free Whoxy alternative
  elif [ -n "${WHOISXMLAPI_KEY:-}" ]; then
    curl -s "https://reverse-whois.whoisxmlapi.com/api/v2" -H "Content-Type: application/json" \
      -d "{\"apiKey\":\"$WHOISXMLAPI_KEY\",\"searchType\":\"current\",\"mode\":\"purchase\",\"basicSearchTerms\":{\"include\":[\"$DD_ORG\"]}}" </dev/null 2>>"$LOG" \
      | jq -r '.domainsList[]? // empty' 2>/dev/null
  # WhoisFreaks reverse-WHOIS (FREE tier w/ key) — second free alternative
  elif [ -n "${WHOISFREAKS_KEY:-}" ]; then
    curl -s "https://api.whoisfreaks.com/v1.0/whois?whois=reverse&mode=mini&company=$(echo "$DD_ORG"|sed 's/ /%20/g')&apiKey=$WHOISFREAKS_KEY" </dev/null 2>>"$LOG" \
      | jq -r '(.whois_domains_historical // .domainsList // [])[] | (.domain_name // .) // empty' 2>/dev/null
  else
    progress "      [a1] no reverse-WHOIS key (WHOXY/WHOISXMLAPI/WHOISFREAKS) — using amass + crt.sh org-SQL (A7) only"
  fi
}
runphase "A1: reverse-WHOIS (amass/whoxy)" reverse-whois 300 a1_whois

# ---------------------------------------------------------------------------
# A2 — SEC EDGAR 10-K Exhibit-21 subsidiaries → brand tokens → candidate apexes
#      (keyless, authoritative for a US public company). Needs SEC_CIK or SEC_QUERY.
# ---------------------------------------------------------------------------
resolve_cik(){ # best-effort name→CIK via EDGAR's ticker map
  [ -n "$SEC_CIK" ] && { echo "$SEC_CIK"; return; }
  [ -n "$SEC_QUERY" ] || return 0
  curl -s -A "$SEC_UA" "https://www.sec.gov/files/company_tickers.json" </dev/null 2>>"$LOG" \
   | python3 -c "
import sys,json,re
q=re.sub(r'[^a-z0-9]','',('$SEC_QUERY').lower())
try: d=json.load(sys.stdin)
except: sys.exit()
for v in d.values():
    t=re.sub(r'[^a-z0-9]','',v.get('title','').lower())
    if q and (q in t or t in q):
        print(str(v['cik_str']).zfill(10)); break
" 2>>"$LOG"
}
a2_edgar(){
  local cik; cik="$(resolve_cik)"; [ -n "$cik" ] || { progress "      [a2] no CIK (set SEC_CIK) — skipping EDGAR"; return 0; }
  progress "      [a2] EDGAR CIK=$cik"
  # newest 10-K accession + directory
  local acc; acc="$(curl -s -A "$SEC_UA" "https://data.sec.gov/submissions/CIK$cik.json" </dev/null 2>>"$LOG" \
    | python3 -c "
import sys,json
d=json.load(sys.stdin); f=d['filings']['recent']
for i,form in enumerate(f['form']):
    if form=='10-K': print(f['accessionNumber'][i].replace('-','')); break
" 2>>"$LOG")"
  [ -n "$acc" ] || { progress "      [a2] no 10-K found"; return 0; }
  local dir="https://www.sec.gov/Archives/edgar/data/${cik#0}/$acc"
  local ex21; ex21="$(curl -s -A "$SEC_UA" "$dir/" </dev/null 2>>"$LOG" | grep -oiE 'href="[^"]*ex[-_]?21[^"]*\.htm"' | head -1 | sed 's/.*href="//; s/".*//')"
  [ -n "$ex21" ] || { progress "      [a2] no Exhibit-21 doc in $acc"; return 0; }
  [ "${ex21#/}" = "$ex21" ] && ex21="$dir/$ex21" || ex21="https://www.sec.gov$ex21"
  # extract subsidiary legal names + 'conducts business under' brand tokens
  curl -s -A "$SEC_UA" "$ex21" </dev/null 2>>"$LOG" | python3 -c "
import sys,re,html
t=sys.stdin.read()
t=re.sub(r'(?is)<(script|style).*?</\1>','',t); t=re.sub(r'(?s)<[^>]+>',' ',t); t=html.unescape(t)
t=re.sub(r'\s+',' ',t)
# split on separators, strip corporate boilerplate, keep brandable tokens
stop=set('inc llc corp corporation company co ltd lp the and of services holdings same wholesale telephone communications digitales de sa cv teleholdings enterprises'.split())
for chunk in re.split(r'[;,/]| - ', t):
    w=[x for x in re.findall(r\"[A-Za-z0-9&']+\", chunk) if x.lower() not in stop]
    if not (1<=len(w)<=4): continue
    tok=''.join(w).lower().replace('&','').replace(\"'\",'')
    if 3<=len(tok)<=25 and not tok.isdigit(): print(tok)
" 2>>"$LOG" | sort -u > "$W/edgar-brand-tokens.txt"
  progress "      [a2] brand tokens: $(wc -l < "$W/edgar-brand-tokens.txt" 2>/dev/null||echo 0) (saved edgar-brand-tokens.txt)"
  cp "$W/edgar-brand-tokens.txt" "$RES/edgar-brand-tokens.txt" 2>/dev/null || true
  # brand token → candidate apex over DD_TLDS (weak source; verification gate filters)
  while read -r tok; do for tld in $DD_TLDS; do echo "$tok.$tld"; done; done < "$W/edgar-brand-tokens.txt"
}
runphase "A2: SEC EDGAR Exhibit-21 subsidiaries" edgar-brand 180 a2_edgar resolve_cik

# ---------------------------------------------------------------------------
# A3 — tracker-ID scrape (record GA/GTM/AdSense IDs; pivot is web-only → logged)
# ---------------------------------------------------------------------------
a3_tracker(){
  curl -s -L --max-time 20 "$DD_SEED_URL" </dev/null 2>>"$LOG" \
    | grep -oE 'UA-[0-9]+-[0-9]+|G-[A-Z0-9]{6,}|GTM-[A-Z0-9]{4,}|ca-pub-[0-9]{10,}' | sort -u > "$RES/tracker-ids.txt" || true
  progress "      [a3] tracker IDs: $(wc -l < "$RES/tracker-ids.txt" 2>/dev/null||echo 0) → pivot manually via builtwith/spyonweb/dnslytics (web-only)"
}
progress ">> A3: tracker-ID scrape"; a3_tracker || true; progress "   ok: A3: tracker-ID scrape"

# ---------------------------------------------------------------------------
# A4 — dnstwist: registered typo/permutation apexes the org defensively owns
# ---------------------------------------------------------------------------
a4_dnstwist(){ command -v dnstwist >/dev/null 2>&1 || { progress "      [a4] dnstwist absent — skip"; return 0; }
  for r in $SEEDS; do dnstwist --registered --format json "$r" </dev/null 2>>"$LOG" \
    | jq -r '.[].domain // empty' 2>/dev/null; done; }
runphase "A4: dnstwist registered permutations" dnstwist 600 a4_dnstwist

# ---------------------------------------------------------------------------
# A5 — SPF/DMARC include-chain walk → owned sending apexes
# ---------------------------------------------------------------------------
a5_spf(){
  walk_spf(){ local d="$1" depth="${2:-0}"; [ "$depth" -gt 4 ] && return
    dig +short TXT "$d" 2>/dev/null | tr ' ' '\n' \
      | grep -E 'include:|a:|mx:|redirect=' | sed 's/include://; s/redirect=//; s/a://; s/mx://' \
      | while read -r m; do [ -n "$m" ] || continue; echo "$m"; case "$m" in *.*[a-z]) walk_spf "$m" $((depth+1));; esac; done; }
  for r in $SEEDS; do walk_spf "$r"; dig +short TXT "_dmarc.$r" 2>/dev/null | grep -oE 'rua=mailto:[^ ;]+' | sed 's/.*@//'; done
}
runphase "A5: SPF/DMARC include-chain walk" spf-dmarc 180 a5_spf

# ---------------------------------------------------------------------------
# A6 — Azure/Entra tenant → federated domains (keyless GetFederationInformation)
# ---------------------------------------------------------------------------
a6_tenant(){
  for r in $SEEDS; do
    curl -s --max-time 20 "https://login.microsoftonline.com/getuserrealm.srf?login=user@$r&xml=1" </dev/null 2>>"$LOG" \
      | grep -oiE '<DomainName>[^<]+</DomainName>|NameSpaceType="[^"]+"' | sed -E 's/<[^>]+>//g; s/NameSpaceType=//; s/"//g'
    # federated domain list via autodiscover SOAP (returns sibling verified domains for the tenant)
    curl -s --max-time 25 -X POST "https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc" \
      -H 'Content-Type: text/xml; charset=utf-8' \
      -H 'SOAPAction: "http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation"' \
      --data "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:a=\"http://www.w3.org/2005/08/addressing\" xmlns:wsa=\"http://www.w3.org/2005/08/addressing\"><soap:Header><a:Action soap:mustUnderstand=\"1\">http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation</a:Action><a:To soap:mustUnderstand=\"1\">https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc</a:To><a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo></soap:Header><soap:Body><GetFederationInformationRequestMessage xmlns=\"http://schemas.microsoft.com/exchange/2010/Autodiscover\"><Request><Domain>$r</Domain></Request></GetFederationInformationRequestMessage></soap:Body></soap:Envelope>" \
      </dev/null 2>>"$LOG" | grep -oiE '<Domain>[^<]+</Domain>' | sed -E 's/<[^>]+>//g'
  done
}
runphase "A6: Azure/Entra tenant federated domains" azure-tenant 180 a6_tenant

# ---------------------------------------------------------------------------
# A7 — crt.sh ORG-SQL cert pivot (certs by Organization → apexes with NO domain string)
# ---------------------------------------------------------------------------
a7_crtorg(){ [ -n "$DD_ORG" ] || { progress "      [a7] DD_ORG unset — skip crt.sh org pivot"; return 0; }
  PGPASSWORD="" psql -h crt.sh -p 5432 -U guest certwatch -tAc \
   "SELECT DISTINCT ci.NAME_VALUE FROM certificate_and_identities ci WHERE ci.CERTIFICATE_ID IN (SELECT CERTIFICATE_ID FROM certificate_and_identities WHERE NAME_TYPE='organizationName' AND NAME_VALUE ILIKE '%${DD_ORG}%') LIMIT 8000;" </dev/null 2>>"$LOG" \
   | sed 's/^\*\.//' | tr 'A-Z' 'a-z' | grep -E '\.[a-z]{2,}$'; }
runphase "A7: crt.sh org-SQL cert pivot" crtsh-org 180 a7_crtorg

# ---------------------------------------------------------------------------
# A8 — uncover favicon-hash + ssl-org pivots (Shodan/ZoomEye/etc. — key-gated)
# ---------------------------------------------------------------------------
a8_uncover(){ command -v uncover >/dev/null 2>&1 || { progress "      [a8] uncover absent — skip"; return 0; }
  [ -n "${SHODAN_API_KEY:-}${ZOOMEYE_API_KEY:-}${FOFA_KEY:-}" ] || { progress "      [a8] no scan-engine key — skip favicon/org pivot"; return 0; }
  # favicon hash of the seed site → same-favicon hosts (origin + shadow)
  if python3 -c "import mmh3" 2>/dev/null; then
    local fh; fh="$(curl -s --max-time 20 "https://$FIRST/favicon.ico" </dev/null 2>>"$LOG" | python3 -c "
import sys,base64,mmh3
d=sys.stdin.buffer.read()
if d: print(mmh3.hash(base64.encodebytes(d)))
" 2>>"$LOG")"
    [ -n "$fh" ] && uncover -q "http.favicon.hash:$fh" -silent </dev/null 2>>"$LOG"
  fi
  [ -n "$DD_ORG" ] && uncover -q "ssl.cert.subject.CN:\"$DD_ORG\"" -silent </dev/null 2>>"$LOG"
  [ -n "$DD_ORG" ] && uncover -q "org:\"$DD_ORG\"" -silent </dev/null 2>>"$LOG"
}
progress ">> A8: uncover favicon + ssl-org pivot"
timeout 300 bash -c "$(declare -f a8_uncover progress ts); a8_uncover" 2>>"$LOG" \
  | grep -oiE '[a-z0-9._-]+\.[a-z]{2,}' | add_cands "uncover-favicon-org"
progress "   ok: A8: uncover favicon + ssl-org pivot"

# ===========================================================================
# VERIFY — dedup candidates to NEW apexes, then classify by ownership signal
# ===========================================================================
sort -u "$CAND" | grep -E '^[a-z0-9.-]+\.[a-z]{2,}$' > "$W/cand-apexes.txt"
# drop apexes already == a seed apex (those are ours by definition; subdomains handled by deep-discovery)
grep -vixE "($SUFFIX_RE)" "$W/cand-apexes.txt" | sort -u > "$W/new-apexes.txt" || true
progress "   candidate NEW apexes (pre-verify): $(wc -l < "$W/new-apexes.txt")"

# known-good nameserver ESTATE from the seeds (registrable domain of each delegated NS)
: > "$W/known-ns.txt"
for r in $SEEDS; do dig +short NS "$r" 2>/dev/null | sed 's/\.$//' | reg_apex; done | sort -u > "$W/known-ns.txt"
progress "   seed NS estate: $(paste -sd, - < "$W/known-ns.txt" 2>/dev/null | cut -c1-80)"

ORG_TOK="$(echo "${DD_ORG:-}" | tr 'A-Z' 'a-z' | grep -oE '[a-z0-9&]+' | grep -vE '^(inc|llc|corp|co|the|and|of|services|ltd)$' | head -1)"
EV="$RES/attribution-evidence.csv"; echo "apex,sources,resolves,ns_match,cert_org,verdict" > "$EV"
: > "$RES/verified-roots.txt"; : > "$RES/likely-roots.txt"; : > "$RES/unverified-apexes.txt"; : > "$RES/excluded-apexes.txt"

verify_one(){
  local apex="$1" srcs res nsm certorg verdict
  # sources for this apex
  srcs="$(grep -iE "^$apex," "$SRC" 2>/dev/null | cut -d, -f2 | sort -u | paste -sd'|' - )"; srcs="${srcs:-unknown}"
  # exclusion first
  if echo "$apex" | grep -qiE "$DD_EXCLUDE_RE"; then
    echo "$apex" >> "$RES/excluded-apexes.txt"; echo "$apex,$srcs,-,-,-,EXCLUDED" >> "$EV"; return; fi
  # resolves?
  res="no"; dig +short "$apex" 2>/dev/null | grep -qE '.' && res="yes"
  if [ "$res" = "no" ]; then echo "$apex,$srcs,no,-,-,DEAD" >> "$EV"; return; fi
  # NS estate match vs seeds
  nsm="no"; if dig +short NS "$apex" 2>/dev/null | sed 's/\.$//' | reg_apex | sort -u \
       | grep -Fxf "$W/known-ns.txt" -q; then nsm="yes"; fi
  # TLS cert Organization
  certorg="$(echo "$apex:443" | tlsx -silent -json -so 2>>"$LOG" | jq -r '.subject_org[]? // empty' 2>/dev/null | head -1)"
  certorg="${certorg:-}"
  local certmatch="no"
  if [ -n "$ORG_TOK" ] && echo "$certorg" | tr 'A-Z' 'a-z' | grep -q "$ORG_TOK"; then certmatch="yes"; fi
  # STRONG = authoritative ownership evidence on its own: reverse-WHOIS registrant, cert Organization,
  # or a verified Entra-tenant federated domain. dnstwist/edgar-brand/spf/uncover are weak GUESSES —
  # they must be corroborated by cert-org or NS, else a typo-squat on shared cloud slips through.
  local strong="no"; echo "$srcs" | grep -qiE 'reverse-whois|crtsh-org|azure-tenant' && strong="yes"
  # verdict: cert-org match OR authoritative source => VERIFIED; shared-cloud NS-only => LIKELY; else UNVERIFIED
  if [ "$certmatch" = "yes" ] || [ "$strong" = "yes" ]; then verdict="VERIFIED"
  elif [ "$nsm" = "yes" ]; then verdict="LIKELY"
  else verdict="UNVERIFIED"; fi
  case "$verdict" in
    VERIFIED)   echo "$apex" >> "$RES/verified-roots.txt" ;;
    LIKELY)     echo "$apex" >> "$RES/likely-roots.txt" ;;
    UNVERIFIED) echo "$apex" >> "$RES/unverified-apexes.txt" ;;
  esac
  echo "$apex,$srcs,$res,$nsm,\"${certorg//\"/}\",$verdict" >> "$EV"
}
verify_all(){ while read -r a; do [ -n "$a" ] && verify_one "$a"; done < "$W/new-apexes.txt"; }
run "VERIFY: ownership-classify new apexes" bash -c "$(declare -f verify_all verify_one reg_apex); SEEDS='$SEEDS' SRC='$SRC' EV='$EV' W='$W' RES='$RES' LOG='$LOG' DD_EXCLUDE_RE='$DD_EXCLUDE_RE' ORG_TOK='$ORG_TOK' verify_all" 2>/dev/null || verify_all

# seeds are verified-by-definition — prepend them so verified-roots.txt is a complete feed for deep-discovery.sh
{ echo "$SEEDS"; cat "$RES/verified-roots.txt" 2>/dev/null; } | sort -u > "$W/vr.tmp" && mv "$W/vr.tmp" "$RES/verified-roots.txt"

# ---------------------------------------------------------------------------
# SUMMARY
# ---------------------------------------------------------------------------
echo "COMPLETE $(date)" > "$RES/.DONE"
command -v wd_summary >/dev/null 2>&1 && wd_summary | tee -a "$LOG"
progress "=== attribution COMPLETE ==="
progress "   verified-roots  : $(wc -l < "$RES/verified-roots.txt" 2>/dev/null||echo 0)  (seeds + STRONG signal → feed deep-discovery.sh)"
progress "   likely-roots    : $(wc -l < "$RES/likely-roots.txt" 2>/dev/null||echo 0)  (approve → promote)"
progress "   unverified      : $(wc -l < "$RES/unverified-apexes.txt" 2>/dev/null||echo 0)  (human review before ANY traffic)"
progress "   excluded        : $(wc -l < "$RES/excluded-apexes.txt" 2>/dev/null||echo 0)  (carve-outs — do NOT test)"
progress "   evidence        : $EV"
progress "   NEXT: review likely/unverified, then:  ./deep-discovery.sh $RES/verified-roots.txt $RUN"

if [ "$AUTO_SHUTDOWN" = "1" ]; then
  progress "   AUTO_SHUTDOWN on — ${SHUTDOWN_GRACE}s sync window then power off."
  sleep "$SHUTDOWN_GRACE"; sudo shutdown -h now
fi
