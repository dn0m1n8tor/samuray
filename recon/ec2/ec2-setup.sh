#!/usr/bin/env bash
# ============================================================================
# deep-discovery :: EC2 provisioner  (Ubuntu 22.04/24.04, amd64)
# Idempotent. Re-runnable. One tool failing does NOT abort the rest.
# Usage:  chmod +x ec2-setup.sh && ./ec2-setup.sh
# After: scp your ~/.recon_keys to the box BEFORE running (or re-run after) to
#        auto-generate ~/.config/bbot/secrets.yml.
# ============================================================================
set -uo pipefail
LOG="$HOME/ec2-setup.log"; : > "$LOG"
ok(){   printf '\033[32m[OK]\033[0m   %s\n' "$*" | tee -a "$LOG"; }
warn(){ printf '\033[33m[WARN]\033[0m %s\n' "$*" | tee -a "$LOG"; }
step(){ printf '\n\033[36m===== %s =====\033[0m\n' "$*" | tee -a "$LOG"; }
have(){ command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
step "1/7  APT base packages"
sudo apt-get update -y >>"$LOG" 2>&1
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential git curl wget jq unzip make gcc \
  python3 python3-pip python3-venv pipx \
  libpcap-dev ldnsutils dnsutils cewl ruby \
  >>"$LOG" 2>&1 && ok "apt packages installed" || warn "some apt packages failed (see log)"
pipx ensurepath >>"$LOG" 2>&1 || true

# ---------------------------------------------------------------------------
step "2/7  Go (latest stable)"
if ! have go; then
  GO_VER="$(curl -s https://go.dev/VERSION?m=text | head -1)"
  [ -z "$GO_VER" ] && GO_VER="go1.23.4"
  wget -q "https://go.dev/dl/${GO_VER}.linux-amd64.tar.gz" -O /tmp/go.tgz \
    && sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz \
    && ok "installed ${GO_VER}" || warn "Go install failed"
fi
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
grep -q 'usr/local/go/bin' ~/.bashrc 2>/dev/null || \
  echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin' >> ~/.bashrc
have go && ok "go $(go version | awk '{print $3}')" || warn "go not on PATH"

# ---------------------------------------------------------------------------
step "3/7  Go-based tools"
goinstall(){ # goinstall <name> <module@ver>
  local n="$1" m="$2"
  if have "$n"; then ok "$n (present)"; return; fi
  GOFLAGS=-buildvcs=false go install -v "$m" >>"$LOG" 2>&1 && ok "$n" || warn "$n FAILED"
}
goinstall subfinder   github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
goinstall dnsx        github.com/projectdiscovery/dnsx/cmd/dnsx@latest
goinstall httpx       github.com/projectdiscovery/httpx/cmd/httpx@latest
goinstall tlsx        github.com/projectdiscovery/tlsx/cmd/tlsx@latest
goinstall asnmap      github.com/projectdiscovery/asnmap/cmd/asnmap@latest
goinstall mapcidr     github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
goinstall alterx      github.com/projectdiscovery/alterx/cmd/alterx@latest
goinstall naabu       github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
goinstall notify      github.com/projectdiscovery/notify/cmd/notify@latest
goinstall katana      github.com/projectdiscovery/katana/cmd/katana@latest
goinstall shuffledns  github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
goinstall puredns     github.com/d3mondev/puredns/v2@latest
goinstall ffuf        github.com/ffuf/ffuf/v2@latest
goinstall gau         github.com/lc/gau/v2/cmd/gau@latest
goinstall waybackurls github.com/tomnomnom/waybackurls@latest
goinstall subjs       github.com/lc/subjs@latest
goinstall anew        github.com/tomnomnom/anew@latest
goinstall unfurl      github.com/tomnomnom/unfurl@latest
goinstall qsreplace   github.com/tomnomnom/qsreplace@latest
goinstall gf          github.com/tomnomnom/gf@latest
goinstall cero        github.com/glebarez/cero@latest
goinstall csprecon    github.com/edoardottt/csprecon/cmd/csprecon@latest
goinstall jsluice     github.com/BishopFox/jsluice/cmd/jsluice@latest
goinstall getJS       github.com/003random/getJS/v2@latest
goinstall metabigor   github.com/j3ssie/metabigor@latest
goinstall gowitness   github.com/sensepost/gowitness@latest
goinstall uncover     github.com/projectdiscovery/uncover/cmd/uncover@latest          # C10/C12 favicon + cert-fp pivots
goinstall github-subdomains github.com/gwen001/github-subdomains@latest                # C9 standalone code-search hosts

# ---------------------------------------------------------------------------
step "3b/7  Google Chrome (for gowitness visual recon)"
if ! command -v google-chrome-stable >/dev/null 2>&1; then
  wget -q https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -O /tmp/chrome.deb \
    && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y /tmp/chrome.deb >>"$LOG" 2>&1 \
    && ok "google-chrome $(google-chrome-stable --version 2>/dev/null | awk '{print $3}')" || warn "chrome FAILED"
else ok "google-chrome (present)"; fi
# gowitness v3 note: screenshots save as .jpeg, REQUIRE --write-db to persist,
# use --chrome-path /usr/bin/google-chrome-stable

# ---------------------------------------------------------------------------
step "4/7  Build-from-source tools (massdns, zdns)"
if ! have massdns; then
  git clone --depth 1 https://github.com/blechschmidt/massdns /tmp/massdns >>"$LOG" 2>&1 \
    && make -C /tmp/massdns >>"$LOG" 2>&1 \
    && sudo cp /tmp/massdns/bin/massdns /usr/local/bin/ && ok "massdns" || warn "massdns FAILED"
else ok "massdns (present)"; fi
if ! have zdns; then
  git clone --depth 1 https://github.com/zmap/zdns /tmp/zdns >>"$LOG" 2>&1 \
    && (cd /tmp/zdns && go build -o zdns . >>"$LOG" 2>&1 || go build -o zdns ./cmd/zdns >>"$LOG" 2>&1) \
    && sudo cp /tmp/zdns/zdns /usr/local/bin/ && ok "zdns" || warn "zdns FAILED (optional)"
else ok "zdns (present)"; fi

# ---------------------------------------------------------------------------
step "5/7  Python / pipx tools"
pipxi(){ local n="$1"; pipx install "$n" >>"$LOG" 2>&1 && ok "$n" || (pipx upgrade "$n" >>"$LOG" 2>&1 && ok "$n (upgraded)" || warn "$n FAILED"); }
pipxi bbot
pipxi dnstwist
pipxi dnsrecon
# dnsvalidator is NOT on PyPI — it is a GitHub-only project, so `pip3 install dnsvalidator` could
# never succeed. It failed on every provision since this box was built, warned, and was never
# noticed, which is why the resolver list has never been re-validated. Install from the repo.
pip3 install --user --break-system-packages "git+https://github.com/vortexau/dnsvalidator" >>"$LOG" 2>&1 \
  && ok "dnsvalidator (from git)" || warn "dnsvalidator FAILED — resolver re-validation will be skipped"
pip3 install --user --break-system-packages mmh3 >>"$LOG" 2>&1 && ok "mmh3 (C10 favicon hash)" || warn "mmh3 FAILED"
pip3 install --user --break-system-packages certstream >>"$LOG" 2>&1 && ok "certstream (optional CT stream)" || warn "certstream FAILED"
# regulator (no pip package — clone)
if [ ! -d "$HOME/tools/regulator" ]; then
  mkdir -p "$HOME/tools"
  git clone --depth 1 https://github.com/cramppet/regulator "$HOME/tools/regulator" >>"$LOG" 2>&1 \
    && pip3 install --user --break-system-packages -r "$HOME/tools/regulator/requirements.txt" >>"$LOG" 2>&1 \
    && ok "regulator (~/tools/regulator/main.py)" || warn "regulator FAILED"
else ok "regulator (present)"; fi

# gf patterns
if [ ! -d "$HOME/.gf" ]; then
  git clone --depth 1 https://github.com/tomnomnom/gf /tmp/gf >>"$LOG" 2>&1
  git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns /tmp/gfp >>"$LOG" 2>&1
  mkdir -p "$HOME/.gf" && cp /tmp/gf/examples/*.json "$HOME/.gf/" 2>/dev/null; cp /tmp/gfp/*.json "$HOME/.gf/" 2>/dev/null
  ok "gf patterns -> ~/.gf"
fi

# ---------------------------------------------------------------------------
step "6/7  Wordlists + trusted resolvers"
mkdir -p "$HOME/wordlists" "$HOME/recon"
# Skip-if-present by default (wordlists are static and large), EXCEPT when DD_REFRESH=1.
#
# WHY THE EXCEPTION MATTERS
# This function is also how the box gets its DNS resolver list, and resolver lists go stale fast:
# public resolvers appear and disappear constantly. Because the only fetch was skip-if-present,
# ~/resolvers.txt was frozen at first provisioning and re-running this script could never update
# it — `(cached)` forever. A stale list fails in BOTH directions: dead resolvers time out, so real
# hosts are never seen, and hijacking/poisoned ones inject answers, so false positives spread
# across a whole run. Neither shows up as an error.
dl(){
  if [ -s "$2" ] && [ "${DD_REFRESH:-0}" != "1" ]; then ok "$(basename "$2") (cached — DD_REFRESH=1 to re-fetch)"; return; fi
  if [ -s "$2" ]; then cp -f "$2" "$2.prev" 2>/dev/null || true; fi
  if wget -q --timeout=60 "$1" -O "$2.new" && [ -s "$2.new" ]; then
    mv -f "$2.new" "$2"; ok "$(basename "$2") ($(wc -l < "$2") lines)"
  else
    rm -f "$2.new"
    # Never leave the box with NO list because a refresh failed — keep what was there and say so.
    if [ -s "$2" ]; then warn "$(basename "$2") refresh FAILED — keeping the existing copy"
    else warn "$(basename "$2") FAILED and there is no existing copy"; fi
  fi
}
dl https://raw.githubusercontent.com/n0kovo/n0kovo_subdomains/main/n0kovo_subdomains_huge.txt "$HOME/wordlists/n0kovo-huge.txt"
dl https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt "$HOME/wordlists/seclists-110k.txt"
dl https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt "$HOME/wordlists/assetnote-best-dns.txt"
# Resolvers ALWAYS refresh. The big wordlists above are static reference data worth caching; a
# resolver list is perishable operational data, and caching it is what froze this box's list at
# provisioning time. They are ~200KB, so re-fetching every run costs nothing.
DD_REFRESH=1 dl https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt         "$HOME/resolvers.txt"
DD_REFRESH=1 dl https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt "$HOME/resolvers-trusted.txt"

# Re-validate against the trusted set. Upstream validates when it publishes, but the list decays
# between publishes, and a resolver that lies about NXDOMAIN turns into false positives across an
# entire brute-force run. dnsvalidator is installed in step 5; skip with DD_VALIDATE_RESOLVERS=0.
if [ "${DD_VALIDATE_RESOLVERS:-1}" = "1" ] && command -v dnsvalidator >/dev/null 2>&1; then
  before=$(wc -l < "$HOME/resolvers.txt" 2>/dev/null || echo 0)
  if timeout 1200 dnsvalidator -tL "$HOME/resolvers.txt" -threads 50 -o "$HOME/resolvers.validated" >>"$LOG" 2>&1 \
     && [ "$(wc -l < "$HOME/resolvers.validated" 2>/dev/null || echo 0)" -gt 500 ]; then
    mv -f "$HOME/resolvers.validated" "$HOME/resolvers.txt"
    ok "resolvers re-validated: $before → $(wc -l < "$HOME/resolvers.txt") survived"
  else
    # A thin result means validation itself failed (no egress, rate-limited), not that the
    # internet has 12 resolvers. Keep the upstream list rather than crippling every future run.
    rm -f "$HOME/resolvers.validated"
    warn "dnsvalidator produced too few/no resolvers — keeping the upstream list ($before)"
  fi
else
  warn "skipping resolver re-validation (DD_VALIDATE_RESOLVERS=0 or dnsvalidator absent)"
fi

# ---------------------------------------------------------------------------
step "7/7  BBOT secrets.yml from ~/.recon_keys (if present)"
if [ -f "$HOME/.recon_keys" ]; then
  set +u; source "$HOME/.recon_keys" 2>/dev/null; set -u
  mkdir -p "$HOME/.config/bbot"
  SF="$HOME/.config/bbot/secrets.yml"; echo "modules:" > "$SF"
  add(){ [ -n "${2:-}" ] && printf '  %s:\n    api_key: %s\n' "$1" "$2" >> "$SF"; }
  add github_org        "${GITHUB_TOKEN:-}"
  add github_codesearch "${GITHUB_TOKEN:-}"
  add virustotal        "${VT_API_KEY:-}"
  add securitytrails    "${SECURITYTRAILS_API_KEY:-}"
  add shodan_dns        "${SHODAN_API_KEY:-}"
  add fullhunt          "${FULLHUNT_API_KEY:-}"
  add bevigil           "${BEVIGIL_API_KEY:-}"
  add zoomeye           "${ZOOMEYE_API_KEY:-}"
  add netlas            "${NETLAS_API_KEY:-}"
  chmod 600 "$SF"
  ok "BBOT secrets.yml written ($(grep -c api_key "$SF") modules)"
else
  warn "~/.recon_keys not found — scp it up, then re-run this script (or step 7) to wire BBOT keys"
fi

# ---------------------------------------------------------------------------
step "DONE — verification"
echo "Tool check:" | tee -a "$LOG"
for t in bbot subfinder dnsx httpx tlsx asnmap mapcidr alterx puredns massdns zdns \
         ffuf cero csprecon jsluice getJS metabigor uncover github-subdomains dnstwist dnsrecon gau katana cewl ldns-walk anew; do
  if have "$t" || [ "$t" = ldns-walk ] && command -v ldns-walk >/dev/null 2>&1; then
    printf '  \033[32m✓\033[0m %s\n' "$t"
  else printf '  \033[31m✗\033[0m %s (MISSING)\n' "$t"; fi
done
echo
echo "Wordlists: $(ls -1 ~/wordlists 2>/dev/null | wc -l) files | Resolvers: $(wc -l < ~/resolvers.txt 2>/dev/null) / trusted $(wc -l < ~/resolvers-trusted.txt 2>/dev/null)"
echo "Run 'source ~/.bashrc' (or re-login) so PATH picks up ~/go/bin."
echo "Full log: $LOG"
