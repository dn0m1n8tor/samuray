#!/usr/bin/env bash
# ============================================================================
# service-scan.sh — classic NON-WEB service discovery on already-resolved hosts.
# Complements deep-discovery.sh (which scans ~94 WEB ports). This finds exposed
# SSH/FTP/SMTP/RDP/SMB/LDAP + raw databases (Redis/Mongo/MySQL/Postgres/MSSQL/…).
#
#   Usage:  ./service-scan.sh <hosts-file> [out-name]
#     hosts-file : resolved hosts (one per line) — e.g. ~/recon/deep-<RUN>/work/resolved-hosts.txt
#
#   THROTTLED + CDN-EXCLUDED by design (RoE: no floods, don't degrade availability).
#   Env: SVC_RATE (naabu pkts/s, default 500), SVC_PORTS (override port set)
# ============================================================================
set -uo pipefail
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"

HOSTS="${1:?usage: ./service-scan.sh <hosts-file> [out-name]}"
RUN="${2:-att}"
BASE="$HOME/recon/deep-$RUN/services"; mkdir -p "$BASE"
LOG="$BASE/run.log"; : > "$LOG"
STATUS="$BASE/STATUS"; : > "$STATUS"
RATE="${SVC_RATE:-500}"
# classic non-web service ports (SSH/FTP/SMTP/DNS/SMB/LDAP/RDP/VNC/DBs/queues/etc.)
SVC_PORTS="${SVC_PORTS:-21,22,23,25,53,110,111,135,137,139,143,161,389,445,465,512,513,514,587,631,636,873,990,993,995,1080,1099,1433,1434,1521,1723,2049,2181,2375,2376,3268,3306,3389,4786,5432,5601,5900,5901,5984,5985,5986,6379,7001,8005,9042,9160,9200,9300,11211,15672,27017,27018,27019,50000,50070}"

ts(){ date '+%H:%M:%S'; }
say(){ echo "[$(ts)] $*" | tee -a "$STATUS" "$LOG"; }

[ -s "$HOSTS" ] || { say "no hosts in $HOSTS — abort"; echo "COMPLETE $(date)" > "$BASE/.DONE"; exit 0; }
say "service-scan START | hosts=$(wc -l < "$HOSTS") | ports=$(echo "$SVC_PORTS" | tr ',' '\n' | wc -l) | rate=$RATE"

# 1) naabu — classic service ports, exclude CDN (keeps us off Akamai/CF/Fastly edge), throttled
naabu -l "$HOSTS" -p "$SVC_PORTS" -exclude-cdn -s c -rate "$RATE" -c 50 -silent \
      -o "$BASE/openports.txt" </dev/null 2>>"$LOG" || true
say "open service host:port = $(wc -l < "$BASE/openports.txt" 2>/dev/null || echo 0)"

# 2) nmap -sV on the discovered open ports for service + version (bounded, polite)
if [ -s "$BASE/openports.txt" ]; then
  awk -F: '{h[$1]=h[$1]","$2} END{for(k in h){sub(/^,/,"",h[k]); print k" "h[k]}}' "$BASE/openports.txt" > "$BASE/host-ports.txt"
  : > "$BASE/nmap-sv.txt"
  while read -r host ports; do
    [ -n "$host" ] || continue
    nmap -Pn -sV --version-intensity 2 -T3 --max-retries 1 --host-timeout 120s -p "$ports" "$host" \
      </dev/null 2>>"$LOG" | grep -E "Nmap scan report|[0-9]+/tcp +open" >> "$BASE/nmap-sv.txt"
  done < "$BASE/host-ports.txt"
  say "nmap -sV complete on $(wc -l < "$BASE/host-ports.txt") hosts"
fi

# 3) flag the high-value exposed services (feeds hunt-exposed-services)
grep -iE "redis|mongodb|mysql|postgres|elasticsearch|memcached|ftp|ssh|ms-wbt|rdp|vnc|netbios|microsoft-ds|smb|ldap|docker|kafka|zookeeper|cassandra|amqp|rabbitmq|kibana|solr|oracle|ms-sql|mssql|telnet|rsync|nfs|snmp|hadoop" \
  "$BASE/nmap-sv.txt" 2>/dev/null | grep -viE "http" > "$BASE/INTERESTING.txt" || true
say "service-scan COMPLETE | interesting exposed services = $(wc -l < "$BASE/INTERESTING.txt" 2>/dev/null || echo 0)"
say "results: $BASE/{openports.txt,nmap-sv.txt,INTERESTING.txt}"
echo "COMPLETE $(date)" > "$BASE/.DONE"
