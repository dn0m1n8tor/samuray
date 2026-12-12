#!/bin/bash
# vdp-sweep.sh — find SELF-HOSTED bug bounty programs via RFC 9116 security.txt
# Usage: ./vdp-sweep.sh domains.txt [out.tsv]
# Self-hosted = security.txt exists but does NOT point at a bounty platform.
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
IN="${1:?usage: vdp-sweep.sh domains.txt [out.tsv]}"; OUT="${2:-vdp-results.tsv}"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
PLATFORMS="hackerone|bugcrowd|intigriti|yeswehack|immunefi|hackenproof|synack|openbugbounty"
printf "domain\tkind\tbounty_hint\tcontact\tpolicy\n" > "$OUT"
while read -r D; do
  [ -z "$D" ] && continue
  D=$(printf '%s' "$D" | tr -d '\r' | sed 's|^https\?://||;s|/.*$||')
  F="$TMP/$(printf '%s' "$D" | tr -c 'a-zA-Z0-9' '_')"
  code=$(curl -sL -m 10 -k -o "$F" -w "%{http_code}" -H "User-Agent: $UA" \
         "https://$D/.well-known/security.txt" 2>/dev/null || echo 000)
  [ "$code" = "200" ] || continue
  grep -qiE '^[[:space:]]*(contact|policy)[[:space:]]*:' "$F" || continue   # must be a real security.txt
  if grep -qiE "$PLATFORMS" "$F"; then KIND="platform"; else KIND="SELF"; fi
  # does it advertise money?
  if grep -qiE "bounty|reward|payout|compensat" "$F"; then HINT="paid?"; else HINT="-"; fi
  C=$(grep -iE '^[[:space:]]*contact[[:space:]]*:' "$F" | head -2 | sed 's/^[^:]*:[[:space:]]*//' | paste -sd';' -)
  P=$(grep -iE '^[[:space:]]*policy[[:space:]]*:'  "$F" | head -1 | sed 's/^[^:]*:[[:space:]]*//')
  printf "%s\t%s\t%s\t%s\t%s\n" "$D" "$KIND" "$HINT" "$C" "$P" >> "$OUT"
  [ "$KIND" = "SELF" ] && printf "  [SELF] %-26s %s\n" "$D" "${C:0:70}"
done < "$IN"
echo
echo "done -> $OUT"
awk -F'\t' 'NR>1{n[$2]++} END{for(k in n) printf "  %-9s %d\n", k, n[k]}' "$OUT"
