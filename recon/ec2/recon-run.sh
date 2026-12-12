#!/usr/bin/env bash
# recon-run.sh — runs ON the box. Launches a recon script and writes ~/RECON-COMPLETE on exit
# (success, failure, or kill), so the laptop-side ec2-complete-stop.mjs watcher stops the box the
# moment the run finishes. Terminate-safe: the laptop issues the stop via the stop-only API.
#
# Usage (on the box):
#   ./recon-run.sh <recon-script.sh> [args...]
#     e.g.  ./recon-run.sh ./deep-discovery.sh roots-seed.txt att
#           ./recon-run.sh ./attribution.sh   roots-seed.txt att
set -uo pipefail
MARK="$HOME/RECON-COMPLETE"
rm -f "$MARK"                                   # clear any stale marker at start
SCRIPT="${1:?usage: recon-run.sh <recon-script.sh> [args...]}"; shift
trap 'touch "$MARK"; echo "[recon-run] completion marker written: $MARK"' EXIT
echo "[recon-run] launching: $SCRIPT $*"
bash "$SCRIPT" "$@"
