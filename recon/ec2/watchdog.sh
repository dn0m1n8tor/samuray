#!/usr/bin/env bash
# watchdog.sh — supervise recon tools: let them take the time they NEED, but never hang forever.
#
# Two timers per tool (the whole point):
#   • HARD cap   — absolute wall-clock ceiling (runaway backstop).
#   • IDLE cap   — fires ONLY if the tool stops making progress. A working tool keeps resetting it,
#                  so slow-but-alive tools run as long as needed; a deadlocked tool dies early.
# "Progress" = output file growing OR process-group CPU advancing OR network conns active.
# This combination is why a silent-but-computing tool (massdns/regulator/bbot) is NOT wrongly killed.
#
# Usage (source it, then wrap any command):
#   source ~/.claude/skills/deep-discovery/watchdog.sh
#
#   run_tool <label> -- <cmd> [args...]                 # EASIEST — auto-applies generous preset caps
#   run_tool subfinder -- subfinder -d "$TARGET" -silent -all -o subs.txt
#   run_tool_retry bbot -- bbot -t "$TARGET" -p subdomain-enum -o bbot   # retry once then give up
#
#   run_watched <label> <idle_secs> <hard_secs> -- <cmd> [args...]       # explicit caps if you prefer
#
# Caps are GENEROUS by design (see wd_caps). Override one tool via env:
#   WD_CAP_bbot="900 28800"   # idle 15m / hard 8h    (label sanitized: non-alnum -> _)
#
# Status ledger (one row per tool):  $WD_STATUS  (TSV: label  state  dur  exit  endtime)
#   states: done | error | stuck (idle-killed) | hardcap (wall-clock-killed)
# Tool output/logs:  $WD_LOGDIR/<label>.log
# Linux only (uses /proc for the CPU signal); on no-/proc it falls back to output-growth only.

WD_LOGDIR="${WD_LOGDIR:-$HOME/recon/_watchdog}"
WD_STATUS="${WD_STATUS:-$WD_LOGDIR/status.tsv}"
WD_CHECK="${WD_CHECK:-10}"         # poll interval (s)
mkdir -p "$WD_LOGDIR"
[ -f "$WD_STATUS" ] || printf 'label\tstate\tdur\texit\tend\n' > "$WD_STATUS"

# === GENEROUS preset caps (idle_secs hard_secs) — bias toward LETTING TOOLS FINISH. ===========
# The idle timer only fires on a TRUE stall (no output AND no CPU AND no net), so big values here
# cost nothing for healthy tools — they just give a genuinely-slow tool all the room it needs.
# Override any single tool with env, e.g.  WD_CAP_bbot="900 28800"  (idle 15m / hard 8h).
wd_caps() {  # echo "<idle> <hard>" for a tool label (prefix match); generous default if unknown
  local t="$1" ov; ov="$(eval echo "\${WD_CAP_${t//[^A-Za-z0-9]/_}:-}")"; [ -n "$ov" ] && { echo "$ov"; return; }
  case "$t" in
    crt*|otx*|rapiddns*|urlscan*|anubis*)  echo "120 600"   ;;  # pure-network sources: 2m/10m
    subfinder*)                            echo "180 1800"  ;;  # 3m/30m
    amass*)                                echo "300 2700"  ;;  # 5m/45m
    bruteforce*|puredns*|massdns*|shuffledns*) echo "600 14400" ;;  # 10m/4h  (multi-root brute/vhost phase; CPU/net keeps alive)
    alterx*|permut*|resolve*)              echo "300 3600"  ;;  # 5m/1h
    regulator*|gotator*|ripgen*)           echo "600 7200"  ;;  # 10m/2h  (silent compute)
    dnsx*|zdns*)                           echo "180 2700"  ;;  # 3m/45m
    httpx*)                                echo "240 3600"  ;;  # 4m/1h
    katana*|crawl*)                        echo "300 2700"  ;;  # 5m/45m
    naabu*|ports*)                         echo "300 3600"  ;;  # 5m/1h
    nuclei*)                               echo "600 14400" ;;  # 10m/4h
    ffuf*|vhost*)                          echo "240 2700"  ;;  # 4m/45m
    gau*|wayback*|katana-urls*)            echo "240 1800"  ;;  # 4m/30m
    bbot*)                                 echo "900 28800" ;;  # 15m/8h  (recursive, runs for hours)
    cero*|tlsx*|csprecon*|jsluice*|getjs*) echo "240 2700"  ;;  # 4m/45m
    gowitness*|screenshot*)                echo "300 3600"  ;;  # 5m/1h
    *)                                     echo "300 5400"  ;;  # default 5m/90m — deliberately roomy
  esac
}

# --- sum utime+stime (jiffies) over every pid in process-group $1 -------------
_wd_cpu() {
  local g="$1" tot=0 st rest
  [ -d /proc ] || { echo 0; return; }
  for d in /proc/[0-9]*; do
    [ -r "$d/stat" ] || continue
    st=$(cat "$d/stat" 2>/dev/null) || continue
    rest=${st#*\) }                 # strip "pid (comm) " — comm may contain spaces/parens
    set -- $rest                    # now: $1=state $3=pgrp $12=utime $13=stime
    [ "${3:-}" = "$g" ] && tot=$(( tot + ${12:-0} + ${13:-0} ))
  done
  echo "$tot"
}

# --- count ESTABLISHED/SYN conns owned anywhere (cheap liveness hint) ----------
_wd_net() { command -v ss >/dev/null 2>&1 && ss -tan state established 2>/dev/null | wc -l || echo 0; }

# --- escalating kill of the whole process group: TERM, grace, then KILL --------
_wd_kill() {
  local g="$1" i
  kill -TERM -- "-$g" 2>/dev/null
  for i in 1 2 3 4 5 6; do kill -0 -- "-$g" 2>/dev/null || return; sleep 1; done
  kill -KILL -- "-$g" 2>/dev/null
}

# --- wd_supervise <pid> <label> <idle> <hard> <logfile> -----------------------
# Watches an ALREADY-backgrounded job whose pid is its process-group leader (launch it under
# `set -m` so children share the group). Kills the whole group on idle-stall or hard-cap.
# Sets global WD_STATE in {done,error,stuck,hardcap}; returns the job's exit code.
# Progress = logfile growing OR group CPU advancing OR network active (so silent-but-busy tools live).
wd_supervise() {
  local pid="$1" label="$2" idle="$3" hard="$4" log="$5"
  local t0=$SECONDS last="" idle_for=0 state=running
  while kill -0 "$pid" 2>/dev/null; do
    sleep "$WD_CHECK"
    if [ $(( SECONDS - t0 )) -ge "$hard" ]; then state=hardcap; _wd_kill "$pid"; break; fi
    local sig; sig="$(stat -c %s "$log" 2>/dev/null||echo 0)|$(_wd_cpu "$pid")|$(_wd_net)"
    if [ "$sig" != "$last" ]; then idle_for=0; last="$sig"
    else idle_for=$(( idle_for + WD_CHECK )); [ "$idle_for" -ge "$idle" ] && { state=stuck; _wd_kill "$pid"; break; }; fi
  done
  wait "$pid" 2>/dev/null; local rc=$?
  [ "$state" = running ] && { [ "$rc" -eq 0 ] && state=done || state=error; }
  WD_STATE="$state"
  printf '%s\t%s\t%ss\t%s\t%s\n' "$label" "$state" "$((SECONDS-t0))" "$rc" "$(date +%H:%M:%S)" >> "$WD_STATUS"
  if [ "$state" = stuck ] || [ "$state" = hardcap ]; then
    command -v notify >/dev/null 2>&1 && \
      echo "[recon-watchdog] $label -> $state after $((SECONDS-t0))s (target ${TARGET:-${RUN:-?}})" | notify -silent 2>/dev/null
  fi
  return "$rc"
}

# --- run_watched <label> <idle> <hard> -- cmd... ------------------------------
run_watched() {
  local label="$1" idle="$2" hard="$3"; shift 3; [ "${1:-}" = "--" ] && shift
  local log="$WD_LOGDIR/$label.log"; : > "$log"
  local t0=$SECONDS

  # New session => child pid is its own process-group leader; line-buffer; no stdin (kills prompt-hangs).
  setsid bash -c 'exec stdbuf -oL -eL "$@"' _ "$@" >"$log" 2>&1 < /dev/null &
  local pid=$! pgid; pgid=$pid

  local last_sig="" idle_for=0 state=running
  while kill -0 "$pid" 2>/dev/null; do
    sleep "$WD_CHECK"
    if [ $(( SECONDS - t0 )) -ge "$hard" ]; then state=hardcap; _wd_kill "$pgid"; break; fi
    local sig; sig="$(stat -c %s "$log" 2>/dev/null||echo 0)|$(_wd_cpu "$pgid")|$(_wd_net)"
    if [ "$sig" != "$last_sig" ]; then
      idle_for=0; last_sig="$sig"                       # progress on ANY signal → reset
    else
      idle_for=$(( idle_for + WD_CHECK ))
      if [ "$idle_for" -ge "$idle" ]; then state=stuck; _wd_kill "$pgid"; break; fi
    fi
  done
  wait "$pid" 2>/dev/null; local rc=$?
  if [ "$state" = running ]; then [ "$rc" -eq 0 ] && state=done || state=error; fi

  printf '%s\t%s\t%ss\t%s\t%s\n' "$label" "$state" "$((SECONDS-t0))" "$rc" "$(date +%H:%M:%S)" >> "$WD_STATUS"
  case "$state" in
    done)    printf '\033[32m[OK]\033[0m   %-22s %ss\n' "$label" "$((SECONDS-t0))" ;;
    error)   printf '\033[33m[ERR]\033[0m  %-22s exit %s (%ss)\n' "$label" "$rc" "$((SECONDS-t0))" ;;
    stuck)   printf '\033[31m[STUCK]\033[0m %-20s no progress %ss — killed\n' "$label" "$idle" ;;
    hardcap) printf '\033[31m[CAP]\033[0m  %-22s hit hard cap %ss — killed\n' "$label" "$hard" ;;
  esac
  if [ "$state" = stuck ] || [ "$state" = hardcap ]; then
    command -v notify >/dev/null 2>&1 && \
      echo "[recon-watchdog] $label -> $state after $((SECONDS-t0))s (target ${TARGET:-?})" | notify -silent 2>/dev/null
  fi
  case "$state" in stuck) return 137;; hardcap) return 124;; *) return "$rc";; esac
}

# --- run_tool <label> -- cmd...  (auto-applies generous preset caps from wd_caps) -------------
run_tool() {
  local label="$1"; shift; [ "${1:-}" = "--" ] && shift
  local caps; caps="$(wd_caps "$label")"
  run_watched "$label" ${caps} -- "$@"
}

# --- retry once on stuck/hardcap, then give up (caller marks BLOCKED) ----------
run_watched_retry() {
  local label="$1"; run_watched "$@" && return 0
  local rc=$?
  if [ "$rc" = 137 ] || [ "$rc" = 124 ]; then
    printf '\033[33m[retry]\033[0m %s — one more attempt\n' "$label"
    run_watched "${1}-retry" "${@:2}"; return $?
  fi
  return "$rc"
}

# --- run_tool with one retry on stuck/hardcap (preset caps) --------------------
run_tool_retry() {
  local label="$1"; run_tool "$@" && return 0
  local rc=$?
  if [ "$rc" = 137 ] || [ "$rc" = 124 ]; then
    printf '\033[33m[retry]\033[0m %s — one more attempt\n' "$label"
    shift; [ "${1:-}" = "--" ] && shift
    run_tool "${label}-retry" -- "$@"; return $?
  fi
  return "$rc"
}

# --- print a live summary of the ledger (call anytime / from a supervisor) -----
wd_summary() {
  printf '\n==== recon watchdog status ====\n'; column -t -s$'\t' "$WD_STATUS" 2>/dev/null || cat "$WD_STATUS"
  local stuck; stuck=$(awk -F'\t' '$2=="stuck"||$2=="hardcap"{c++} END{print c+0}' "$WD_STATUS")
  [ "$stuck" -gt 0 ] && printf '\033[31m%s tool(s) killed (stuck/cap) — see logs in %s\033[0m\n' "$stuck" "$WD_LOGDIR"
}
