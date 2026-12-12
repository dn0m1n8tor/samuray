---
name: pickup
description: Pick up a previous hunt on a target — shows hunt history and untested surface from the cross-target memory ledger. Usage: /pickup target.com
---

# /pickup

Pick up where you left off on a target, using the cross-target autopilot ledger.

> **Renamed from `/resume`** — `/resume` is a reserved Claude Code command.

## What This Does

1. Reads the target rollup from the ledger (`~/.claude/bughunter/memory/targets/<host>.json`, Windows-side).
2. Shows hunt history (sessions, last seen, tech stack).
3. Lists confirmed findings and the endpoints already tested.

## Usage

```
/pickup target.com
```

## Implementation (Windows + WSL)

The ledger engine is Unix-only (`fcntl`), so it runs via WSL against the Windows-side
ledger dir. The agent runs, substituting the host:

```powershell
wsl bash -lc "BUGHUNTER_MEMORY_DIR=/mnt/c/Users/YOUR-USERNAME/.claude/bughunter/memory python3 -c \"import sys; sys.path.insert(0,'/mnt/c/Users/YOUR-USERNAME/.claude/bughunter/engine'); import memory, json; print(json.dumps(memory.rollup('TARGET_HOST'), indent=2))\""
```

Replace `TARGET_HOST` with the bare hostname (e.g. `api.target.com`).

## If No Previous Hunt

`memory.rollup()` returns `null` when there is no ledger entry:

```
No ledger data for target.com. This is a fresh target — run recon first, and
findings will be captured to the ledger as you confirm them.
```
