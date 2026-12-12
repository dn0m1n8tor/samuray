---
name: deep-discovery
description: >
  WIDE-breadth subdomain-enumeration + asset-attribution POWERHOUSE. Use when scope is a
  wildcard/broad program or a conglomerate ("find everything they own"), i.e. Stage-1 recon that
  must EXHAUST the external surface rather than skim it. This heavy recon runs ONLY on the dedicated
  EC2 box (never locally); the local pipeline drives it and ingests results via
  .claude/scripts/ec2-recon.mjs. Read this before any WIDE Stage-1 sweep.
---

# deep-discovery — the EC2 subdomain-enumeration powerhouse

The heavy subdomain enumeration + ownership attribution for this engagement runs **only on the
EC2 box**. Never run the powerhouse locally. The local pipeline is a thin driver: it uploads seed
roots, launches the EC2 scripts, polls, pulls the results back, and ingests them into `domains.md`.

## When to use it
- `breadth=WIDE`, a wildcard scope (`*.target.com`), or a conglomerate / "find everything they own".
- Any Stage-1 that must discover org-owned apexes and exhaust subdomains at scale.
- NOT for a small fixed host list — seed those directly into `domains.md` (no enumeration needed).

## The bridge — `.claude/scripts/ec2-recon.mjs` (run from the program dir)
Config lives in `.claude/ec2-recon.env` (`EC2_HOST`, `EC2_KEY`, `EC2_USER`; for self start/stop
also `EC2_INSTANCE_ID`, `EC2_REGION`, `AWS_PROFILE`; optional `DD_ORG`). Gitignored (points at a
private key). **The bridge SELF-MANAGES the box's power** via the `auto` command — it starts the
box, runs, polls, pulls+ingests, and stops it when done.

```
# ONE-SHOT SELF-MANAGING LIFECYCLE (preferred) — start → run → poll → pull+ingest → stop:
node .claude/scripts/ec2-recon.mjs auto . <run> --org "Legal Org Inc" [--roots FILE] [--round2] [--no-stop]

# manual pieces:
node .claude/scripts/ec2-recon.mjs init                  # discover + save EC2_INSTANCE_ID (once)
node .claude/scripts/ec2-recon.mjs start                 # power on + wait for SSH (updates EC2_HOST)
node .claude/scripts/ec2-recon.mjs stop                  # power off (billing stops at 'stopped')
node .claude/scripts/ec2-recon.mjs check                 # SSH reachable + scripts/tools present
node .claude/scripts/ec2-recon.mjs run . <run> [--org …] [--roots FILE] [--shutdown]
node .claude/scripts/ec2-recon.mjs status <run>          # RUNNING vs DONE + tail STATUS/log
node .claude/scripts/ec2-recon.mjs pull . <run>          # scp results back + auto-ingest -> domains.md
node .claude/scripts/ec2-recon.mjs round2 . <run> [--org …]   # optional NEW-only second pass
```

- **`auto` is the intended path** — it powers the box on, does the whole run, ingests, and powers
  it off, so the box is only billed while working. It is LONG-RUNNING (tens of minutes to hours);
  launch it as a background task. On timeout it leaves the box running for inspection.
- **One-time setup for self start/stop:** AWS creds with `ec2:Start/Stop/DescribeInstances` on the
  box (`aws configure --profile recon`; set `AWS_PROFILE`), then `init` to save `EC2_INSTANCE_ID`.
  Without creds, `run --shutdown` still lets the BOX self-halt on completion (no results pull), but
  powering ON always needs laptop-side AWS creds — a stopped box cannot start itself.
- **Public DNS changes on stop/start** — `start`/`auto` re-fetch it and rewrite `EC2_HOST` in `.env`.
- **Seeds**: `run`/`auto` derive roots from `--roots FILE`, else `domains.md` (non-OOS Root column),
  else `notes/scope.md` In-scope. Pass `--org` so the crt.sh org-SQL cert pivot fires (materially
  expands owned-apex discovery).
- **Ingest** (automatic on `pull`/`auto`): appends each ownership-**verified** root to `domains.md`
  (`Owner=ec2-recon`, `Status=TODO`, live-count in Notes), copies host buckets to `recon/enum-results/<run>/`,
  writes `INGEST-SUMMARY.md` (all under `recon/enum-results/<run>/`). Only VERIFIED roots enter the
  ledger; LIKELY/UNVERIFIED stay in `recon/enum-results/<run>/attrib-final/` for operator promotion.

## What runs on the box (per run) — the pipeline you're driving
1. **Phase A — `attribution.sh`**: seed apexes → discover every org-owned apex via 8 keyless-first
   pivots (reverse-WHOIS, SEC EDGAR Exhibit-21, tracker-ID, dnstwist, SPF/DMARC chain, Azure/Entra
   tenant, crt.sh org-SQL, favicon/ssl-org) → **verify ownership** (cert-org / NS-estate / authoritative
   source) → `verified-roots.txt` (+ likely / unverified / excluded + evidence CSV).
2. **Round 1 — `deep-discovery.sh`** (calls Phase A, then): BBOT enum → crt.sh CT → regulator
   permutation → passive ASN/PTR → dnsx resolve → naabu web-port scan (exclude-cdn) → httpx probe →
   wildcard catch-all dedup → gowitness. Buckets: `subdomains / live-real / live-wildcard /
   api-hosts / admin-hosts / dev-hosts`.
3. **Round 2 — `deep-discovery-r2.sh`** (`round2`, emits only NEW vs round 1): github-subdomains,
   crt.sh org-SQL + CT, tlsx cert-SAN on live, targeted+learned permutation (alterx+puredns),
   recursive re-seed, internal-IP vhost brute, cewl+assetnote brute, APK teardown. Plus
   `js-csp-mine.sh` (JS+CSP host mining) and `subwiz-run.sh` (ML subdomain prediction).
4. **Round 3 — `round3.sh`**: resolve leftovers, `subfinder -all -recursive` deeper passive, APK.
5. Supporting: `service-scan.sh` (non-web services, throttled, CDN-excluded); `watchdog.sh`
   (per-tool idle+hard-cap supervision — slow-but-alive tools aren't killed).

The scripts are generic (no target hardcoded; env-driven `DD_ORG`, `DD_INTERNAL_ROOTS`, `DD_APK_PKGS`),
resilient (one tool failing never aborts), wildcard-aware, and RoE-conscious (rate caps, exclude-cdn,
no floods).

## Stage-1 → Stage-2 handoff
After ingest, each ingested root is a `domains.md` row (`TODO`). The per-domain `domain-recon` agent
(Stage 2) consumes, per root, from `recon/enum-results/<run>/deep-final/`:
- `live-real.txt` → live web apps to walk + map · `api-hosts.txt` → API surface (prioritize) ·
  `admin-hosts.txt` → admin/console surface (prioritize) · `subdomains.txt` → full inventory.
It turns those into `targets/<domain>/attack-surface.md` + `coverage.md` rows. **Subdomain
enumeration is EC2-only; all Stage-2/3 testing runs locally against these hosts.**

## Rules
- Never run the powerhouse locally, and never point it outside `notes/scope.md` scope.
- Ownership-verify before a host is tested — LIKELY/UNVERIFIED apexes need operator promotion first.
- Prefer `auto` so the box self-powers on/off and is billed only while working. If AWS creds or
  `EC2_INSTANCE_ID` aren't set up, `auto`/`start`/`stop` fail with exact setup guidance — do the
  one-time setup (creds + `init`); do NOT fall back to local enumeration.
