# Engagement report — samples

_Generated 2026-10-08T07:16:51.796Z · 1 target(s) scanned · 1 with findings_

## Summary
- **Unique confirmed findings: 1**  (critical 0 · high 1 · medium 0 · low 0 · info 0)
- Raw confirmed across all hosts: 1 (deduped into 1 systemic issue(s))

| # | sev | finding | class | hosts |
|---|---|---|---|---|
| 1 | high | IDOR: any shopper can read any order | idor | 1 |

---

## 1. [HIGH] IDOR: any shopper can read any order
- **class:** idor  ·  **endpoint:** `GET /api/orders` `id`
- **affected hosts (1):** `shop.google.com`
- **impact:** Full horizontal access to every customer's orders and PII.
- **proof:** changing id to a neighbour returns another user's order (200 + different name/address)
- **reproduction:** Login as shopper01 (own order id 10024). GET /api/orders?id=10023 -> 200 with another customer's order, shipping address and email.
- **write-ups:** out/shop.google.com/reports/0060aa00fe.md

