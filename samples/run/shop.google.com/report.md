# Hunt report — shop.google.com

_Generated 2026-10-08T04:54:51.683Z · merged from 3 specialists · revalidation: ON (2 verdicts)_

## Summary
- **Confirmed findings: 1**  (critical 0 · high 1 · medium 0 · low 0 · info 0)
- Pending validation: 0
- Ruled out as false positive: 1
- Specialists run: 3

## Confirmed findings (submittable)
### [HIGH] IDOR: any shopper can read any order
- **class / specialist:** idor · hunt-idor
- **location:** `GET /api/orders` param `id`
- **oracle (what proved it):** changing id to a neighbour returns another user's order (200 + different name/address)
- **reproduction:** Login as shopper01 (own order id 10024). GET /api/orders?id=10023 -> 200 with another customer's order, shipping address and email.
- **impact:** Full horizontal access to every customer's orders and PII.
- **validation:** —
- **false-positive checks:** —


## Pending validation (NOT submittable until confirmed)
_None._

## Ruled out as false positive (1)
- **[medium]** Reflected XSS in product search — `GET /search` `q` · Payload is reflected but a strict Content-Security-Policy (script-src 'self') blocks inline/injected script execution; no working PoC achieved. (hunt-xss)

## Coverage (what was tested)
| specialist | findings | jobs tested / total | no-signal | routed elsewhere |
|---|---|---|---|---|
| hunt-idor | 1 | ? / ? | ? | — |
| hunt-xss | 1 | ? / ? | ? | — |
| hunt-access-control | 0 | ? / ? | ? | — |

---
_Triage rule: only CONFIRMED findings are submittable. Confirmed = survived the independent revalidation agent. Pending items still need their named validation step._
