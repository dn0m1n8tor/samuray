# hunt-access-control — coverage checklist · shop.google.com
1 item(s). [x]=tested(evidence) · [~]=blocked(reason) · [ ]=todo.

- [x] GET /admin/users  — Result: as shopper01 and anon → 403 both; owner/role check enforced → clean (no finding)
