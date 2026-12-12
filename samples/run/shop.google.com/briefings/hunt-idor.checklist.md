# hunt-idor — coverage checklist · shop.google.com
1 item(s). [x]=tested(evidence) · [~]=blocked(reason) · [ ]=todo.

- [x] GET /api/orders ?id  — Result: 200; as shopper01 (id 10024) changed to 10023/10022/10025 → each returned another customer's order+address → FINDING idor
