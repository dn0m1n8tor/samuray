# hunt-xss — coverage checklist · shop.google.com
1 item(s). [x]=tested(evidence) · [~]=blocked(reason) · [ ]=todo.

- [x] GET /search ?q  — Result: payload <svg/onload> reflected unescaped in results heading (200) → candidate; CSP later ruled it non-exploitable
