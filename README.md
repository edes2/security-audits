# security-audits

Defensive security write-ups. Each report covers one vulnerability: how to find it, why it works, and how to fix it.

## Scope

- Intentionally vulnerable training targets (OWASP Juice Shop).
- My own code.

No live systems. No offensive tooling.

## Reports

| Report | Target | Category |
|---|---|---|
| [SQL Injection in `/rest/user/login`](reports/01-sql-injection-login.md) | OWASP Juice Shop | A03:2021 Injection |
| [Missing Ownership Check in `/rest/products/reviews`](reports/02-missing-ownership-check-reviews.md) | OWASP Juice Shop | A01:2021 Broken Access Control |

## Report format

1. Description of the vulnerability.
2. Steps to reproduce on a local instance.
3. Root cause in the code.
4. Fix and regression test.
