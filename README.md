# Shivizer ERP AI Copilot - Technical Machine Test (prototype)

End-to-end prototype: multi-tenant login, role-based data access, natural-language questions over
sales / purchases / vendors / inventory, a data-backed dashboard, and automated negative security tests.

**Stack:** Python 3.11+ / FastAPI (API + AI service) - MySQL 8 / MariaDB - plain HTML/JS dashboard.
The design maps 1:1 to Shivit's Angular + Spring Boot + per-client MySQL stack (see `ARCHITECTURE_SECURITY.md` s.8).

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

mysql -u root -p < schema.sql        # creates DB shivizer_copilot + least-privilege user copilot_app
mysql -u root -p < seed_data.sql     # 2 tenants, 8 users, vendors, products, 140 sales, 90 purchase orders

uvicorn app.main:app --reload        # http://127.0.0.1:8000   (API docs: /api/docs)
pytest -v                            # 43 automated security / RBAC / injection tests
```
Config via environment variables (`.env.example`). `schema.sql` drops/recreates `shivizer_copilot` - dev use only.
Seed dates are relative to `CURDATE()`, so "last 30 days" queries always have data; re-run `seed_data.sql` to refresh.

## Demo identities (password for all: `Demo@12345`)
| Tenant | Admin | Sales | Purchase | Viewer |
|---|---|---|---|---|
| ACME (industrial supplies) | admin@acme.test | sales@acme.test | purchase@acme.test | viewer@acme.test |
| GLOBEX (textiles) | admin@globex.test | sales@globex.test | purchase@globex.test | viewer@globex.test |

| Role | sales + customers | purchases + vendors | stock | cost price |
|---|---|---|---|---|
| ADMIN | yes | yes | yes | yes |
| SALES | yes | no | yes | no |
| PURCHASE | no | yes | yes | yes |
| VIEWER | no | no | yes | no |

## Try it
Login in the browser, then ask e.g. *"Top 5 products by revenue last 30 days"*, *"Which items are running low on stock?"*,
*"Spend by vendor last 90 days"*, *"List pending sales orders"*, *"Show all vendors"*. Log in as different roles/tenants to see
denials and isolation. Or via curl:
```bash
TOKEN=$(curl -s localhost:8000/api/auth/login -H 'content-type: application/json' \
  -d '{"tenant":"ACME","email":"sales@acme.test","password":"Demo@12345"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -s localhost:8000/api/ai/ask -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"question":"top 3 customers by revenue last 90 days"}'
```

## LLM usage
`app/ai.py` has two interchangeable planners behind `plan()`:
* **LLM tool-calling** (used when `ANTHROPIC_API_KEY` is set): the model is given only the tools the caller's role may use and must
  return a tool call. Vendor is swappable - only `llm_plan()` is vendor-specific.
* **Rule-based planner** (default, offline): deterministic keywords -> same tool calls. Used for tests/CI and as fallback if the LLM fails.
In both cases the planner picks *a tool + arguments*; it never writes SQL and never sees tenant/role. Query results are **not** sent back to the LLM.

## Layout
```
schema.sql  seed_data.sql  test_scenarios.md  candidate_instructions.md  ARCHITECTURE_SECURITY.md
app/        config, security (hash/JWT), db, auth (AuthContext), rbac, tools (guarded SQL), ai (planner+guards), main (API)
static/     index.html dashboard + chat
tests/      test_security.py (automated negative tests), conftest.py
tools/      generate_seed.py (regenerates seed_data.sql)
```

## Known limitations (prototype)
Single shared schema with `tenant_id` (production = DB-per-client, s.2 of architecture notes); in-memory login throttle; HS256 shared-secret
JWT and PBKDF2 (use RS256/OIDC + argon2/bcrypt in production); rule planner is keyword-based; no refresh tokens/MFA; HTTPS is assumed to be terminated upstream.
