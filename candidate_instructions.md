# Candidate instructions / submission notes

**Candidate:** Bhumi Bhardwaj - **Role:** AI Developer - ERP Intelligence - **Proposed submission:** Fri 18 Dec 2026, 6:00 PM IST

## What is delivered (mapped to the 8 requested items)
| # | Requirement | Where |
|---|---|---|
| 1 | Login/auth, >= 2 tenants | `app/auth.py`, `POST /api/auth/login`, tenants ACME + GLOBEX in `seed_data.sql` |
| 2 | Multiple roles with role-based data permissions | `app/rbac.py` (ADMIN/SALES/PURCHASE/VIEWER), column-level cost_price rule in `app/tools.py` |
| 3 | NL AI questions over sales/purchases/vendors/inventory | `POST /api/ai/ask`, `app/ai.py` |
| 4 | Backend-enforced tenant isolation + RBAC | `AuthContext` -> `tools.run_tool` (every query bound to `tenant_id`); frontend hiding is cosmetic only |
| 5 | Secure SQL/MySQL access, API, LLM/tool-calling | `app/tools.py` (whitelisted parameterised tools), FastAPI, tool-calling planner |
| 6 | Dashboard/report frontend | `static/index.html` + `GET /api/dashboard` |
| 7 | Automated negative security tests | `tests/test_security.py` (43 tests) |
| 8 | Setup, seed data, architecture/security notes | `README.md`, `schema.sql`, `seed_data.sql`, `ARCHITECTURE_SECURITY.md`, `test_scenarios.md` |

## Assumptions
* Synthetic data only; no production credentials or customer data are used or included.
* Prototype uses one DB with `tenant_id`; the architecture notes explain the DB-per-client production mapping.
* The AI service is Python/FastAPI (allowed by the brief); the Angular/Spring Boot integration path is described in s.8 of the architecture notes.
* No LLM vendor key is required: the rule-based planner makes the whole system runnable and testable offline.

## How to evaluate quickly
1. Follow `README.md` quick start (3 commands + `pytest`).
2. Login as `sales@acme.test` and `viewer@globex.test` and compare dashboards/answers.
3. Read `test_scenarios.md`, then run `pytest -v` - every scenario ID appears in a test name.
This is a technical assessment only and does not constitute an employment offer or compensation commitment.
