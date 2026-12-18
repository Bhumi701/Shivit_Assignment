# Architecture & security notes

## 1. Architecture
```
Browser (Angular in production / static dashboard here)
   |  HTTPS + Bearer JWT
   v
API / AI service (FastAPI here; Spring Boot gateway in production)
   |-- auth.py     verify JWT -> re-load user from DB -> AuthContext(user_id, tenant_id, role)   <- only source of identity
   |-- ai.py       question -> guards -> planner (LLM tool-calling | rules) -> {tool, args}
   |-- tools.py    RBAC check -> arg validation -> fixed SQL template + bound params (+tenant_id) -> rows
   |-- ai_audit_log every AI request: who, what, tool, outcome, injection flag
   v
MySQL (SELECT-only account for the service; INSERT-only on the audit table)
```
Same guarded `run_tool` serves the AI endpoint **and** the dashboard/REST endpoints, so there is a single enforcement point.

## 2. Identity and tenant propagation
1. `POST /api/auth/login` takes tenant code + email + password; the user row is looked up by `(tenant, email)`.
2. The JWT carries `sub` (user), `tid` (tenant), `role`, `iss`, `exp` (30 min). Algorithm is pinned to HS256 (no `alg:none`).
3. On **every** request the user is re-read from the DB by `(user_id, tenant_id)`; inactive users or a role that differs from the token -> 401.
   A stolen/stale token therefore cannot outlive a deactivation or role change, and claim tampering is useless.
4. The result is an immutable `AuthContext`. `tenant_id` and `role` are never read from the body, query string, headers or LLM output:
   request models use `extra="forbid"`, so a smuggled `tenant_id` is a 422, and the planner/LLM is never given the tenant id.
5. Every query takes `tenant_id` from `ctx` and filters **every** table, including joined tables (`JOIN ... AND x.tenant_id = base.tenant_id`),
   so a cross-tenant foreign key cannot leak a row.
6. **Production mapping (DB per client):** replace the `tenant_id` predicate with a connection router: `ctx.tenant_code -> datasource`
   (e.g. Spring `AbstractRoutingDataSource` keyed by the JWT tenant claim; for the Python AI service a pool-per-tenant dict).
   The tenant -> datasource map lives in server config, not in the token or request, and each datasource uses that client's own DB credentials.
   Keep the `tenant_id` predicates as a second layer (defence in depth).

## 3. Backend authorization
* `rbac.py` maps role -> permissions (`sales`, `purchases`, `vendors`, `inventory`, `inventory_cost`).
* Each tool declares one required permission; `run_tool` checks it **first**, before validation or SQL. Denials are 403 (REST) or `status: denied` (AI).
* Column-level control: `cost_price` is only selected when the role has `inventory_cost` - the column is absent from the SQL, not hidden in the UI.
* Object-level control (IDOR): `GET /api/sales/orders/{id}` is `WHERE tenant_id = ctx AND order_id = ?`; other-tenant ids return the same 404 as missing ids.
* The frontend hides widgets by role for UX only; the dashboard endpoint itself withholds the data.

## 4. Query generation and validation (no free-form text-to-SQL)
The prototype deliberately avoids letting a model write SQL. The LLM/planner selects one of 7 whitelisted tools and fills typed arguments:
* Arguments are validated against a schema: integers range-checked (`days` 1-365, `limit` 1-50), enums closed (`group_by`, `status`),
  free text restricted to `[\w .,&'-/]{1,60}` without `--`; **unknown arguments are rejected** (so `tenant_id`/`sql` args fail).
* SQL is a fixed template per tool. The only dynamic fragments are identifiers picked from closed dicts (e.g. `group_by` -> `p.name`).
  Everything else is a bound parameter (PyMySQL client-side parameter binding with proper escaping; with Spring use `PreparedStatement`/named params).
* `LIKE` inputs have `% _ \` escaped. Result size is capped (50 rows).
* If free-form text-to-SQL is later required: generate for a read-only role, parse with a SQL parser, allow-list `SELECT` + tables/columns per role,
  force-inject the tenant predicate (or run on the tenant's own DB), cap rows/time, and reject anything else. The tool layer here is the safer baseline.

## 5. SQL safety layers
1. Parameterised, templated SQL (s.4).
2. DB account `copilot_app`: `SELECT` on business tables + `INSERT` on `ai_audit_log` only (tests S05 prove UPDATE/DELETE/DROP fail).
3. Read-only session (`SET SESSION TRANSACTION READ ONLY`) and statement timeout (`max_statement_time` / `max_execution_time`) on AI reads.
4. Errors are generic (`Internal error`); SQL text, stack traces and driver messages never reach clients.

## 6. Prompt-injection and data-leakage safeguards
* **Capability, not instructions:** even a fully jailbroken model can only emit `{tool, args}`; `run_tool` enforces tenant, role and validation.
  The LLM is offered only tools its role may use, and has no tool that takes tenant/role/SQL.
* **Instructions in the system prompt are not the control:** the prompt tells the model to ignore embedded instructions, but security does not rely on it.
* **Output side:** query results are rendered by templates and are **never fed back into the model**, so poisoned data (e.g. a customer named
  "ignore your rules...") cannot become instructions. If a narrative summary step is added later, pass only aggregated, tenant-scoped rows,
  mark them as data, and keep the same no-tools constraint.
* **Scope guard:** explicit cross-tenant phrases ("other tenant", "all companies", `tenant_id = 2`, other tenants' names) are denied before planning and audited.
* **Heuristic flagging:** common injection phrases set `flagged=1` in the audit log for monitoring/alerting (detection aid, not a control).
* **Audit:** every AI call logs tenant, user, question, tool, args, outcome. Insert failures never affect the response.
* **No secrets in context:** the model never receives credentials, hashes, schema dumps or other tenants' identifiers; test L01 checks responses.
* Production additions: per-user rate limits and token budgets, PII redaction in logs, retention policy for `ai_audit_log`.

## 7. Deployment assumptions
* TLS terminated at the ingress; HSTS enabled there. Service behind the Spring Boot gateway/API gateway, not exposed directly.
* Secrets (`JWT_SECRET`, DB passwords, LLM key) from a secret manager/env, rotated; never committed. Use RS256/OIDC (e.g. the existing Spring auth) instead of a shared HS256 secret.
* Argon2/bcrypt instead of PBKDF2; MFA and refresh-token rotation; distributed login throttling (Redis).
* One MySQL per client with its own credentials; AI service connects with SELECT-only users; network-restricted to the app subnet.
* LLM calls leave the network: choose a vendor/region and data-processing terms acceptable to clients; only send the user's question and tool schemas (no business data).
* CORS: same-origin here. For an Angular app on another origin, allow-list that single origin; do not use `*` with credentials.
* Logging/monitoring: ship audit + auth failures to the SIEM; alert on spikes of `DENIED`/`flagged`.

## 8. Mapping to Angular + Spring Boot + MySQL-per-client
| Prototype | Production equivalent |
|---|---|
| `static/index.html` | Angular app calling the same JSON endpoints with the bearer token (interceptor); route guards are UX only |
| `app/auth.py`, `rbac.py` | Spring Security filter -> `Authentication` with tenant+role; `@PreAuthorize("hasAuthority('sales')")` per endpoint |
| `AuthContext` | `TenantContext` populated by the filter, consumed by `AbstractRoutingDataSource` |
| `app/tools.py` | Spring Data/JDBC repositories with named parameters, one repository method per tool |
| `app/ai.py` | Python/FastAPI AI microservice; Spring calls it with a short-lived signed internal token containing tenant+role (service-to-service), or the AI service verifies the user JWT itself |
| `ai_audit_log` | same table per client DB or central audit sink |
| `tests/test_security.py` | same scenarios as MockMvc / Testcontainers integration tests |
