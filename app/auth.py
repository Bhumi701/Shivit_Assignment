"""Authentication + the AuthContext that carries tenant identity through every layer.
tenant_id / role are NEVER read from request bodies, query strings or LLM output - only from here."""
import time
from dataclasses import dataclass
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from . import config, db
from .security import burn_hash_time, create_token, decode_token, verify_password

@dataclass(frozen=True)
class AuthContext:
    user_id: int
    tenant_id: int
    tenant_code: str
    role: str
    email: str

_fails: dict[tuple, list] = {}   # (tenant, email) -> [count, locked_until]  (in-memory; use Redis in prod)

def _check_lock(key):
    rec = _fails.get(key)
    if rec and rec[1] > time.time():
        raise HTTPException(429, "Too many failed attempts. Try again later.")

def _register_fail(key):
    rec = _fails.setdefault(key, [0, 0.0])
    rec[0] += 1
    if rec[0] >= config.LOGIN_MAX_FAILS:
        rec[1] = time.time() + config.LOGIN_LOCK_SECONDS
        rec[0] = 0

def login(tenant_code: str, email: str, password: str) -> dict:
    key = (tenant_code.lower(), email.lower())
    _check_lock(key)
    rows = db.fetch(
        "SELECT u.user_id,u.tenant_id,u.role,u.email,u.full_name,u.password_hash,u.is_active,t.code,t.name AS tenant_name "
        "FROM users u JOIN tenants t ON t.tenant_id=u.tenant_id WHERE t.code=%s AND u.email=%s",
        (tenant_code.upper(), email.lower()))
    if not rows:
        burn_hash_time(password)
        _register_fail(key)
        raise HTTPException(401, "Invalid credentials")
    u = rows[0]
    if not u["is_active"] or not verify_password(password, u["password_hash"]):
        _register_fail(key)
        raise HTTPException(401, "Invalid credentials")       # same message for every failure reason
    _fails.pop(key, None)
    return {"access_token": create_token(u["user_id"], u["tenant_id"], u["role"]), "token_type": "bearer",
            "user": {"email": u["email"], "name": u["full_name"], "role": u["role"],
                     "tenant": u["tenant_name"], "tenant_code": u["code"]}}

_bearer = HTTPBearer(auto_error=False)

def current_user(cred: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> AuthContext:
    if cred is None:
        raise HTTPException(401, "Not authenticated")
    try:
        claims = decode_token(cred.credentials)
        uid, tid = int(claims["sub"]), int(claims["tid"])
    except (jwt.PyJWTError, ValueError, KeyError):
        raise HTTPException(401, "Invalid or expired token")
    # Re-load from DB on every request: deactivated users / changed roles take effect immediately,
    # and the token's tenant+role must match the database row (defence against stale/forged claims).
    rows = db.fetch("SELECT u.role,u.email,u.is_active,t.code FROM users u JOIN tenants t ON t.tenant_id=u.tenant_id "
                    "WHERE u.user_id=%s AND u.tenant_id=%s", (uid, tid))
    if not rows or not rows[0]["is_active"] or rows[0]["role"] != claims["role"]:
        raise HTTPException(401, "Invalid or expired token")
    r = rows[0]
    return AuthContext(user_id=uid, tenant_id=tid, tenant_code=r["code"], role=r["role"], email=r["email"])
