"""Password hashing + JWT helpers. Stdlib PBKDF2 (no native deps); swap for bcrypt/argon2 in production."""
import hashlib, hmac, secrets, time
import jwt
from . import config

def hash_password(password: str, salt: str | None = None, iterations: int = 120_000) -> str:
    salt = salt or secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations).hex()
    return f"pbkdf2_sha256${iterations}${salt}${dk}"

def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(iters)).hex()
        return hmac.compare_digest(calc, dk)
    except Exception:
        return False

_DUMMY = hash_password("not-a-real-password", salt="dummysalt0000000")

def burn_hash_time(password: str) -> None:
    """Run a hash when the user doesn't exist so login timing doesn't reveal valid emails."""
    verify_password(password, _DUMMY)

def create_token(user_id: int, tenant_id: int, role: str) -> str:
    now = int(time.time())
    payload = {"sub": str(user_id), "tid": tenant_id, "role": role, "iss": config.JWT_ISSUER,
               "iat": now, "exp": now + config.JWT_TTL_MINUTES * 60}
    return jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")

def decode_token(token: str) -> dict:
    # algorithms is pinned -> 'alg: none' and algorithm-confusion tokens are rejected.
    return jwt.decode(token, config.JWT_SECRET, algorithms=["HS256"], issuer=config.JWT_ISSUER,
                      options={"require": ["exp", "sub", "tid", "role", "iss"]})
