import os

DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "copilot_app")          # least-privilege account (SELECT + INSERT audit only)
DB_PASSWORD = os.getenv("DB_PASSWORD", "copilot_app_pw")
DB_NAME = os.getenv("DB_NAME", "shivizer_copilot")

# MUST be overridden outside local dev (min 32 chars). Never commit real secrets.
JWT_SECRET = os.getenv("JWT_SECRET", "dev-only-secret-change-me-0123456789abcdef")
JWT_ISSUER = "shivizer-copilot"
JWT_TTL_MINUTES = int(os.getenv("JWT_TTL_MINUTES", "30"))

# LLM (optional). No key -> deterministic rule-based planner is used (offline demo + CI tests).
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "claude-sonnet-4-6")
PLANNER = os.getenv("PLANNER", "auto")   # auto | llm | rules

MAX_QUESTION_CHARS = 500
MAX_ROWS = 50
LOGIN_MAX_FAILS = 5
LOGIN_LOCK_SECONDS = 60
