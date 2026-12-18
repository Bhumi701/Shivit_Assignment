import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app

PW = "Demo@12345"

@pytest.fixture(scope="session", autouse=True)
def _db_ready():
    try:
        db.fetch("SELECT COUNT(*) AS n FROM tenants")
    except Exception as e:   # pragma: no cover
        pytest.exit(f"Database not reachable/seeded - run schema.sql and seed_data.sql first ({e})", returncode=2)

@pytest.fixture(scope="session")
def client():
    return TestClient(app)

@pytest.fixture(scope="session")
def login(client):
    cache = {}
    def _login(role, tenant="acme"):
        key = (role, tenant)
        if key not in cache:
            r = client.post("/api/auth/login", json={"tenant": tenant.upper(), "email": f"{role}@{tenant}.test", "password": PW})
            assert r.status_code == 200, r.text
            cache[key] = {"Authorization": "Bearer " + r.json()["access_token"]}
        return cache[key]
    return _login
