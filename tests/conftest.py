import os, tempfile
os.environ.update(APP_ENV="development", SECRET_KEY="t" * 40, NEBIUS_API_KEY="nk", TAVILY_API_KEY="tk", 
                  ADMIN_EMAIL="", ADMIN_PASSWORD="", NEBIUS_FALLBACK_MODEL="", DATABASE_PATH=os.path.join(tempfile.mkdtemp(), "t.db"))
import httpx, pytest
from fastapi.testclient import TestClient
from app import db, gateway, main, security
from tests import stub

PW = "violet lantern orbit cup"
security.N, security.P = 2 ** 10, 1        # fast hashing for tests only


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(gateway, "transport", httpx.MockTransport(stub.handler))
    monkeypatch.setattr(gateway, "sleep", lambda s: None)
    stub.reset(); security._hits.clear()
    for s in gateway._state.values():
        s.update(failures=0, until=0.0)
    db.init()
    with db.write() as c:
        for t in ("sessions", "users", "api_keys", "events", "requests", "policies", "approved", "code_words", "audit", "visits", "addresses"):
            c.execute(f"DELETE FROM {t}")
        for role in ("viewer", "analyst", "admin"):
            c.execute("INSERT INTO users(email,name,role,password,created) VALUES(?,?,?,?,0)", (f"{role}@example.com", role, role, security.hash_password(PW)))
        c.execute("DELETE FROM sites"); c.execute("DELETE FROM data_rules"); c.execute("PRAGMA user_version=0")
        c.execute("INSERT INTO approved VALUES('ChatGPT','business')")
        c.execute("INSERT INTO code_words VALUES('Project Heron')")
    db.init()
    with TestClient(main.app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def login(server):
    def go(role):
        c = TestClient(main.app, raise_server_exceptions=False)
        r = c.post("/api/session", json={"email": f"{role}@example.com", "password": PW})
        c.headers["x-csrf-token"] = r.json()["csrf"]
        return c
    return go
