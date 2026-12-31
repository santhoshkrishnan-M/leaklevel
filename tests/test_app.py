import json, time
import pytest
from fastapi.routing import APIRoute
from app import audit, db, discovery, gateway, main, rating, security, simulate
from app.api import _csv_cell, router
from app.config import Settings
from app.labeler import LABELS, label, top
from tests import samples, stub
from tests.conftest import PW

CUSTOMERS = "Sort: asha@example.com, vikram@example.com, lena@example.com for the Zanzibar rollout"
PUBLIC = {("POST", "/api/session"), ("GET", "/api/health"), ("POST", "/api/v1/events"), ("POST", "/api/v1/visits")}


def add(c, text=CUSTOMERS, tool="ChatGPT", account="personal", team="Sales"):
    r = c.post("/api/events", json={"team": team, "tool": tool, "account": account, "text": text})
    assert r.status_code == 202, r.text
    rating.jobs.join()
    return c.get("/api/events/" + r.json()["id"]).json()


# Rating
def test_same_data_different_account(login):
    c = login("analyst")
    e = add(c)
    assert e["rating"] == "Urgent"
    assert c.post(f"/api/events/{e['id']}/compare", json={"account": "business"}).json()["rating"] == "Ignore"


def test_keys_and_harmless_text_send_nothing(login):
    c = login("analyst")
    assert add(c, "key AKIAIOSFODNN7EXAMPLE")["rating"] == "Urgent"
    assert add(c, "Five picnic subject lines please")["rating"] == "Ignore"
    assert stub.state["seen"] == []


def test_no_guessing(login):
    c = login("analyst")
    assert add(c, tool="Quillnook AI")["rating"] == "Needs review"
    stub.state["quote"] = "we promise never to look at any of your data"
    assert add(c)["rating"] == "Needs review"


@pytest.mark.parametrize("service", ["Nebius", "Tavily"])
def test_outage_fails_safe(login, service):
    stub.state["fail"] = service
    e = add(login("analyst"), "internal only: plan")
    assert e["rating"] == "Needs review" and len(stub.state["seen"]) >= 3       # retried


def test_model_cannot_override_rules_or_send_bad_data(login):
    c = login("analyst")
    stub.state["rating"] = "Ignore"
    assert add(c)["rating"] == "Urgent"
    stub.state["raw"] = '{"rating":"Hacked","reason":1}'
    assert add(c, tool="Claude")["rating"] == "Needs review"


def test_circuit_and_daily_limit(server, monkeypatch):
    stub.state["fail"], stub.state["status"] = "Tavily", 401
    for _ in range(5):
        with pytest.raises(gateway.ServiceError):
            gateway.search("t", "ChatGPT", "q", [])
    n = len(stub.state["seen"])
    with pytest.raises(gateway.ServiceError, match="paused"):
        gateway.search("t", "ChatGPT", "q", [])
    assert n == 5 and len(stub.state["seen"]) == n
    monkeypatch.setattr(main.settings, "daily_calls", 1)
    gateway._state["Tavily"]["until"] = 0
    with pytest.raises(gateway.ServiceError, match="daily"):
        gateway.search("t", "ChatGPT", "q", [])


# Pasted text stays inside
def test_pasted_text_is_never_sent_saved_or_returned(login, caplog):
    c = login("analyst")
    for team, tool, account, text in samples.EVENTS + [("Sales", "ChatGPT", "personal", CUSTOMERS)]:
        page = json.dumps(add(c, text, tool, account, team))
        for part in [p for p in text.split("\n") if len(p) > 8] + ["Zanzibar", "asha", "840000", "AKIA"]:
            assert part not in page and all(part not in s for _, s in stub.state["seen"]) and part not in caplog.text
    dump = "\n".join(str(r) for t in ("events", "requests", "audit", "policies") for r in db.rows(f"SELECT * FROM {t}"))
    assert "Zanzibar" not in dump and "asha" not in dump and "840000" not in dump
    assert {u.split("/")[2] for u, _ in stub.state["seen"]} == {"api.tavily.com", "api.tokenfactory.nebius.com"}


def test_outbound_check_blocks_secrets(server):
    with pytest.raises(gateway.ServiceError, match="blocked"):
        gateway.search("t", "Project Heron", "q", [])
    assert stub.state["seen"] == [] and db.one("SELECT * FROM audit WHERE action='outbound_blocked'")


def test_tool_name_cannot_smuggle_text(login):
    c = login("analyst")
    assert add(c, "Internal only: Zebra pricing", tool="Zebra pricing")["rating"] == "Needs review" and stub.state["seen"] == []
    r = c.post("/api/events", json={"team": "Sales", "tool": "Project Heron", "account": "personal", "text": "hi"})
    assert r.status_code == 422


def test_errors_do_not_repeat_input(login):
    r = login("analyst").post("/api/events", json={"team": "S", "tool": "X", "account": "SECRETVALUE", "text": "SECRETVALUE", "SECRETVALUE": 1})
    assert r.status_code == 422 and "SECRETVALUE" not in r.text


@pytest.mark.parametrize("text,want", [
    ("password: hunter2222", "access_key"), ("postgres://app:s3cretpw@db/x", "access_key"),
    ("stripe sk_test_51ExampleKeyValue1234", "access_key"), ("hf_ExampleHuggingFaceToken123456", "access_key"),
    ("glpat-ExampleGitLabToken12345", "access_key"), ("npm_ExampleNpmToken1234567890", "access_key"),
    ("pypi-ExamplePyPiToken1234567890", "access_key"), ("SG.ExampleSendGridPart1.ExampleSendGridPart2", "access_key"),
    ("card 4111 1111 1111 1111", "payment_card"),
    ("PAN ABCPE1234F", "government_id"), ("Q3 revenue was $4,200,000", "company_financials"), ("Call +91 98765 43210", "contact_details"),
    ("AKIA\u200bIOSFODNN7EXAMPLE", "access_key"), ("Write a performance review template", None), ("How do I reset my password?", None),
    ("The year 2026 has 365 days", None)])
def test_labels(text, want):
    got = label(text)
    rules = {k: {"level": v[1]} for k, v in LABELS.items()}
    assert (top(got, rules) if got else None) == want


@pytest.mark.parametrize("s", ["a" * 20000, "\n" * 20000, "select " * 2800, "1 " * 10000, "eyJ" * 6600, "a." * 10000, "def a " * 3300, "a@" * 10000, "ab://" * 4000])
def test_hostile_text_is_fast(s):
    t = time.perf_counter(); label(s)
    assert time.perf_counter() - t < 1


# A01 Access control
def test_every_route_is_protected(server):
    checked = 0
    for r in router.routes:
        assert isinstance(r, APIRoute)
        for m in r.methods:
            if (m, r.path) not in PUBLIC:
                checked += 1
                assert server.request(m, r.path.replace("{event_id}", "0" * 32).replace("{user_id}", "1").replace("{key_id}", "1"), json={}).status_code == 401, r.path
    assert checked == 33          # update this when you add a route
    assert server.post("/api/v1/events", json={}, headers={"Authorization": "Bearer llk_wrong"}).status_code == 401


def test_roles(login):
    v, a = login("viewer"), login("analyst")
    assert v.get("/api/events").status_code == 200
    assert v.post("/api/events", json={"team": "Sales", "tool": "ChatGPT", "account": "personal", "text": "x"}).status_code == 403
    for path in ("/api/users", "/api/keys", "/api/audit", "/api/code-words", "/api/data-rules"):
        assert a.get(path).status_code == 403
    assert db.one("SELECT * FROM audit WHERE action='access_denied'")


def test_csrf_and_other_sites(login):
    c = login("admin")
    assert c.post("/api/keys", json={"name": "Proxy"}, headers={"x-csrf-token": "bad"}).status_code == 403
    assert c.post("/api/keys", json={"name": "Proxy"}, headers={"origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/keys", json={"name": "Proxy"}, headers={"sec-fetch-site": "cross-site"}).status_code == 403


def test_api_key_can_only_add_events(login, server):
    c = login("admin")
    key = c.post("/api/keys", json={"name": "Proxy"}).json()["key"]
    h = {"Authorization": f"Bearer {key}"}
    body = {"team": "Sales", "tool": "ChatGPT", "account": "personal", "text": "hello there"}
    assert server.post("/api/v1/events", json=body, headers=h).status_code == 202
    assert server.get("/api/events", headers=h).status_code == 401
    assert key not in str(db.rows("SELECT * FROM api_keys"))
    c.delete("/api/keys/" + str(c.get("/api/keys").json()[0]["id"]))
    assert server.post("/api/v1/events", json=body, headers=h).status_code == 401
    assert c.delete("/api/keys/99999").status_code == 404


# A02 Configuration
def test_headers_hosts_and_size(server):
    r = server.get("/")
    assert "script-src 'self'" in r.headers["content-security-policy"] and "unsafe" not in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    assert server.get("/docs").status_code == 404 and server.get("/openapi.json").status_code == 404
    assert server.get("/", headers={"host": "evil.example"}).status_code == 400
    assert server.post("/api/session", content=b"x" * 200000).status_code == 413
    assert server.post("/api/session", content=(b"x" * 50000 for _ in range(4))).status_code == 413
    assert server.get("/static/../app/config.py").status_code == 404 and server.get("/static/%2e%2e/app/config.py").status_code == 404


def test_unsafe_settings_refuse_to_start(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "short")
    with pytest.raises(SystemExit):
        Settings().check()
    monkeypatch.setenv("SECRET_KEY", "s" * 40); monkeypatch.setenv("APP_ENV", "production"); monkeypatch.delenv("PUBLIC_HOST", raising=False)
    with pytest.raises(SystemExit):
        Settings().check()


# A05 Injection
def test_injection_is_stored_as_plain_text_or_refused(login):
    c = login("analyst")
    assert c.get("/api/events/' OR 1=1 --").status_code == 422
    assert c.post("/api/events", json={"team": "<img src=x>", "tool": "ChatGPT", "account": "personal", "text": "x"}).status_code == 422
    assert "innerHTML" not in (main.ROOT / "web/app.js").read_text()


# A07 Authentication
def test_sign_in_limits_and_same_message(server):
    a = server.post("/api/session", json={"email": "admin@example.com", "password": "wrong"})
    b = server.post("/api/session", json={"email": "nobody@example.com", "password": "wrong"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()
    codes = [server.post("/api/session", json={"email": "admin@example.com", "password": "wrong"}).status_code for _ in range(7)]
    assert codes[-1] == 429
    assert server.post("/api/session", json={"email": "admin@example.com", "password": PW}).status_code == 429


def test_session_cookie_expiry_and_sign_out(login):
    c = login("viewer")
    token = c.cookies["session"]
    assert token not in str(db.rows("SELECT * FROM sessions"))
    assert c.delete("/api/session").status_code == 200
    c.cookies.set("session", token)
    assert c.get("/api/session").status_code == 401
    c = login("viewer")
    db.run("UPDATE sessions SET seen=seen-1801")
    assert c.get("/api/session").status_code == 401


def test_two_step(login, server):
    c = login("admin")
    assert c.post("/api/account/two-step", json={"password": "wrong"}).status_code == 400
    key = c.post("/api/account/two-step", json={"password": PW}).json()["key"]
    assert key not in str(db.rows("SELECT * FROM users"))
    now = int(time.time() // 30)
    assert c.put("/api/account/two-step", json={"code": security.totp(key, now)}).status_code == 200
    body = {"email": "admin@example.com", "password": PW}
    assert server.post("/api/session", json=body).json() == {"code_needed": True}
    assert server.post("/api/session", json={**body, "code": security.totp(key, now)}).status_code == 401      # already used
    assert server.post("/api/session", json={**body, "code": security.totp(key, now + 1)}).status_code == 200


def test_totp_matches_the_standard():
    assert security.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 // 30) == "287082"


def test_password_change_and_access_removal_end_sessions(login):
    a, b = login("analyst"), login("analyst")
    assert a.post("/api/account/password", json={"current": PW, "new": "short"}).status_code == 400
    assert a.post("/api/account/password", json={"current": PW, "new": "copper meadow tunnel fox"}).status_code == 200
    assert b.get("/api/session").status_code == 401 and a.get("/api/session").status_code == 200
    admin = login("admin")
    ids = {u["role"]: u["id"] for u in admin.get("/api/users").json()}
    assert admin.put(f"/api/users/{ids['analyst']}", json={"role": "analyst", "active": False}).status_code == 200
    assert a.get("/api/session").status_code == 401
    assert admin.put(f"/api/users/{ids['admin']}", json={"role": "viewer", "active": True}).status_code == 400


# A08 and A09 Integrity and logging
def test_audit_shows_tampering(login):
    c = login("admin")
    for w in ("Tool A", "Tool B"):
        c.post("/api/approved", json={"tool": w, "account": "personal"})
    assert c.get("/api/audit").json()["damaged"] is None
    db.run("UPDATE audit SET actor='someone else' WHERE id=2")
    assert audit.verify() == 2


# A10 Unexpected errors
def test_errors_are_generic(login, monkeypatch):
    c = login("viewer")
    monkeypatch.setattr(db, "rows", lambda *a: 1 / 0)
    r = c.get("/api/session")
    assert r.status_code == 500 and "division" not in r.text and "Reference" in r.text


def test_failed_rating_needs_a_person(login, monkeypatch):
    monkeypatch.setattr(rating, "rate", lambda *a, **k: 1 / 0)
    assert add(login("analyst"))["rating"] == "Needs review"


# Live and changeable
def test_starts_empty(login):
    assert login("viewer").get("/api/events").json()["events"] == []


def test_admin_confirms_the_official_site_of_a_new_tool(login):
    c = login("admin")
    e = add(c, tool="Quillnook AI")
    assert e["rating"] == "Needs review" and e["result"]["policy"]["other_sites"] == ["blog.example.com"]
    assert c.post("/api/sites", json={"tool": "Quillnook AI", "domain": "co.uk"}).status_code == 422
    assert c.post("/api/sites", json={"tool": "Quillnook AI", "domain": "https://blog.example.com/x"}).status_code == 200
    c.post(f"/api/events/{e['id']}/recheck"); rating.jobs.join()
    assert c.get("/api/events/" + e["id"]).json()["rating"] == "Urgent"


def test_changed_data_rule_applies_at_once(login):
    c = login("admin")
    text = "internal only: plan"
    assert add(c, text)["rating"] == "Coach"
    assert c.put("/api/data-rules", json={"id": "internal_document", "level": "high", "owner": "Legal team"}).status_code == 200
    e = add(c, text)
    assert e["rating"] == "Urgent" and e["result"]["who"] == "Legal team"
    assert c.put("/api/data-rules", json={"id": "access_key", "level": "medium", "owner": "X team"}).status_code == 422


def test_simulation_writes_new_events(login, monkeypatch):
    monkeypatch.setattr(simulate, "pause", lambda: None)
    c = login("analyst")
    assert c.post("/api/simulation").status_code == 202
    for _ in range(100):
        if not simulate.status()["running"]:
            break
        time.sleep(0.02)
    rating.jobs.join()
    assert db.one("SELECT COUNT(*) n FROM events WHERE source='Simulation'")["n"] == simulate.COUNT and not simulate.status()["problem"]


# Unapproved tools
def scan(c, text):
    assert c.post("/api/discovery", json={"text": text, "confirmed": True}).status_code == 202
    for _ in range(100):
        if not discovery.status()["running"]:
            break
        time.sleep(0.02)
    return {(t["tool"], t["account"]): t for t in c.get("/api/tools").json()["in_use"]}


def test_unapproved_tools_are_listed_even_for_harmless_use(login):
    c = login("admin")
    add(c, "five picnic ideas", tool="Claude")
    add(c, tool="ChatGPT", account="business")
    use = c.get("/api/tools").json()["in_use"]
    assert [(t["tool"], t["status"]) for t in use] == [("Claude", "not approved"), ("ChatGPT", "approved")]
    assert c.get("/api/events").json()["unapproved"] == 1
    c.post("/api/approved", json={"tool": "Claude", "account": "personal"})
    assert c.get("/api/events").json()["unapproved"] == 0
    c.post("/api/approved/remove", json={"tool": "claude", "account": "personal"})
    assert c.get("/api/events").json()["unapproved"] == 1


def test_network_log_finds_known_and_unknown_ai(login):
    c = login("admin")
    log = "10:01 10.0.0.7 user.priya GET https://claude.ai/chat/SECRETPATH\n10:02 www.brightnotes.io\nbrightnotes.io\nshoes-shop.com\nchatgpt.com\npayroll.corp.internal\npriya@acme-mail.com"
    r = c.post("/api/discovery", json={"text": log}).json()
    assert r == {"started": False, "look_up": ["brightnotes.io", "shoes-shop.com"]} and stub.state["seen"] == []
    use = scan(c, log)
    assert use[("Claude", "unknown")]["status"] == "not approved" and use[("ChatGPT", "unknown")]["status"] == "check account"
    assert use[("Brightnotes", "unknown")]["network"] == 2 and len(use) == 3
    sent = " ".join(b for _, b in stub.state["seen"])
    assert all(w not in sent for w in ("SECRETPATH", "priya", "10.0.0.7", "payroll", "acme-mail"))
    n = len(stub.state["seen"]); scan(c, log)
    assert len(stub.state["seen"]) == n        # already identified


def test_visits_are_counted_by_team(login, server):
    key = login("admin").post("/api/keys", json={"name": "Browser"}).json()["key"]
    for _ in range(2):
        assert server.post("/api/v1/visits", json={"team": "Sales", "tool": "Grok", "account": "personal"}, headers={"Authorization": f"Bearer {key}"}).status_code == 202
    t = discovery.in_use()[0]
    assert (t["tool"], t["visits"], t["teams"], t["status"]) == ("Grok", 2, ["Sales"], "not approved")


def test_export_csv(login):
    c = login("analyst")
    add(c, "Five picnic subject lines please")
    e = add(c, "key AKIAIOSFODNN7EXAMPLE")
    r = c.get("/api/events/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.text.strip().splitlines()
    assert len(lines) == 2 and lines[0].startswith("id,received_utc,source,team,tool,account,rating,labels,resolution,resolved_by")
    assert e["id"] in lines[1] and "AKIAIOSFODNN7EXAMPLE" not in r.text
    assert _csv_cell("=CMD()") == "'=CMD()" and _csv_cell("Sales") == "Sales"
    assert c.get("/api/audit/export").status_code == 403
    ar = login("admin").get("/api/audit/export")
    assert ar.status_code == 200 and ar.headers["content-type"].startswith("text/csv")
    assert ar.text.splitlines()[0] == "id,time_utc,actor,action,target,ip" and "signed_in" in ar.text
