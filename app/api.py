"""All API routes. Every route states the role it needs."""
import base64, csv, io, json, re, secrets, time, uuid
from datetime import datetime, timezone
from typing import Annotated, Literal
import segno
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from . import audit, db, discovery, gateway, policy, rating, simulate
from .config import settings
from .labeler import LABELS, clean, label
from .security import (LIFETIME, api_key, client_ip, cookie_name, csrf, digest, encrypt, hash_password, limit, need,
                       new_api_key, password_problem, start_session, use_totp, verify_password, waste_time)

router = APIRouter(prefix="/api")
Viewer, Analyst, Admin = (Annotated[dict, Depends(need(r))] for r in ("viewer", "analyst", "admin"))
Account = Literal["personal", "business"]
Role = Literal["viewer", "analyst", "admin"]


def _name(v):
    v = " ".join(v.split())
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .+&'()/-]{1,59}", v) or label(v):
        raise ValueError("Use a plain name")
    return v


def _email(v):
    v = v.strip().lower()
    if not re.fullmatch(r"[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63}){1,4}", v):
        raise ValueError("Enter an email address")
    return v


Name, Email = Annotated[str, AfterValidator(_name)], Annotated[str, AfterValidator(_email)]
EventId = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# Sign-in
class SignIn(Strict):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)
    code: str = Field(default="", max_length=8)


@router.post("/session")
def sign_in(b: SignIn, request: Request, response: Response):
    ip, email = client_ip(request), b.email.strip().lower()
    known = email if db.one("SELECT 1 x FROM users WHERE email=?", email) else "unknown account"
    try:
        limit(f"in:{ip}", 40, 900)
        limit(f"in:{ip}:{digest(email)}", 6, 900)
        limit(f"in:{digest(email)}", 60, 3600)
    except HTTPException:
        audit.record(known, "sign_in_blocked", "", ip)
        raise
    u = db.one("SELECT * FROM users WHERE email=? AND active=1", email)
    good = verify_password(b.password, u["password"]) if u else bool(waste_time(b.password))
    if good and u["totp_on"]:
        if not b.code:
            return {"code_needed": True}
        good = use_totp(u, b.code.replace(" ", ""))
    if not good:
        audit.record(known, "sign_in_failed", "", ip)
        raise HTTPException(401, "The email, password or code is wrong.")
    token = start_session(u["id"])
    response.set_cookie(cookie_name(), token, max_age=LIFETIME, httponly=True, samesite="strict", secure=settings.production, path="/")
    audit.record(email, "signed_in", "", ip)
    return {"csrf": csrf(token)}


@router.get("/session")
def me(u: Viewer, request: Request):
    return {"email": u["email"], "name": u["name"], "role": u["role"], "two_step": bool(u["totp_on"]), "csrf": csrf(request.cookies[cookie_name()])}


@router.delete("/session")
def sign_out(u: Viewer, request: Request, response: Response):
    db.run("DELETE FROM sessions WHERE token_hash=?", u["token_hash"])
    response.delete_cookie(cookie_name(), path="/", secure=settings.production, httponly=True, samesite="strict")
    audit.record(u["email"], "signed_out", "", client_ip(request))
    return {"ok": True}


def confirm(u, password):
    limit(f"confirm:{u['id']}", 6, 900)
    if not verify_password(password, u["password"]):
        raise HTTPException(400, "The current password is wrong.")


class NewPassword(Strict):
    current: str = Field(max_length=128)
    new: str = Field(max_length=200)


@router.post("/account/password")
def change_password(b: NewPassword, u: Viewer, request: Request):
    confirm(u, b.current)
    if problem := password_problem(b.new, u["email"]):
        raise HTTPException(400, problem)
    db.run("UPDATE users SET password=? WHERE id=?", hash_password(b.new), u["id"])
    db.run("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", u["id"], u["token_hash"])
    audit.record(u["email"], "password_changed", "", client_ip(request))
    return {"ok": True}


class Password(Strict):
    password: str = Field(max_length=128)


class Code(Strict):
    code: str = Field(pattern=r"^\d{6}$")


@router.post("/account/two-step")
def two_step_begin(b: Password, u: Viewer):
    confirm(u, b.password)
    if u["totp_on"]:
        raise HTTPException(400, "Two-step sign-in is already on.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    db.run("UPDATE users SET totp=?, totp_step=0 WHERE id=?", encrypt(secret), u["id"])
    uri = f"otpauth://totp/LeakLevel:{u['email']}?secret={secret}&issuer=LeakLevel"
    return {"key": secret, "qr": segno.make(uri).svg_data_uri(scale=5, border=2)}


@router.put("/account/two-step")
def two_step_finish(b: Code, u: Viewer, request: Request):
    limit(f"confirm:{u['id']}", 6, 900)
    if not u["totp"] or u["totp_on"] or not use_totp({**u, "totp": u["totp"]}, b.code):
        raise HTTPException(400, "That code is wrong or has expired. Try the next one.")
    db.run("UPDATE users SET totp_on=1 WHERE id=?", u["id"])
    db.run("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", u["id"], u["token_hash"])
    audit.record(u["email"], "two_step_on", "", client_ip(request))
    return {"ok": True}


# Events
class NewEvent(Strict):
    team: Name
    tool: Name
    account: Account
    text: str = Field(min_length=1, max_length=20000)


def add_event(b: NewEvent, source):
    """Label the text, then let it go. Only labels and a length are saved."""
    words = [r["word"] for r in db.rows("SELECT word FROM code_words")]
    if label(b.tool, words) or label(b.team, words):
        raise HTTPException(422, "Check these fields: team, tool")
    labels, tool = label(b.text, words), policy.known(b.tool) or b.tool
    # A tool name we don't know could hold words from the text, so it must not leave the company.
    lookup = bool(policy.known(tool)) or tool.lower() not in " ".join(clean(b.text).lower().split())
    event_id = uuid.uuid4().hex
    db.run("INSERT INTO events(id,source,team,tool,account,labels,characters,lookup,received) VALUES(?,?,?,?,?,?,?,?,?)",
           event_id, source, b.team, tool, b.account, json.dumps(labels), len(b.text), lookup, time.time())
    rating.jobs.put((event_id, False))
    return event_id


@router.post("/v1/events", status_code=202)
def ingest(b: NewEvent, k: Annotated[dict, Depends(api_key)]):
    return {"id": add_event(b, k["name"])}


class Visit(Strict):
    team: Name
    tool: Name
    account: Account


@router.post("/v1/visits", status_code=202)
def add_visit(b: Visit, k: Annotated[dict, Depends(api_key)]):
    """The browser extension reports that an AI site was opened. No address or content is sent."""
    discovery.visit(b.tool, b.account, b.team)
    return {"ok": True}


class NetworkLog(Strict):
    text: str = Field(min_length=3, max_length=100000)
    confirmed: bool = False


@router.post("/discovery", status_code=202)
def scan_log(b: NetworkLog, u: Analyst, request: Request):
    limit(f"scan:{u['id']}", 20, 3600)
    found = discovery.hosts(b.text)
    if not found:
        raise HTTPException(400, "No website addresses were found in that text.")
    new = discovery.new_addresses(found)
    if new and not b.confirmed:
        return {"started": False, "look_up": new}          # nothing is sent until a person agrees
    if not discovery.start(found):
        raise HTTPException(409, "A scan is already running.")
    audit.record(u["email"], "network_log_scanned", f"{len(found)} addresses, {len(new)} looked up", client_ip(request))
    return {"started": True}


@router.post("/events", status_code=202)
def add_by_hand(b: NewEvent, u: Analyst, request: Request):
    limit(f"add:{u['id']}", 30, 60)
    event_id = add_event(b, "Added by hand")
    audit.record(u["email"], "event_added", event_id, client_ip(request))
    return {"id": event_id}


@router.post("/simulation", status_code=202)
def start_simulation(u: Analyst, request: Request):
    limit("simulation", 6, 3600)
    if not simulate.start(lambda team, tool, account, text: add_event(NewEvent(team=team, tool=tool, account=account, text=text), "Simulation")):
        raise HTTPException(409, "Live activity is already running.")
    audit.record(u["email"], "simulation_started", "", client_ip(request))
    return {"ok": True}


def names(labels):
    return [{"name": LABELS[l["id"]][0], "count": l["count"]} for l in labels]


@router.get("/events")
def events(u: Viewer):
    shown, quiet, waiting = [], 0, 0
    for e in db.rows("SELECT id,source,team,tool,account,labels,received,rating,resolution,resolved_by FROM events ORDER BY received DESC LIMIT 1000"):
        if e["rating"] == "Ignore":
            quiet += 1            # counted, never listed
        elif not e["rating"]:
            waiting += 1
        else:
            shown.append({**e, "labels": names(json.loads(e["labels"]))})
    return {"events": shown, "no_action": quiet, "waiting": waiting, "simulation": simulate.status(),
            "unapproved": sum(t["status"] == "not approved" for t in discovery.in_use())}


def _csv_cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) else s


@router.get("/events/export")
def export_events(u: Viewer):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "received_utc", "source", "team", "tool", "account", "rating", "labels", "resolution", "resolved_by"])
    for e in db.rows("SELECT id,received,source,team,tool,account,rating,labels,resolution,resolved_by FROM events WHERE COALESCE(rating,'')!='Ignore' ORDER BY received DESC LIMIT 1000"):
        ts = datetime.fromtimestamp(e["received"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lbls = "; ".join(f"{l['name']} ({l['count']})" for l in names(json.loads(e["labels"])))
        w.writerow([_csv_cell(x) for x in (e["id"], ts, e["source"], e["team"], e["tool"], e["account"], e["rating"] or "Pending", lbls, e["resolution"] or "", e["resolved_by"] or "")])
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="leaklevel-events.csv"'})


def get_event(event_id):
    ev = rating.load(event_id)
    if not ev:
        raise HTTPException(404, "This event no longer exists.")
    return ev


@router.get("/events/{event_id}")
def event(event_id: EventId, u: Viewer):
    e = get_event(event_id)
    if e["rating"] == "Ignore" and e["source"] != "Added by hand":
        raise HTTPException(404, "This event needs no action, so its details are not shown.")
    sent = db.rows("SELECT id,time,service,purpose,status,facts,body,ms,tokens FROM requests WHERE event_id=? ORDER BY id DESC LIMIT 30", event_id)
    return {**{k: e[k] for k in ("id", "source", "team", "tool", "account", "characters", "received", "rating", "resolution", "resolved_by", "resolved")},
            "labels": names(e["labels"]), "result": json.loads(e["result"]) if e["result"] else None,
            "requests": [{**s, "facts": json.loads(s["facts"]), "body": json.loads(s["body"]) if s["body"] else None} for s in sent]}


class Compare(Strict):
    account: Account


@router.post("/events/{event_id}/compare")
def compare(event_id: EventId, b: Compare, u: Analyst):
    limit(f"rate:{u['id']}", 20, 60)
    return rating.rate(get_event(event_id), account=b.account)


@router.post("/events/{event_id}/recheck", status_code=202)
def recheck(event_id: EventId, u: Analyst, request: Request):
    limit(f"rate:{u['id']}", 20, 60)
    get_event(event_id)
    db.run("UPDATE events SET rating=NULL, result=NULL WHERE id=?", event_id)
    rating.jobs.put((event_id, True))
    audit.record(u["email"], "event_rechecked", event_id, client_ip(request))
    return {"ok": True}


class Resolve(Strict):
    resolution: Literal["Key replaced", "Team coached", "Tool approved", "Data removed", "Not a risk"] | None


@router.put("/events/{event_id}/resolution")
def resolve(event_id: EventId, b: Resolve, u: Analyst, request: Request):
    get_event(event_id)
    db.run("UPDATE events SET resolution=?, resolved_by=?, resolved=? WHERE id=?", b.resolution, u["email"] if b.resolution else None,
           time.time() if b.resolution else None, event_id)
    audit.record(u["email"], "event_resolved" if b.resolution else "event_reopened", f"{event_id} {b.resolution or ''}".strip(), client_ip(request))
    return {"ok": True}


# AI tools and connections
@router.get("/tools")
def tools(u: Viewer):
    ok = {(a["tool"].lower(), a["account"]) for a in db.rows("SELECT * FROM approved")}
    pol = [{**json.loads(p["facts"]), "tool": p["tool"], "account": p["account"], "fetched": p["fetched"], "approved": (p["tool"].lower(), p["account"]) in ok}
           for p in db.rows("SELECT * FROM policies ORDER BY tool, account")]
    return {"in_use": discovery.in_use(), "scan": discovery.status(), "policies": pol, "approved": db.rows("SELECT * FROM approved ORDER BY tool, account")}


@router.get("/connections")
def connections(u: Viewer):
    day, out = time.time() - 86400, []
    for s, key in (("Nebius", settings.nebius_key), ("Tavily", settings.tavily_key)):
        n = db.one("SELECT COUNT(*) calls, COALESCE(SUM(status='sent'),0) good, COALESCE(SUM(status='blocked'),0) blocked, CAST(AVG(ms) AS INT) ms, "
                   "COALESCE(SUM(tokens),0) tokens, MAX(CASE WHEN status='sent' THEN time END) last FROM requests WHERE service=? AND time>?", s, day)
        out.append({"service": s, "connected": bool(key), "state": gateway.circuit(s), **n})
    return {"services": out, "model": settings.model, "fallback": settings.fallback_model, "daily_limit": settings.daily_calls,
            "retention_days": settings.retention_days, "policy_hours": settings.policy_hours}


# Administration
class ToolAccount(Strict):
    tool: Name
    account: Account


@router.post("/approved")
def approve(b: ToolAccount, u: Admin, request: Request):
    tool = policy.known(b.tool) or b.tool
    db.run("INSERT OR IGNORE INTO approved VALUES(?,?)", tool, b.account)
    audit.record(u["email"], "tool_approved", f"{tool} ({b.account})", client_ip(request))
    return {"ok": True}


@router.post("/approved/remove")
def unapprove(b: ToolAccount, u: Admin, request: Request):
    tool = policy.known(b.tool) or b.tool
    db.run("DELETE FROM approved WHERE lower(tool)=lower(?) AND account=?", tool, b.account)
    audit.record(u["email"], "tool_approval_removed", f"{tool} ({b.account})", client_ip(request))
    return {"ok": True}


def _domain(v):
    v = v.strip().lower().removeprefix("https://").removeprefix("www.").split("/")[0]
    if not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){1,4}[a-z]{2,24}", v) or re.fullmatch(r"(co|com|org|net|gov|ac|edu)\.[a-z]{2}", v):
        raise ValueError("Enter a site such as example.com")
    return v


class Site(Strict):
    tool: Name
    domain: Annotated[str, Field(max_length=253), AfterValidator(_domain)]


@router.get("/data-rules")
def get_rules(u: Admin):
    return {"data": [{**r, "name": LABELS[r["id"]][0]} for r in rating.data_rules().values()],
            "sites": db.rows("SELECT * FROM sites ORDER BY tool, domain")}


class DataRule(Strict):
    id: Literal[tuple(k for k in LABELS if k != "access_key")]        # keys are always critical
    level: Literal["medium", "high"]
    owner: Name


@router.put("/data-rules")
def set_rule(b: DataRule, u: Admin, request: Request):
    db.run("UPDATE data_rules SET level=?, owner=? WHERE id=?", b.level, b.owner, b.id)
    audit.record(u["email"], "data_rule_changed", f"{LABELS[b.id][0]}: {b.level}, {b.owner}", client_ip(request))
    return {"ok": True}


@router.post("/sites")
def add_site(b: Site, u: Admin, request: Request):
    tool = policy.known(b.tool) or b.tool
    db.run("INSERT OR IGNORE INTO sites VALUES(?,?)", tool, b.domain)
    db.run("DELETE FROM policies WHERE lower(tool)=lower(?)", tool)
    audit.record(u["email"], "official_site_added", f"{tool}: {b.domain}", client_ip(request))
    return {"ok": True}


@router.post("/sites/remove")
def remove_site(b: Site, u: Admin, request: Request):
    tool = policy.known(b.tool) or b.tool
    db.run("DELETE FROM sites WHERE lower(tool)=lower(?) AND domain=?", tool, b.domain)
    db.run("DELETE FROM policies WHERE lower(tool)=lower(?)", tool)
    audit.record(u["email"], "official_site_removed", f"{tool}: {b.domain}", client_ip(request))
    return {"ok": True}


class Word(Strict):
    word: str = Field(min_length=4, max_length=60)


@router.get("/code-words")
def words(u: Admin):
    return db.rows("SELECT word FROM code_words ORDER BY word")


@router.post("/code-words")
def add_word(b: Word, u: Admin, request: Request):
    db.run("INSERT OR IGNORE INTO code_words VALUES(?)", " ".join(clean(b.word).split()))
    audit.record(u["email"], "code_word_added", "", client_ip(request))      # the word itself is confidential
    return {"ok": True}


@router.post("/code-words/remove")
def remove_word(b: Word, u: Admin, request: Request):
    db.run("DELETE FROM code_words WHERE word=?", b.word)
    audit.record(u["email"], "code_word_removed", "", client_ip(request))
    return {"ok": True}


class NewUser(Strict):
    email: Email
    name: Name
    role: Role
    password: str = Field(max_length=200)


@router.get("/users")
def users(u: Admin):
    return db.rows("SELECT id,email,name,role,active,totp_on two_step FROM users ORDER BY email")


@router.post("/users")
def add_user(b: NewUser, u: Admin, request: Request):
    if problem := password_problem(b.password, b.email):
        raise HTTPException(400, problem)
    if db.one("SELECT 1 x FROM users WHERE email=?", b.email):
        raise HTTPException(409, "Someone with this email already has access.")
    db.run("INSERT INTO users(email,name,role,password,created) VALUES(?,?,?,?,?)", b.email, b.name, b.role, hash_password(b.password), time.time())
    audit.record(u["email"], "user_added", f"{b.email} ({b.role})", client_ip(request))
    return {"ok": True}


class EditUser(Strict):
    role: Role
    active: bool


@router.put("/users/{user_id}")
def edit_user(user_id: int, b: EditUser, u: Admin, request: Request):
    if user_id == u["id"]:
        raise HTTPException(400, "You can't change your own access. Ask another admin.")
    t = db.one("SELECT email FROM users WHERE id=?", user_id)
    if not t:
        raise HTTPException(404, "This person no longer exists.")
    db.run("UPDATE users SET role=?, active=? WHERE id=?", b.role, b.active, user_id)
    db.run("DELETE FROM sessions WHERE user_id=?", user_id)
    audit.record(u["email"], "user_changed", f"{t['email']} ({b.role}, {'active' if b.active else 'turned off'})", client_ip(request))
    return {"ok": True}


class KeyName(Strict):
    name: Name


@router.get("/keys")
def keys(u: Admin):
    return db.rows("SELECT id,name,hint,created,used,revoked FROM api_keys ORDER BY id DESC")


@router.post("/keys")
def add_key(b: KeyName, u: Admin, request: Request):
    key = new_api_key()
    db.run("INSERT INTO api_keys(name,hint,key_hash,created) VALUES(?,?,?,?)", b.name, key[-4:], digest(key), time.time())
    audit.record(u["email"], "api_key_created", b.name, client_ip(request))
    return {"key": key}


@router.delete("/keys/{key_id}")
def revoke_key(key_id: int, u: Admin, request: Request):
    if db.run("UPDATE api_keys SET revoked=1 WHERE id=?", key_id) == 0:
        raise HTTPException(404, "This key no longer exists.")
    audit.record(u["email"], "api_key_revoked", str(key_id), client_ip(request))
    return {"ok": True}


@router.get("/audit")
def audit_log(u: Admin, request: Request):
    damaged = audit.verify()
    if damaged:
        audit.record("system", "audit_check_failed", f"entry {damaged}", client_ip(request))
    return {"damaged": damaged, "entries": db.rows("SELECT id,time,actor,action,target,ip FROM audit ORDER BY id DESC LIMIT 300")}


@router.get("/audit/export")
def export_audit(u: Admin):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "time_utc", "actor", "action", "target", "ip"])
    for e in db.rows("SELECT id,time,actor,action,target,ip FROM audit ORDER BY id DESC LIMIT 1000"):
        ts = datetime.fromtimestamp(e["time"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        w.writerow([_csv_cell(x) for x in (e["id"], ts, e["actor"], e["action"], e["target"], e["ip"])])
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="leaklevel-audit.csv"'})


@router.get("/health")
def health():
    db.one("SELECT 1 x")
    return {"ok": True}
