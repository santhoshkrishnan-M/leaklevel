"""Passwords, two-step sign-in, sessions, roles, API keys and rate limits."""
import base64, hashlib, hmac, secrets, struct, threading, time
from collections import defaultdict, deque
from cryptography.fernet import Fernet
from fastapi import HTTPException, Request
from . import audit, db
from .config import settings

IDLE, LIFETIME = 30 * 60, 8 * 3600
ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
N, R, P = 2 ** 16, 8, 2                      # scrypt cost, from the OWASP password storage guidance
_hashing = threading.Semaphore(2)            # limits memory use if many people sign in at once


def _derive(purpose):
    return hmac.new(settings.secret.encode(), purpose.encode(), hashlib.sha256).digest()


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


# Passwords
def _scrypt(password, salt):
    with _hashing:
        return hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=256 * 2 ** 20)


def hash_password(password):
    salt = secrets.token_bytes(16)
    return salt.hex() + "$" + _scrypt(password, salt).hex()


def verify_password(password, stored):
    salt, want = stored.split("$")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt)).hex(), want)


_dummy = None


def waste_time(password):
    """Unknown emails take as long as known ones, so an attacker can't tell which exist."""
    global _dummy
    _dummy = _dummy or hash_password(secrets.token_hex(8))
    verify_password(password, _dummy)


def password_problem(password, email=""):
    low = password.lower()
    if len(password) < 14:
        return "Use at least 14 characters. A few random words work well."
    if len(password) > 128:
        return "Use 128 characters or fewer."
    if len(set(low)) < 6 or any(w in low for w in ("password", "12345678", "qwerty", "leaklevel")):
        return "That password is too easy to guess."
    local = email.split("@")[0].lower()
    if len(local) >= 4 and local in low:
        return "Don't use your email address in the password."
    return None


# Two-step sign-in (TOTP, RFC 6238)
def encrypt(text):
    return Fernet(base64.urlsafe_b64encode(_derive("totp"))).encrypt(text.encode()).decode()


def decrypt(text):
    return Fernet(base64.urlsafe_b64encode(_derive("totp"))).decrypt(text.encode()).decode()


def totp(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()  # TOTP apps use SHA-1
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


def use_totp(user, code):
    """Accept each code once, allowing 30 seconds of clock drift."""
    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp(decrypt(user["totp"]), step).encode(), code.encode()):
            return db.run("UPDATE users SET totp_step=? WHERE id=? AND totp_step<?", step, user["id"], step) == 1
    return False


# Rate limits
_hits, _hits_lock = defaultdict(deque), threading.Lock()


def limit(key, most, seconds):
    now = time.monotonic()
    with _hits_lock:
        if len(_hits) > 20000:
            for k in [k for k, q in _hits.items() if not q or now - q[-1] > 3600]:
                del _hits[k]
        q = _hits[key]
        while q and now - q[0] > seconds:
            q.popleft()
        if len(q) >= most:
            raise HTTPException(429, "Too many attempts. Wait a few minutes, then try again.")
        q.append(now)


def client_ip(request: Request):
    if settings.proxy_hops:
        parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(parts) >= settings.proxy_hops:
            return parts[-settings.proxy_hops][:45]
    return request.client.host if request.client else "unknown"


# Sessions
def cookie_name():
    return "__Host-session" if settings.production else "session"


def start_session(user_id):
    token, now = secrets.token_urlsafe(32), time.time()
    db.run("INSERT INTO sessions VALUES(?,?,?,?)", digest(token), user_id, now, now)
    return token


def csrf(token):
    return hmac.new(_derive("csrf"), token.encode(), hashlib.sha256).hexdigest()


def current_user(request: Request):
    token, now = request.cookies.get(cookie_name(), ""), time.time()
    u = token and db.one("SELECT u.*, s.seen, s.token_hash FROM sessions s JOIN users u ON u.id=s.user_id "
                         "WHERE s.token_hash=? AND u.active=1 AND s.seen>? AND s.created>?", digest(token), now - IDLE, now - LIFETIME)
    if not u:
        raise HTTPException(401, "Sign in to continue.")
    if request.method not in ("GET", "HEAD") and not hmac.compare_digest(
            request.headers.get("x-csrf-token", "").encode(), csrf(token).encode()):
        raise HTTPException(403, "This page is out of date. Reload it and try again.")
    if now - u["seen"] > 60 and request.headers.get("x-background") != "1":
        db.run("UPDATE sessions SET seen=? WHERE token_hash=?", now, u["token_hash"])
    return u


def need(role):
    def check(request: Request):
        u = current_user(request)
        if ROLES[u["role"]] < ROLES[role]:
            audit.record(u["email"], "access_denied", request.url.path, client_ip(request))
            raise HTTPException(403, "Your role doesn't allow this.")
        return u
    check.role = role
    return check


# API keys for other systems
def new_api_key():
    return "llk_" + secrets.token_urlsafe(32)


def api_key(request: Request):
    ip = client_ip(request)
    scheme, _, key = request.headers.get("authorization", "").partition(" ")
    k = scheme.lower() == "bearer" and db.one("SELECT * FROM api_keys WHERE key_hash=? AND revoked=0", digest(key))
    if not k:
        limit(f"badkey:{ip}", 20, 900)
        raise HTTPException(401, "A valid API key is required.")
    limit(f"key:{k['id']}", 300, 60)
    db.run("UPDATE api_keys SET used=? WHERE id=?", time.time(), k["id"])
    return k
