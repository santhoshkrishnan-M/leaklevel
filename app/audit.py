"""Audit trail. Each entry is signed together with the one before it, so edits and deletions show up."""
import hashlib, hmac, json, logging, time
from . import db
from .config import settings

log = logging.getLogger("leaklevel.audit")
ALERTS = {"sign_in_blocked", "access_denied", "outbound_blocked", "audit_check_failed"}


def _sign(prev, *parts):
    return hmac.new(settings.secret.encode(), json.dumps([prev, *parts]).encode(), hashlib.sha256).hexdigest()


def record(actor, action, target="", ip=""):
    with db.write() as c:
        last = c.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        n, prev, now = (last["id"] + 1, last["hash"], time.time()) if last else (1, "", time.time())
        c.execute("INSERT INTO audit VALUES(?,?,?,?,?,?,?)", (n, now, actor, action, target, ip, _sign(prev, n, now, actor, action, target, ip)))
    (log.warning if action in ALERTS else log.info)(json.dumps({"actor": actor, "action": action, "target": target, "ip": ip}))


def verify():
    """Return the first damaged entry number, or None. Deleting the newest entries needs outside log copies to detect."""
    prev = ""
    for i, r in enumerate(db.rows("SELECT * FROM audit ORDER BY id"), 1):
        want = _sign(prev, r["id"], r["time"], r["actor"], r["action"], r["target"], r["ip"])
        if r["id"] != i or not hmac.compare_digest(want, r["hash"]):
            return i
        prev = r["hash"]
    return None
