"""Turn labels and policy facts into a rating. Fixed rules limit what the model may choose."""
import json, logging, queue, threading, time
from . import db, gateway, policy
from .config import settings
from .labeler import LABELS, level, top

SCHEMA = {"type": "object", "additionalProperties": False, "required": ["rating", "reason", "tip"], "properties": {
    "rating": {"type": "string", "enum": ["Urgent", "Coach", "Ignore"]}, "reason": {"type": "string"}, "tip": {"type": "string"}}}
SYSTEM = """You rate one use of an AI tool by an employee, from data labels and policy facts only.
Urgent: someone must act today. Coach: a friendly tip to the team is enough. Ignore: no action.
Weigh how sensitive the data is, whether it can be used for training, how long it is kept, and whether the company approved this account.
reason: one or two plain sentences, under 40 words, using only the facts given. tip: one kind, practical sentence for the team, under 25 words.
Never claim the data was leaked, seen or misused."""
USED = {"no": "is not used for training by default", "yes": "is used for training", "unless_opted_out": "may be used for training unless the user opts out"}
log = logging.getLogger("leaklevel.rating")


def data_rules():
    """How serious each data type is and who handles it. Admins can change this in the app."""
    return {r["id"]: r for r in db.rows("SELECT * FROM data_rules")}


def approved(tool, account):
    return bool(db.one("SELECT 1 x FROM approved WHERE lower(tool)=lower(?) AND account=?", tool, account))


def allowed(lvl, training, ok):
    """Ratings the model may choose from, strictest first."""
    if training == "unknown":
        return ["Needs review"]
    if training == "no":
        return ["Ignore"] if ok else ["Urgent", "Coach"] if lvl == "high" else ["Coach"]
    return ["Urgent"] if lvl == "high" else ["Urgent", "Coach"]


def rate(ev, account=None, refresh=False):
    account, labels = account or ev["account"], ev["labels"]
    rules = data_rules()
    ok, lvl = approved(ev["tool"], account), level(labels, rules)
    base = {"account": account, "approved": ok, "policy": None, "suggested": None, "tip": ""}

    def done(rating, reason, who="No one", by="Fixed rule", **kw):
        return {**base, "rating": rating, "reason": reason, "who": who, "decided_by": by, **kw}

    if lvl == "none":
        return done("Ignore", "Local checks found nothing sensitive, so nothing was sent out.")
    who = rules[top(labels, rules)]["owner"]
    if lvl == "critical":
        return done("Urgent", "A key or password was shared. It must be replaced, whatever the tool's policy says.", who,
                    tip="Replace the key now, then remove it from the chat.")
    if not ev["lookup"]:
        return done("Needs review", "The tool name also appears in the pasted text, so we didn't look it up outside.", "Security team")
    try:
        facts = policy.lookup(ev["id"], ev["tool"], account, refresh)
    except gateway.ServiceError as e:
        return done("Needs review", f"The policy could not be checked: {e}.", "Security team", by="Check failed")
    base["policy"] = facts
    choices = allowed(lvl, facts["training"], ok)
    if facts["training"] == "unknown":
        return done("Needs review", ("The official pages don't clearly say whether this data is used for training." if facts["pages"]
                                     else "No official policy page was found for this tool."), "Security team")
    plain = (f"{LABELS[top(labels, rules)][0]} shared with {ev['tool']} on a {account} account the company {'has' if ok else 'has not'} approved. "
             f"Data there {USED[facts['training']]}.")
    sent = {"tool": ev["tool"], "account_type": account, "company_approved": ok,
            "data": [{"type": LABELS[l["id"]][0], "sensitivity": rules[l["id"]]["level"], "count": l["count"]} for l in labels],
            "used_for_training": facts["training"], "kept_for": facts["retention"]}
    try:
        a = gateway.ask(ev["id"], "Weigh the risk", SYSTEM, sent, SCHEMA)
    except gateway.ServiceError as e:
        if len(choices) == 1:
            return done(choices[0], plain, "No one" if choices[0] == "Ignore" else who)
        return done("Needs review", f"The risk could not be weighed: {e}.", "Security team", by="Check failed")
    agree = a["rating"] in choices
    pick = a["rating"] if agree else choices[0]
    return done(pick, a["reason"].strip()[:400] if agree and a["reason"].strip() else plain, "No one" if pick == "Ignore" else who,
                by="Nebius model, within fixed rules" if agree else "Fixed rule", suggested=a["rating"],
                tip="" if pick == "Ignore" else a["tip"].strip()[:250])


def load(event_id):
    ev = db.one("SELECT * FROM events WHERE id=?", event_id)
    return {**ev, "labels": json.loads(ev["labels"])} if ev else None


def save(event_id, r):
    db.run("UPDATE events SET rating=?, result=? WHERE id=?", r["rating"], json.dumps(r, ensure_ascii=False), event_id)


# Background rating
jobs = queue.Queue()


def _work():
    while True:
        event_id, refresh = jobs.get()
        try:
            ev = load(event_id)
            if ev:
                save(event_id, rate(ev, refresh=refresh))
        except Exception:
            log.exception("rating failed")       # fail safe: a person must look
            try:
                save(event_id, {"account": "", "approved": False, "policy": None, "suggested": None, "tip": "", "rating": "Needs review",
                                "reason": "Something went wrong while rating this event.", "who": "Security team", "decided_by": "Check failed"})
            except Exception:
                log.exception("could not save the failed rating")
        finally:
            jobs.task_done()


def cleanup():
    old = time.time() - settings.retention_days * 86400
    with db.write() as c:
        c.execute("DELETE FROM events WHERE received<?", (old,))
        c.execute("DELETE FROM visits WHERE last<?", (old,))
        c.execute("UPDATE addresses SET seen=0 WHERE last<?", (old,))
        c.execute("DELETE FROM requests WHERE time<?", (old,))
        c.execute("DELETE FROM sessions WHERE created<?", (time.time() - 86400,))


def start():
    for r in db.rows("SELECT id FROM events WHERE rating IS NULL ORDER BY received"):
        jobs.put((r["id"], False))
    for _ in range(3):
        threading.Thread(target=_work, daemon=True).start()

    def daily():
        while True:
            try:
                cleanup()
            except Exception:
                log.exception("cleanup failed")
            time.sleep(86400)
    threading.Thread(target=daily, daemon=True).start()
