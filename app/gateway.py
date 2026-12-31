"""The only file that makes outside requests.

It can reach two fixed hosts. It accepts a tool name, account type, label names and
policy facts. It has no way to receive pasted text. Every request is scanned and logged.
"""
import json, logging, random, threading, time
import httpx
from . import audit, db
from .config import settings
from .labeler import label

NEBIUS = "https://api.tokenfactory.nebius.com/v1/chat/completions"
OPENROUTER = "https://openrouter.ai/api/v1/chat/completions"
TAVILY = "https://api.tavily.com/search"
MAX_REPLY = 8 * 2 ** 20
transport = None                       # tests replace this
sleep = time.sleep
log = logging.getLogger("leaklevel.gateway")
_lock = threading.Lock()
_state = {s: {"failures": 0, "until": 0.0} for s in ("Nebius", "Tavily")}


class ServiceError(Exception):
    """A plain message that is safe to show."""

    def __init__(self, message, code=0):
        super().__init__(message)
        self.code = code


def circuit(service):
    return "paused" if _state[service]["until"] > time.monotonic() else "ok"


def _outcome(service, good):
    with _lock:
        s = _state[service]
        s["failures"] = 0 if good else s["failures"] + 1
        if s["failures"] >= 5:                       # stop hammering a service that is down
            s["failures"], s["until"] = 0, time.monotonic() + 60


def _save(event_id, service, purpose, status, facts, body=None, ms=None, tokens=None):
    db.run("INSERT INTO requests(event_id,time,service,purpose,status,facts,body,ms,tokens) VALUES(?,?,?,?,?,?,?,?,?)",
           event_id, time.time(), service, purpose, status, json.dumps(facts, ensure_ascii=False),
           json.dumps(body, ensure_ascii=False) if body else None, ms, tokens)


def _send(service, purpose, event_id, facts, body):
    """facts: the only values that came from inside the company. They are scanned before sending."""
    words = [r["word"] for r in db.rows("SELECT word FROM code_words")]
    if label(json.dumps(facts, ensure_ascii=False), words):
        _save(event_id, service, purpose, "blocked", {})
        audit.record("system", "outbound_blocked", event_id)
        raise ServiceError("a request was blocked by the outbound data check")
    nebius_url = OPENROUTER if (settings.nebius_key.startswith("sk-or-") or settings.model.startswith("openrouter/")) else NEBIUS
    url, key = (nebius_url, settings.nebius_key) if service == "Nebius" else (TAVILY, settings.tavily_key)
    if not key:
        raise ServiceError(f"{service} is not connected")
    if circuit(service) == "paused":
        raise ServiceError(f"{service} is failing, so calls are paused for a minute")
    if db.one("SELECT COUNT(*) n FROM requests WHERE time>? AND status!='blocked'", time.time() - 86400)["n"] >= settings.daily_calls:
        raise ServiceError("the daily call limit was reached")

    began, status, code = time.monotonic(), "failed", 0
    for attempt in range(3):
        wait = 0.5 * 2 ** attempt + random.random() / 4  # nosec B311
        try:
            with httpx.Client(transport=transport, timeout=httpx.Timeout(60, connect=10), follow_redirects=False, trust_env=True) as c:
                with c.stream("POST", url, json=body, headers={"Authorization": f"Bearer {key}"}) as r:
                    data = bytearray()
                    for chunk in r.iter_bytes():
                        data += chunk
                        if len(data) > MAX_REPLY:
                            raise ServiceError(f"{service} sent too large a reply")
            code = r.status_code
            if code == 200:
                out = json.loads(bytes(data))
                if not isinstance(out, dict):
                    raise ValueError
                _outcome(service, True)
                usage = out.get("usage")
                tokens = usage.get("total_tokens") if isinstance(usage, dict) else None
                _save(event_id, service, purpose, "sent", facts, body, int((time.monotonic() - began) * 1000), tokens)
                return out
            status = f"error {code}"
            if code != 429 and code < 500:
                break
            after = r.headers.get("retry-after", "")
            wait = max(wait, min(int(after), 10)) if after.isdigit() else wait
        except (httpx.HTTPError, ValueError, ServiceError) as e:
            status = "failed"
            log.warning(json.dumps({"service": service, "problem": type(e).__name__}))
        if attempt < 2:
            sleep(wait)
    _outcome(service, 400 <= code < 500 and code not in (401, 403, 429))
    _save(event_id, service, purpose, status, facts, body, int((time.monotonic() - began) * 1000))
    hint = {401: "rejected the API key", 403: "rejected the API key", 402: "has no credits left", 429: "is limiting requests", 432: "has no credits left"}
    raise ServiceError(f"{service} {hint.get(code, 'could not complete the request')}", code)


def search(event_id, tool, query, domains, purpose="Find the data policy"):
    body = {"query": query, "search_depth": "advanced", "max_results": 6, "include_raw_content": "markdown"}
    if domains:
        body["include_domains"] = domains
    found = _send("Tavily", purpose, event_id, {"tool": tool, "search": query}, body).get("results")
    return [r for r in found if isinstance(r, dict) and isinstance(r.get("url"), str)] if isinstance(found, list) else []


def ask(event_id, purpose, system, facts, schema, public="", temperature=0):
    """Ask a model for JSON. public: text from public web pages."""
    user = json.dumps(facts, ensure_ascii=False) + (f"\n\n{public}" if public else "")
    problem = None
    for model in dict.fromkeys(m for m in (settings.model, settings.fallback_model) if m):
        body = {"model": model, "temperature": temperature, "max_tokens": 3000,
                "messages": [{"role": "system", "content": f"{system}\nReply only with JSON matching this schema: {json.dumps(schema)}"},
                             {"role": "user", "content": user}],
                "response_format": {"type": "json_schema", "json_schema": {"name": "reply", "schema": schema, "strict": True}}}
        try:
            try:
                data = _send("Nebius", purpose, event_id, facts, body)
            except ServiceError as e:
                if e.code not in (400, 422):
                    raise
                data = _send("Nebius", purpose, event_id, facts, {**body, "response_format": {"type": "json_object"}})
            out = json.loads(data["choices"][0]["message"]["content"])
            if valid(out, schema):
                return out
            problem = ServiceError("Nebius sent a reply that failed our checks")
        except ServiceError as e:
            problem = e
        except (KeyError, IndexError, TypeError, ValueError):
            problem = ServiceError("Nebius sent a reply that failed our checks")
    raise problem


def valid(out, schema):
    """Model output is untrusted: check every field and type."""
    kinds = {"string": str, "integer": int}
    return isinstance(out, dict) and all(
        type(out.get(k)) is kinds[p["type"]] and out[k] in p.get("enum", [out[k]]) for k, p in schema["properties"].items())
