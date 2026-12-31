"""Starts the app and applies protections to every request."""
import json, logging, time, uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import audit, db, rating
from .api import router
from .config import ROOT, settings
from .security import hash_password, password_problem

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("leaklevel")
MAX_BODY = 128 * 1024
HEADERS = {
    "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin",
}
if settings.production:
    HEADERS["strict-transport-security"] = "max-age=31536000; includeSubDomains"


class Protect:
    """Security headers, a body size limit and a same-site check."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        rid, h = uuid.uuid4().hex[:12], {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        scope.setdefault("state", {})["rid"] = rid

        async def reply(message):
            if message["type"] == "http.response.start":
                extra = {**HEADERS, "x-request-id": rid}
                if scope["path"].startswith("/api"):
                    extra["cache-control"] = "no-store"
                elif scope["path"].startswith("/static"):
                    extra["cache-control"] = "no-cache"
                message["headers"] = [x for x in message.get("headers", []) if x[0].lower() != b"server"] + [(k.encode(), v.encode()) for k, v in extra.items()]
            await send(message)

        async def refuse(code, text):
            await JSONResponse({"detail": text}, code)(scope, receive, reply)

        if scope["method"] not in ("GET", "HEAD") and not scope["path"].startswith("/api/v1/"):
            origin, site = h.get("origin"), h.get("sec-fetch-site", "same-origin")
            want = f"https://{settings.host}" if settings.production else f"http://{h.get('host', '')}"
            if (origin and origin != want) or site not in ("same-origin", "none"):
                return await refuse(403, "Requests from other sites are not allowed.")
        size = h.get("content-length", "0")
        if not size.isdigit() or int(size) > MAX_BODY:
            return await refuse(413, "This is too large.")
        if scope["method"] in ("GET", "HEAD"):
            return await self.app(scope, receive, reply)

        body, more = bytearray(), True            # chunked bodies have no content-length, so count them
        while more:
            m = await receive()
            if m["type"] == "http.disconnect":
                return
            body += m.get("body", b"")
            more = m.get("more_body", False)
            if len(body) > MAX_BODY:
                return await refuse(413, "This is too large.")
        given = False

        async def replay():
            nonlocal given
            if given:
                return await receive()
            given = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}
        await self.app(scope, replay, reply)


@asynccontextmanager
async def life(_):
    settings.check()
    db.init()
    if settings.admin_email and settings.admin_password and not db.one("SELECT 1 x FROM users"):
        if problem := password_problem(settings.admin_password, settings.admin_email):
            raise SystemExit("ADMIN_PASSWORD: " + problem)
        db.run("INSERT INTO users(email,name,role,password,created) VALUES(?,?,?,?,?)", settings.admin_email.strip().lower(), "Administrator", "admin",
               hash_password(settings.admin_password), time.time())
        audit.record("system", "user_added", f"{settings.admin_email} (admin)")
    rating.start()
    yield


app = FastAPI(title="LeakLevel", docs_url=None, redoc_url=None, openapi_url=None, lifespan=life)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=[settings.host] if settings.production else ["localhost", "127.0.0.1", "testserver"])
app.add_middleware(Protect)
app.include_router(router)
app.mount("/static", StaticFiles(directory=ROOT / "web"), name="static")


@app.get("/")
def home():
    return FileResponse(ROOT / "web/index.html", headers={"cache-control": "no-cache"})


@app.exception_handler(RequestValidationError)
async def invalid(_: Request, e: RequestValidationError):
    # The default reply repeats the input, which could hold pasted text.
    fields = sorted({str(x["loc"][-1]) for x in e.errors() if x.get("type") != "extra_forbidden"})
    return JSONResponse({"detail": "Check these fields: " + ", ".join(fields) if fields else "Unexpected fields were sent."}, 422)


@app.exception_handler(Exception)
async def broken(request: Request, e: Exception):
    rid = request.scope.get("state", {}).get("rid", "")
    log.error(json.dumps({"request": rid, "path": request.url.path, "error": type(e).__name__}))
    return JSONResponse({"detail": f"Something went wrong. Reference: {rid}"}, 500)
