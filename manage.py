"""Setup and maintenance.

python manage.py setup        create .env and the first admin
python manage.py check        test the Nebius and Tavily connections
python manage.py reset-2fa    turn off two-step sign-in for someone who lost their phone
"""
import getpass, os, secrets, sys, time
from pathlib import Path

ENV = Path(__file__).parent / ".env"


def setup():
    if ENV.exists():
        sys.exit(".env already exists. Delete it first if you want to start again.")
    print("Your typing stays hidden for keys and passwords.\n")
    nebius = getpass.getpass("Nebius API key: ").strip()
    tavily = getpass.getpass("Tavily API key: ").strip()
    ENV.touch(mode=0o600)
    ENV.write_text(f"APP_ENV=development\nSECRET_KEY={secrets.token_urlsafe(48)}\nNEBIUS_API_KEY={nebius}\nTAVILY_API_KEY={tavily}\n"
                   "NEBIUS_MODEL=openai/gpt-oss-120b\nNEBIUS_FALLBACK_MODEL=\n", encoding="utf-8")
    from app import audit, config, db
    from app.api import _email
    from app.security import hash_password, password_problem
    config.load_env()
    config.settings.__init__()
    db.init()
    while True:
        try:
            email = _email(input("Admin email: "))
            break
        except ValueError as e:
            print(e)
    while True:
        password = getpass.getpass("Admin password (14 or more characters): ")
        problem = password_problem(password, email)
        if not problem and password != getpass.getpass("Type it again: "):
            problem = "The passwords don't match."
        if not problem:
            break
        print(problem)
    db.run("INSERT INTO users(email,name,role,password,created) VALUES(?,?,?,?,?)", email, "Administrator", "admin", hash_password(password), time.time())
    audit.record("setup", "user_added", f"{email} (admin)")
    print("\nDone. Next: python manage.py check")


def check():
    import httpx
    from app import db, gateway
    from app.config import settings
    settings.check()
    db.init()
    good = True
    try:
        models_url = "https://openrouter.ai/api/v1/models" if (settings.nebius_key.startswith("sk-or-") or settings.model.startswith("openrouter/")) else "https://api.tokenfactory.nebius.com/v1/models"
        r = httpx.get(models_url, headers={"Authorization": f"Bearer {settings.nebius_key}"}, timeout=30)
        ids = sorted(m["id"] for m in r.json()["data"]) if r.is_success else []
        print(f"Nebius: {'connected, ' + str(len(ids)) + ' models' if ids else 'error ' + str(r.status_code)}")
        good = bool(ids)
        if ids and settings.model not in ids:
            good = False
            print(f"  {settings.model} is not available. Set NEBIUS_MODEL in .env to one of:\n  " + "\n  ".join(ids))
    except (httpx.HTTPError, KeyError, ValueError) as e:
        good = False
        print("Nebius: could not connect", type(e).__name__)
    schema = {"type": "object", "additionalProperties": False, "required": ["answer"], "properties": {"answer": {"type": "string"}}}
    for name, call in (("Nebius reply", lambda: gateway.ask("check", "Connection check", "Answer with the word ready.", {"tool": "check"}, schema)),
                       ("Tavily search", lambda: gateway.search("check", "ChatGPT", "ChatGPT data usage policy", ["openai.com"]))):
        try:
            print(f"{name}: {'works' if call() else 'no results'}")
        except gateway.ServiceError as e:
            good = False
            print(f"{name}: {e}")
    print("\nReady. Run: python -m uvicorn app.main:app" if good else "\nFix the problems above, then run this again.")
    sys.exit(not good)


def reset_2fa():
    from app import audit, db
    from app.config import settings
    settings.check()
    email = input("Email: ").strip().lower()
    if db.run("UPDATE users SET totp=NULL, totp_on=0 WHERE email=?", email):
        db.run("DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE email=?)", email)
        audit.record("command line", "two_step_reset", email)
        print("Two-step sign-in is off for", email)
    else:
        print("No one with that email.")


commands = {"setup": setup, "check": check, "reset-2fa": reset_2fa}
if __name__ == "__main__":
    os.chdir(Path(__file__).parent)
    commands.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(__doc__))()
