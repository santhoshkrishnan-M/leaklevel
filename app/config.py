"""Settings from environment variables or .env. The app refuses to start if they are unsafe."""
import os
from pathlib import Path

ROOT = Path(__file__).parent.parent


def load_env(path=ROOT / ".env"):
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            k, sep, v = line.partition("=")
            if sep and not k.strip().startswith("#") and v.strip():
                os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


load_env()


def _int(name, default):
    return int(os.getenv(name) or default)


class Settings:
    def __init__(self):
        g = os.getenv
        self.production = g("APP_ENV", "development") == "production"
        self.host = g("PUBLIC_HOST") or g("RENDER_EXTERNAL_HOSTNAME", "")
        self.secret = g("SECRET_KEY", "")
        self.database = g("DATABASE_PATH") or str(ROOT / "leaklevel.db")
        self.nebius_key, self.tavily_key = g("NEBIUS_API_KEY", ""), g("TAVILY_API_KEY", "")
        self.model = g("NEBIUS_MODEL") or "openai/gpt-oss-120b"
        self.fallback_model = g("NEBIUS_FALLBACK_MODEL", "")
        self.daily_calls = _int("DAILY_CALL_LIMIT", 500)
        self.retention_days = _int("RETENTION_DAYS", 90)
        self.proxy_hops = _int("PROXY_HOPS", 0)
        self.policy_hours = _int("POLICY_HOURS", 24)
        self.admin_email, self.admin_password = g("ADMIN_EMAIL", ""), g("ADMIN_PASSWORD", "")

    def check(self):
        if len(self.secret) < 32:
            raise SystemExit("SECRET_KEY is missing or shorter than 32 characters. Run: python manage.py setup")
        if self.production and not self.host:
            raise SystemExit("PUBLIC_HOST is required in production, for example leaklevel.example.com")


settings = Settings()
