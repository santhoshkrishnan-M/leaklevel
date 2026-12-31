"""SQLite storage. Every query uses bound parameters. There is no column for pasted text."""
import os, sqlite3, threading
from contextlib import contextmanager
from .config import settings

_write = threading.RLock()
STARTER_SITES = {
    "ChatGPT": ["openai.com"], "Claude": ["anthropic.com", "claude.com", "claude.ai"], "Gemini": ["google.com", "google.dev"],
    "DeepSeek": ["deepseek.com"], "Perplexity": ["perplexity.ai"], "Microsoft Copilot": ["microsoft.com"], "Grok": ["x.ai"], "Mistral": ["mistral.ai"],
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN('viewer','analyst','admin')), password TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
  totp TEXT, totp_on INTEGER NOT NULL DEFAULT 0, totp_step INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
  created REAL NOT NULL, seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, name TEXT NOT NULL, hint TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL,
  created REAL NOT NULL, used REAL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, source TEXT NOT NULL, team TEXT NOT NULL, tool TEXT NOT NULL, account TEXT NOT NULL,
  labels TEXT NOT NULL, characters INTEGER NOT NULL, lookup INTEGER NOT NULL DEFAULT 1, received REAL NOT NULL,
  rating TEXT, result TEXT, resolution TEXT, resolved_by TEXT, resolved REAL);
CREATE INDEX IF NOT EXISTS events_received ON events(received);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, event_id TEXT NOT NULL, time REAL NOT NULL, service TEXT NOT NULL,
  purpose TEXT NOT NULL, status TEXT NOT NULL, facts TEXT, body TEXT, ms INTEGER, tokens INTEGER);
CREATE INDEX IF NOT EXISTS requests_event ON requests(event_id);
CREATE INDEX IF NOT EXISTS requests_time ON requests(time);
CREATE TABLE IF NOT EXISTS policies(tool TEXT, account TEXT, facts TEXT NOT NULL, fetched REAL NOT NULL, PRIMARY KEY(tool, account));
CREATE TABLE IF NOT EXISTS approved(tool TEXT, account TEXT, PRIMARY KEY(tool, account));
CREATE TABLE IF NOT EXISTS code_words(word TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS sites(tool TEXT, domain TEXT, PRIMARY KEY(tool, domain));
CREATE TABLE IF NOT EXISTS data_rules(id TEXT PRIMARY KEY, level TEXT NOT NULL, owner TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS visits(tool TEXT, account TEXT, team TEXT, count INTEGER NOT NULL, last REAL NOT NULL, PRIMARY KEY(tool, account, team));
CREATE TABLE IF NOT EXISTS addresses(host TEXT PRIMARY KEY, tool TEXT NOT NULL, ai TEXT NOT NULL, evidence TEXT NOT NULL,
  checked REAL NOT NULL, seen INTEGER NOT NULL, last REAL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, time REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL, ip TEXT NOT NULL, hash TEXT NOT NULL);
"""

STARTER_ADDRESSES = [("chatgpt.com", "ChatGPT"), ("chat.openai.com", "ChatGPT"), ("claude.ai", "Claude"), ("gemini.google.com", "Gemini"),
                     ("chat.deepseek.com", "DeepSeek"), ("perplexity.ai", "Perplexity"), ("copilot.microsoft.com", "Microsoft Copilot"),
                     ("grok.com", "Grok"), ("chat.mistral.ai", "Mistral")]


def connect():
    c = sqlite3.connect(settings.database, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init():
    with write() as c:
        for statement in SCHEMA.split(";"):
            c.execute(statement)
        if c.execute("PRAGMA user_version").fetchone()[0] == 0:      # first run only: admins manage these afterwards
            from .labeler import LABELS
            c.executemany("INSERT OR IGNORE INTO sites VALUES(?,?)", [(t, d) for t, ds in STARTER_SITES.items() for d in ds])
            c.executemany("INSERT OR IGNORE INTO data_rules VALUES(?,?,?)", [(k, v[1], v[2]) for k, v in LABELS.items()])
            c.execute("PRAGMA user_version=1")
        if c.execute("PRAGMA user_version").fetchone()[0] == 1:
            c.executemany("INSERT OR IGNORE INTO addresses VALUES(?,?,'yes','',0,0,NULL)", STARTER_ADDRESSES)
            c.execute("PRAGMA user_version=2")
    c = connect()
    c.execute("PRAGMA journal_mode=WAL")
    c.close()
    try:
        os.chmod(settings.database, 0o600)
    except OSError:
        pass


def rows(sql, *a):
    c = connect()
    try:
        return [dict(r) for r in c.execute(sql, a)]
    finally:
        c.close()


def one(sql, *a):
    r = rows(sql, *a)
    return r[0] if r else None


@contextmanager
def write():
    """All changes inside the block are saved together, or not at all."""
    with _write:
        c = connect()
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()


def run(sql, *a):
    with write() as c:
        return c.execute(sql, a).rowcount
