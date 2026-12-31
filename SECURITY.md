# Security

LeakLevel was designed against the OWASP Top 10:2025. This is a self-assessment, not a certification or an outside audit.

| Risk | What LeakLevel does | Where |
|---|---|---|
| A01 Broken access control | Every route states a role. A test checks that all of them refuse visitors. CSRF tokens and same-site checks. Outside requests go to two fixed hosts only. | `security.py`, `main.py`, `gateway.py` |
| A02 Security misconfiguration | Won't start with unsafe settings. Strict content security policy, no API docs, known hosts only, container runs without root. | `config.py`, `main.py`, `Dockerfile` |
| A03 Supply chain failures | Every dependency is pinned with a hash. Vulnerability scans on each push. No outside scripts or fonts. | `requirements.txt`, `checks.yml` |
| A04 Cryptographic failures | scrypt for passwords. Session tokens and API keys are stored as hashes. Two-step secrets are encrypted. HTTPS enforced in production by HSTS and secure cookies. | `security.py` |
| A05 Injection | Bound SQL parameters. The page never inserts HTML. Policy pages are treated as untrusted, model replies are validated, and quotes are checked against the source. | `db.py`, `app.js`, `policy.py` |
| A06 Insecure design | Pasted text is never stored. Fixed rules limit the model. Outbound values are scanned. Daily call limit. | `api.py`, `rating.py`, `gateway.py` |
| A07 Authentication failures | Two-step sign-in with single-use codes, 14-character passwords, attempt limits, same reply for unknown emails, 30-minute idle and 8-hour total sessions. | `security.py` |
| A08 Integrity failures | Signed, chained audit entries. Hash-checked installs. | `audit.py` |
| A09 Logging and alerting failures | Sign-ins, refusals, changes and blocked requests are recorded. Serious ones are logged as warnings. Pasted text is never logged. | `audit.py` |
| A10 Mishandling of exceptional conditions | Failures become Needs review, never Ignore. Error messages reveal nothing internal. Database changes are all or nothing. | `rating.py`, `main.py` |

## Known limits

- No outside penetration test has been done.
- Local rules can miss reworded secrets. Missed data is rated Ignore, but its text still isn't sent or saved.
- Warnings go to the server log. Connect that log to an alerting service to be notified.
- Someone with both the secret key and the database could forge the audit trail. Deleting only the newest entries is not detected. Copy logs elsewhere for stronger proof.
- Labels, team names and AI tool names are not encrypted in the database file. Use an encrypted disk.
- The browser extension sees pastes only, not typing or uploaded files. It sends the text to your LeakLevel server, which must use HTTPS unless it's on the same computer. Its API key can only add events.
- An admin who confirms a wrong official site could cause wrong ratings. Each change is in the audit trail.
- Scanning a network log sends unknown website names to Tavily and Nebius, after a person confirms them. Usernames, paths and IP addresses are never sent. Only common website endings are recognised.
- It can't see AI apps installed on computers or used on personal devices.
- One instance only. For more, move to PostgreSQL and a shared rate limiter.
- No company single sign-on yet. Two-step sign-in is optional for each person.
- Behind a proxy, set `PROXY_HOPS` to the number of proxies you control. Until then, visitors share one address for attempt limits.
- Get legal advice and tell employees before monitoring real AI use.

## Report a problem

Use GitHub's private vulnerability reporting on this repository. Don't open a public issue.
