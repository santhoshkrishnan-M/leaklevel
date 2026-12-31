# LeakLevel

**Track:** Shadow AI, LGTM Hack the New Year 2027

LeakLevel shows a security team which uses of AI tools need action, why, and who should act. Pasted text is labelled in memory, then discarded. It is never saved or sent outside.

## Demo Video

<video src="https://github.com/santhoshkrishnan-M/leaklevel/raw/main/LeakLevel_Film.mp4" controls width="100%">
  <a href="https://github.com/santhoshkrishnan-M/leaklevel/blob/main/LeakLevel_Film.mp4">▶ Watch LeakLevel_Film.mp4</a>
</video>

Nothing is preloaded. Events arrive live, policies are looked up live, and tools and rules are managed in the app. Demos use only made-up text.

## Run it on your computer

You need Python 3.11 or newer.

```
python -m pip install --require-hashes -r requirements.txt
python manage.py setup
python manage.py check
python -m uvicorn app.main:app
```

Open http://localhost:8000 and sign in with the admin account you created. Under Rules, approve the AI account your company uses, such as ChatGPT business.

## Get live events

**Browser extension (Chrome or Edge).** It reports pastes on eight AI sites and tells the employee each time.

1. In LeakLevel, open Access and create an API key.
2. Open `chrome://extensions`, turn on Developer mode, choose "Load unpacked" and pick the `browser-extension` folder.
3. Paste the key into the settings page that opens, then save.
4. Paste made-up text into ChatGPT. It appears in the queue within seconds.

The extension can't tell personal and business accounts apart, so each person sets this in its settings.

**Network log.** Under AI tools, choose "Scan a network log" and paste lines from a DNS, firewall or proxy log. LeakLevel finds AI tools nobody reported, including ones it has never seen. You confirm the list before unknown names are looked up.

**Simulate activity.** This button asks a Nebius model to write eight new made-up events. They differ each time and are rated like real ones.

**API.** Any other system can send events, as shown below.

## How it works

1. **Receive.** Events arrive from the browser extension, the API or the "Add an event" form.
2. **Label.** `labeler.py` finds data types with local rules, then the text is dropped. The database has no column for it.
3. **Decide the clear cases.** Keys are Urgent and harmless text is Ignore. Nothing goes outside.
4. **Check the policy.** `policy.py` finds the tool's official policy for that account type.
5. **Rate.** `rating.py` lets a model weigh the risk, within fixed rules.
6. **Act.** People resolve events in the queue. Every action goes in the audit trail.

## Finding unapproved AI

The AI tools page lists every AI account in use and marks the ones the company hasn't approved. It combines pastes, sites opened and network logs. Harmless use of an unapproved tool is listed there without raising an alert. Counts are by team, never by person.

## Nebius

Models on Nebius Token Factory do three jobs:

- Read long policy pages and return facts with exact quotes. Code confirms each quote is on the page, or drops the fact.
- Decide whether an unknown website is an AI tool, with a checked quote.
- Weigh the data type, policy and approval status, then explain the rating.

Replies must match a JSON schema and are checked again in code. You can set a backup model.

## Tavily

Tavily finds the current policy for each tool and account type, and describes unknown websites found in network logs. Only official sites count. When a new tool appears, an admin can confirm its site from the search results. If the first search isn't clear, a second one runs. If that isn't clear either, the rating is Needs review.

Both services share retries, a pause after repeated errors, a daily limit, an outbound data check and a full request log. If either fails, the event goes to a person.

## Send events from another system

Create a key under Access, then:

```
curl -X POST http://localhost:8000/api/v1/events \
  -H "Authorization: Bearer YOUR_KEY" -H "Content-Type: application/json" \
  -d '{"team":"Sales","tool":"ChatGPT","account":"personal","text":"made-up text"}'
```

## Put it online

`render.yaml` and `Dockerfile` are ready for Render. Push to GitHub, then create a Blueprint on Render and fill in the values it asks for. Use one instance: rate limits and the rating queue live in memory.

## Tests

```
python -m pip install --require-hashes -r requirements-dev.txt
python -m pytest
```

The tests use stand-in services. See [SECURITY.md](SECURITY.md) for protections and known limits.
