"""Live activity for demos. A Nebius model writes new made-up events each time; nothing is scripted.

They go through the same labelling and rating as real events, and nothing tells
those steps what the text was meant to contain.
"""
import logging, random, threading, time
from . import db, gateway

COUNT = 8
TEAMS = ["Sales", "Marketing", "Engineering", "Finance", "HR", "Support", "Product", "Operations"]
TOPICS = ["an everyday harmless work question", "an everyday harmless work question", "a list of three or more customers with emails",
          "salary changes with amounts in a currency", "a short piece of source code with a bug", "quarterly revenue with amounts in a currency",
          "meeting notes that should stay inside the company", "a config file with a password that fails to load"]
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["text"], "properties": {"text": {"type": "string"}}}
SYSTEM = """Write one realistic message that an office worker might paste into an AI assistant. It is test data for a security product.
Everything must be invented: people, companies and numbers. Email addresses must end in @example.com. Any password must be an obvious fake such as Example-Pass-123.
If notes should stay inside the company, begin them with the word Confidential.
Include the request to the assistant and the pasted content. Use under 80 words. Make it different from a typical example."""
log = logging.getLogger("leaklevel.simulate")
_lock = threading.Lock()
_state = {"running": False, "problem": ""}


def status():
    return dict(_state)


def pause():
    time.sleep(random.uniform(2, 5))  # nosec B311


def start(add):
    with _lock:
        if _state["running"]:
            return False
        _state.update(running=True, problem="")
    threading.Thread(target=_run, args=(add,), daemon=True).start()
    return True


def _run(add):
    pick = random.choice  # nosec B311
    try:
        tools = [r["tool"] for r in db.rows("SELECT DISTINCT tool FROM sites")] or ["ChatGPT"]
        for _ in range(COUNT):
            team, tool = pick(TEAMS), pick(tools)
            facts = {"team": team, "write_about": pick(TOPICS), "variation": random.randrange(10 ** 6)}  # nosec B311
            text = gateway.ask("simulation", "Write a made-up event", SYSTEM, facts, SCHEMA, temperature=1)["text"].strip()
            if text:
                add(team, tool, pick(["personal", "personal", "business"]), text[:20000])
            pause()
    except gateway.ServiceError as e:
        _state["problem"] = f"Live activity stopped: {e}."
    except Exception:
        log.exception("simulation failed")
        _state["problem"] = "Live activity stopped because of an unexpected problem."
    finally:
        _state["running"] = False
