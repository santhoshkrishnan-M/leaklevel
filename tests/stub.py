"""Stand-in for Nebius and Tavily. Its replies are not real policy facts."""
import json, httpx

PAGE = ("For personal accounts, we may use your content to train our models unless you opt out.\n\n"
        "For business customers, we do not train on your inputs or outputs by default.\n\nDeleted chats are removed within 30 days.")
state = {}


def reset():
    state.update(rating="Coach", quote=None, fail=None, status=500, seen=[], raw=None)


def handler(req):
    state["seen"].append((str(req.url), req.content.decode()))
    body, tavily = json.loads(req.content), req.url.path.endswith("/search")
    if state["fail"] == ("Tavily" if tavily else "Nebius"):
        return httpx.Response(state["status"])
    if tavily:
        return httpx.Response(200, json={"results": [{"title": "Policy", "url": f"https://{(body.get('include_domains') or ['blog.example.com'])[0]}/policy", "raw_content": PAGE}]})
    user = body["messages"][1]["content"]
    if "write_about" in user:
        a = {"text": "Made-up note for " + user[-60:]}
    elif '"website"' in user:
        yes = "notes" in user.split("\n")[0]
        a = {"ai_tool": "yes" if yes else "no", "name": "Brightnotes" if yes else "Shop", "quote": "For personal accounts, we may use your content", "source": 1}
    elif "<source" in user:
        biz = "business or enterprise" in user.split("\n")[0]
        a = {"training": "no" if biz else "unless_opted_out",
             "training_quote": state["quote"] or ("we do not train on your inputs or outputs by default" if biz else "we may use your content to train our models unless you opt out"),
             "training_source": 1, "retention": "Deleted within 30 days", "retention_quote": "Deleted chats are removed within 30 days", "retention_source": 1}
    else:
        a = {"rating": state["rating"], "reason": "", "tip": "Please use the approved ChatGPT business account for customer data."}
    return httpx.Response(200, json={"choices": [{"message": {"content": state["raw"] or json.dumps(a)}}], "usage": {"total_tokens": 900}})


reset()
