// Text from the server is only ever added as text, never as HTML.
const app = document.getElementById("app"), toastBox = document.getElementById("toast");
const RATINGS = ["Urgent", "Needs review", "Coach"], FIXES = ["Key replaced", "Team coached", "Tool approved", "Data removed", "Not a risk"];
const TRAIN = { yes: "Used for training", unless_opted_out: "Used for training unless the user opts out", no: "Not used for training by default", unknown: "Not clear" };
let me = null, timer = null, tab = "open", drawn = "", toastTimer, qSearch = "", qRating = "all";

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (["value", "checked", "disabled", "hidden", "selected"].includes(k)) e[k] = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  return add(e, kids);
}
const flat = kids => kids.flat(Infinity).filter(x => x != null && x !== false);
function add(node, ...kids) { node.append(...flat(kids)); return node; }
function fill(node, ...kids) { node.replaceChildren(...flat(kids)); }
const when = t => t ? new Date(t * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "Never";
const cls = r => r.split(" ")[0], list = l => l.map(x => x.name + (x.count > 1 ? ` (${x.count})` : "")).join(", ") || "Nothing sensitive";
const can = role => ({ viewer: 0, analyst: 1, admin: 2 })[me.role] >= ({ viewer: 0, analyst: 1, admin: 2 })[role];
function toast(m) { toastBox.textContent = m; clearTimeout(toastTimer); toastTimer = setTimeout(() => toastBox.textContent = "", 5000); }

async function api(method, path, body, background) {
  let r;
  const headers = { ...(body ? { "Content-Type": "application/json" } : {}), ...(me ? { "X-CSRF-Token": me.csrf } : {}), ...(background ? { "X-Background": "1" } : {}) };
  try { r = await fetch("/api" + path, { method, headers, body: body ? JSON.stringify(body) : undefined, credentials: "same-origin" }); }
  catch { throw Error("LeakLevel can't be reached. Check your connection."); }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && me) { me = null; signIn("You were signed out. Sign in to continue."); }
  if (!r.ok) throw Error(typeof j.detail === "string" ? j.detail : "This didn't work. Try again.");
  return j;
}
function act(fn) {
  return async ev => {
    ev?.preventDefault?.();
    const b = ev?.submitter || ev?.currentTarget; if (b) b.disabled = true;
    try { await fn(ev); } catch (e) { toast(e.message); } finally { if (b) b.disabled = false; }
  };
}
let ids = 0;
function field(label, input, hint) { input.id ||= "f" + (++ids); return el("div", { class: "field" }, el("label", { for: input.id }, label), input, hint && el("p", { class: "small muted" }, hint)); }
const pick = (options, value, props = {}) => el("select", props, options.map(o => el("option", { value: o[0] ?? o, selected: (o[0] ?? o) === value }, o[1] ?? o)));
const ACCOUNTS = [["personal", "Personal"], ["business", "Business"]], ROLES = [["viewer", "Viewer"], ["analyst", "Analyst"], ["admin", "Admin"]];
const table = (heads, rows) => el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, heads.map(h => el("th", { scope: "col" }, h)))), el("tbody", {}, rows.map(r => el("tr", {}, r.map(c => el("td", {}, c)))))));
const brand = () => el("div", { class: "brand" }, el("img", { src: "/static/icon.svg", alt: "" }), "LeakLevel");

// Sign in
function signIn(message) {
  clearInterval(timer);
  const email = el("input", { type: "email", autocomplete: "username", required: true, maxlength: 254 }), pw = el("input", { type: "password", autocomplete: "current-password", required: true, maxlength: 128 });
  const code = el("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7 }), codeRow = field("Code from your authenticator app", code), msg = el("p", { class: "error", role: "alert" }, message || "");
  codeRow.hidden = true;
  const form = el("form", {}, el("h1", {}, "Sign in"), field("Email", email), field("Password", pw), codeRow, msg, el("button", { class: "btn" }, "Sign in"));
  form.addEventListener("submit", async e => {
    e.preventDefault(); e.submitter.disabled = true; msg.textContent = "";
    try {
      const r = await api("POST", "/session", { email: email.value, password: pw.value, code: code.value });
      if (r.code_needed) { codeRow.hidden = false; code.required = true; code.focus(); } else return await start();
    } catch (x) { msg.textContent = x.message; }
    e.submitter.disabled = false;
  });
  fill(app, el("div", { class: "signin" }, form, el("aside", {}, brand(), el("p", {}, "Know which AI use needs action, and why."))));
  email.focus();
}

// Frame and pages
const PAGES = { queue: ["Queue", queue], tools: ["AI tools", tools], connections: ["Connections", connections], settings: ["Rules", rules, "admin"], access: ["Access", access, "admin"], audit: ["Audit trail", auditPage, "admin"], account: ["Your account", account] };
async function start() { me = await api("GET", "/session"); await route(); }
async function route() {
  if (!me) return;
  clearInterval(timer); drawn = "";
  let [name, id] = location.hash.slice(2).split("/");
  if (!PAGES[name] || (PAGES[name][2] && !can(PAGES[name][2]))) name = "queue";
  const nav = el("nav", { "aria-label": "Main" }, brand(), Object.entries(PAGES).filter(([k, p]) => k !== "account" && (!p[2] || can(p[2]))).map(([k, p]) => el("a", { href: "#/" + k, "aria-current": k === name && "page" }, p[0])),
    el("div", { class: "me" }, el("a", { href: "#/account", "aria-current": name === "account" && "page" }, "Your account"), el("button", { onclick: act(async () => { await api("DELETE", "/session"); me = null; location.hash = ""; signIn(); }) }, "Sign out")));
  const main = el("main", { class: name === "queue" ? "" : "page" });
  const holder = name === "queue" ? el("div") : main;
  fill(app, el("div", { class: "frame" }, nav, holder));
  document.title = PAGES[name][0] + " | LeakLevel";
  try { await PAGES[name][1](holder, id); } catch (e) { if (me) add(holder, el("p", { class: "error", role: "alert" }, e.message)); }
}
const head = (title, text, ...actions) => el("div", { class: "head" }, el("div", {}, el("h1", {}, title), text && el("p", { class: "muted" }, text)), actions);

// Queue
async function queue(root, id) {
  const left = el("section", { class: "list", "aria-label": "Events" }), right = el("section", { class: "pane", "aria-label": "Selected event" });
  add(root, el("div", { class: "queue" + (id ? " open" : "") }, left, right));
  let last = "";
  async function refresh(background) {
    const d = await api("GET", "/events", null, background), key = JSON.stringify(d) + tab + qSearch + qRating;
    if (key === last) return; last = key;
    const open = d.events.filter(e => !e.resolution), base = tab === "open" ? open : d.events.filter(e => e.resolution), urgent = open.filter(e => e.rating === "Urgent").length;
    const term = qSearch.trim().toLowerCase();
    const shown = base.filter(e => (qRating === "all" || e.rating === qRating) && (!term || `${e.team} ${e.tool} ${e.account} ${list(e.labels)}`.toLowerCase().includes(term)));
    const y = left.scrollTop, hadFocus = document.activeElement?.id === "q-search";
    const search = el("input", { id: "q-search", class: "search", type: "search", placeholder: "Filter by team, tool, or data...", value: qSearch, "aria-label": "Filter events", oninput: ev => { qSearch = ev.target.value; refresh(); } });
    fill(left, el("header", {}, el("h1", {}, urgent ? `${urgent} urgent ${urgent === 1 ? "event" : "events"}` : "Nothing urgent"),
      el("p", { class: "muted" }, d.waiting ? [el("span", { class: "live-dot", "aria-hidden": true }), `Rating ${d.waiting} more now`] : `${open.length} open in total`), d.unapproved ? el("p", {}, el("a", { href: "#/tools" }, `${d.unapproved} unapproved AI ${d.unapproved === 1 ? "account" : "accounts"} in use`)) : null, (can("analyst") || d.events.length) ? el("div", { class: "bar" }, can("analyst") && el("button", { class: "btn plain", onclick: addEvent }, "Add an event"),
        can("analyst") && el("button", { class: "btn plain", disabled: d.simulation.running, onclick: act(async () => { await api("POST", "/simulation"); toast("New made-up events will arrive over the next minute"); await refresh(); }) }, d.simulation.running ? [el("span", { class: "live-dot", "aria-hidden": true }), "Simulating"] : "Simulate activity"),
        d.events.length ? el("a", { class: "btn plain", href: "/api/events/export", download: "leaklevel-events.csv" }, "Export CSV") : null) : null, d.simulation.problem && el("p", { class: "error small" }, d.simulation.problem)),
      el("div", { class: "tabs" }, [["open", "Open"], ["resolved", "Resolved"]].map(([k, t]) => el("button", { "aria-pressed": String(tab === k), onclick: act(async () => { tab = k; await refresh(); }) }, t))),
      el("div", { class: "filters" }, search, el("div", { class: "pills", role: "group", "aria-label": "Filter by rating" }, [["all", "All"], ...RATINGS.map(r => [r, r])].map(([k, t]) => el("button", { class: "pill", "aria-pressed": String(qRating === k), onclick: () => { qRating = k; refresh(); } }, t)))),
      RATINGS.map(r => { const g = shown.filter(e => e.rating === r); return g.length ? [el("h2", { class: cls(r) }, r, el("span", {}, String(g.length))), g.map(e => el("a", { class: "item", href: "#/queue/" + e.id, "aria-current": e.id === id && "true" }, el("div", { class: "item-top" }, el("b", {}, list(e.labels)), el("span", { class: "badge " + cls(e.rating) }, e.rating)), el("span", { class: "small muted" }, `${e.team} · ${e.tool} · ${e.account}`)))] : null; }),
      !shown.length && el("p", { class: "quiet" }, (qSearch || qRating !== "all") ? "No matching events." : tab === "open" ? (d.no_action || d.events.length || d.waiting ? "No open events." : "No events yet. Connect the browser extension or an API key under Access, or simulate activity.") : "No resolved events yet."),
      d.no_action ? el("div", { class: "quiet" }, el("b", { class: "Ignore" }, `${d.no_action} ${d.no_action === 1 ? "event needs" : "events need"} no action`), el("p", { class: "small" }, "Only counted, to respect employees' privacy.")) : null);
    if (hadFocus) { search.focus(); search.setSelectionRange(qSearch.length, qSearch.length); }
    left.scrollTop = y;
    if (!id && !right.childElementCount) add(right, el("div", {}, el("h2", {}, "Choose an event"), el("p", { class: "muted" }, "You'll see why it got its rating, who should act, and what left the company.")));
    if (id) await event(right, id, refresh, background);
  }
  await refresh();
  timer = setInterval(() => refresh(true).catch(() => { }), 2000);
}
async function event(root, id, refresh, background) {
  const e = await api("GET", "/events/" + id, null, background), key = JSON.stringify([e.rating, e.result, e.resolution, e.requests.length && e.rating]);
  if (key === drawn) return; drawn = key;
  const r = e.result, box = el("div", {}, el("a", { class: "back", href: "#/queue" }, "Back to the queue"));
  fill(root, box);
  if (!r) { add(box, el("p", { class: "verdict" }, "Rating"), el("p", { class: "reason" }, `Checking ${e.tool}'s data policy. This usually takes a few seconds.`)); return; }
  const change = v => act(async () => { await api("PUT", `/events/${id}/resolution`, { resolution: v() || null }); toast(v() ? "Marked as resolved" : "Reopened"); await refresh(); });
  const fix = pick([["", "Choose what was done"], ...FIXES.map(f => [f, f])], "", { "aria-label": "What was done" });
  add(box, el("p", { class: "verdict " + cls(r.rating) }, r.rating), el("p", { class: "reason" }, r.reason),
    el("dl", { class: "act" }, [["Who acts", r.who], ["AI account", `${e.tool}, ${r.account || e.account}, ${r.approved ? "approved" : "not approved"} by the company`], r.tip && ["Tip for the team", r.tip], ["Decided by", r.decided_by + (r.suggested && r.suggested !== r.rating ? ` (the model suggested ${r.suggested})` : "")], ["Received", `${when(e.received)}, from ${e.source}`], e.resolution && ["Resolved", `${e.resolution}, by ${e.resolved_by}`]].filter(Boolean).map(([a, b]) => [el("dt", {}, a), el("dd", {}, b)])));
  if (can("analyst")) add(box, el("div", { class: "bar" }, e.resolution ? el("button", { class: "btn plain", onclick: change(() => "") }, "Reopen") : [fix, el("button", { class: "btn", onclick: ev => fix.value ? change(() => fix.value)(ev) : fix.focus() }, "Mark as resolved")],
    el("button", { class: "btn plain", onclick: act(async () => { await api("POST", `/events/${id}/recheck`); await refresh(); }) }, "Check again")));
  const sent = e.requests.filter(s => s.status !== "blocked"), blocked = e.requests.length - sent.length, to = "To " + [...new Set(sent.map(s => s.service))].sort().reverse().join(" and "), li = (a, b) => el("li", {}, a, b && el("span", {}, b));
  add(box, el("div", { class: "boundary" },
    el("div", { class: "inside" }, el("h2", {}, "Stayed inside"), el("ul", {}, li("The pasted text", `${e.characters} characters, labelled in memory and never saved`), li("The matched values", "Such as names, emails and keys"), li(`Team: ${e.team}`))),
    el("div", { class: "outside" }, el("h2", {}, "Sent outside"), sent.length ? el("ul", {}, li(`Tool: ${e.tool}`, to), li(`Account: ${r.account}`, to), sent.some(s => s.facts.data) && li(`Company approved: ${r.approved ? "yes" : "no"}`, "To Nebius"), sent.some(s => s.facts.data) && li(`Labels: ${list(e.labels)}`, "To Nebius, as names and counts")) : el("p", {}, r.policy?.saved ? "Nothing. A saved policy was used." : "Nothing. This was decided inside."),
      blocked > 0 && el("p", { class: "error" }, `${blocked} blocked by the outbound data check`))));
  const p = r.policy;
  if (p) add(box, el("section", { class: "section" }, el("h2", {}, `What ${e.tool}'s policy says`), [["training", "Training", TRAIN[p.training]], ["retention", "Kept for", p.retention === "unknown" ? "Not clear" : p.retention]].map(([k, t, v]) =>
    el("div", { class: "evidence" }, el("div", { class: "muted" }, t), el("div", {}, el("b", {}, v), p[k + "_url"] && [el("q", {}, p[k + "_quote"]), link(p[k + "_url"])]))), el("p", { class: "small muted" }, `Checked ${when(p.fetched)}. LeakLevel confirmed that each quote appears on the page.`)));
  if (p?.other_sites?.length && can("admin") && !e.resolution) add(box, el("section", { class: "section" }, el("h2", {}, `Which site belongs to ${e.tool}?`), el("p", { class: "muted" }, "These appeared in the search. Confirm one only if you're sure it's the maker's own site."),
    el("div", { class: "bar" }, p.other_sites.map(domain => el("button", { class: "btn plain", onclick: act(async () => { await api("POST", "/sites", { tool: e.tool, domain }); await api("POST", `/events/${id}/recheck`); await refresh(); }) }, domain)))));
  if (p && p.training !== "unknown" && can("analyst")) {
    const other = e.account === "personal" ? "business" : "personal", out = el("div", { "aria-live": "polite" });
    add(box, el("section", { class: "section" }, el("h2", {}, "Compare accounts"), el("p", { class: "muted" }, "See how the same data would be rated on the other type of account."), el("div", { class: "bar" }, el("button", { class: "btn plain", onclick: act(async () => {
      fill(out, el("p", { class: "compare" }, "Checking")); try { const c = await api("POST", `/events/${id}/compare`, { account: other }); fill(out, el("div", { class: "compare" }, el("strong", { class: cls(c.rating) }, c.rating), el("p", {}, c.reason), c.policy?.training_url && link(c.policy.training_url))); } catch (x) { fill(out); throw x; }
    }) }, `Rate as a ${other} account`)), out));
  }
  if (e.requests.length) add(box, el("section", { class: "section" }, el("h2", {}, "Every request, exactly as sent"), e.requests.map(s => el("details", {}, el("summary", {}, el("b", {}, s.service), ` ${s.purpose.toLowerCase()}, ${s.status}${s.ms ? `, ${(s.ms / 1000).toFixed(1)} s` : ""}`), el("pre", { tabindex: 0 }, s.body ? JSON.stringify(s.body, null, 2) : "Blocked before sending.")))));
}
const link = (u, words = "Open the policy page") => /^https:\/\//.test(u) ? el("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, words) : null;
function dialog(title, ...kids) { const d = el("dialog", { "aria-label": title }, el("h2", {}, title), kids); d.addEventListener("close", () => d.remove()); document.body.append(d); d.showModal(); return d; }
function addEvent() {
  const team = el("input", { required: true, maxlength: 60, value: "Your team" }), tool = el("input", { required: true, maxlength: 60, value: "ChatGPT" }), acc = pick(ACCOUNTS), text = el("textarea", { rows: 6, required: true, maxlength: 20000 });
  const d = dialog("Add an event", el("form", { onsubmit: act(async () => { const r = await api("POST", "/events", { team: team.value, tool: tool.value, account: acc.value, text: text.value }); d.close(); tab = "open"; location.hash = "#/queue/" + r.id; }) },
    field("Team", team), el("div", { class: "row field" }, field("AI tool", tool), field("Account", acc)), field("Pasted text", text, "Use made-up data in the demo. The text is labelled, then discarded."), el("div", { class: "bar" }, el("button", { class: "btn plain", type: "button", onclick: () => d.close() }, "Cancel"), el("button", { class: "btn" }, "Add event"))));
}

// Other pages
async function tools(root) {
  const holder = el("div"); let last = "";
  root.append(holder);
  async function refresh(background) {
    const d = await api("GET", "/tools", null, background), key = JSON.stringify([d.in_use, d.scan, d.policies.length]);
    if (key === last) return; last = key;
    const bad = d.in_use.filter(t => t.status === "not approved").length;
    const WORDS = { "not approved": ["Not approved", "Urgent"], "check account": ["Check which account", "Coach"], approved: ["Approved", "Ignore"] };
    const seen = t => [t.pastes && `${t.pastes} ${t.pastes === 1 ? "paste" : "pastes"}`, t.visits && `opened ${t.visits} ${t.visits === 1 ? "time" : "times"}`, t.network && `${t.network} in the network log`].filter(Boolean).join(", ");
    fill(holder, head(bad ? `${bad} unapproved AI ${bad === 1 ? "account" : "accounts"} in use` : "No unapproved AI found", "Counted by team, never by person.", can("analyst") && el("button", { class: "btn", disabled: d.scan.running, onclick: scanLog }, d.scan.running ? "Scanning" : "Scan a network log")),
      d.scan.message && el("p", { class: "muted", role: "status" }, d.scan.message),
      d.in_use.length ? table(["Tool", "Account", "Status", "Seen", "With sensitive data", "Teams", "Last seen", ""], d.in_use.map(t => [el("b", {}, t.tool), t.account, el("b", { class: WORDS[t.status][1] }, WORDS[t.status][0]), seen(t), t.account === "unknown" ? "Not known" : String(t.sensitive), t.teams.join(", ") || "Not known", when(t.last),
        t.status === "not approved" && t.account !== "unknown" && can("admin") ? el("button", { class: "btn plain", onclick: act(async () => { await api("POST", "/approved", { tool: t.tool, account: t.account }); toast(`${t.tool} approved`); await refresh(); }) }, "Approve") : link(t.evidence, "See the source")])) : el("p", {}, "Nothing seen yet. Connect the browser extension, or scan a network log."),
      el("section", { class: "section" }, el("h2", {}, "Data policies"), el("p", { class: "muted" }, "What each tool's own site says. Policies are looked up again when they expire."),
        d.policies.length ? table(["Tool", "Account", "Training", "Kept for", "Checked", "Source"], d.policies.map(p => [el("b", {}, p.tool), p.account, TRAIN[p.training], p.retention === "unknown" ? "Not clear" : p.retention, when(p.fetched), link(p.training_url)])) : el("p", {}, "No policies checked yet. They appear here once an event needs one.")));
  }
  function scanLog() {
    const text = el("textarea", { rows: 9, required: true, maxlength: 100000, placeholder: "chatgpt.com\nexample-notes.ai" });
    const step = el("div"), go = async confirmed => {
      const r = await api("POST", "/discovery", { text: text.value, confirmed });
      if (r.started) { d.close(); toast("Scan started"); return refresh(); }
      fill(step, el("p", {}, "These new addresses will be sent to Tavily and Nebius to find out what they are. Go back if any of them is private."), el("div", { class: "key" }, r.look_up.join(", ")),
        el("div", { class: "bar" }, el("button", { class: "btn plain", onclick: () => fill(step, form) }, "Go back"), el("button", { class: "btn", onclick: act(() => go(true)) }, "Look them up")));
    };
    const form = el("form", { onsubmit: act(() => go(false)) }, field("Website addresses", text, "Paste lines from a DNS, firewall or proxy log. Only website names are used, and the log is not saved. You'll confirm before anything is sent."),
      el("div", { class: "bar" }, el("button", { class: "btn plain", type: "button", onclick: () => d.close() }, "Cancel"), el("button", { class: "btn" }, "Continue")));
    step.append(form); const d = dialog("Scan a network log", step);
  }
  await refresh();
  timer = setInterval(() => refresh(true).catch(() => { }), 2000);
}
async function connections(root) {
  const holder = el("div"), job = { Nebius: "Reads policy pages and weighs risk", Tavily: "Finds each tool's current policy" };
  let last = ""; root.append(holder);
  async function refresh(background) {
    const d = await api("GET", "/connections", null, background), key = JSON.stringify(d);
    if (key === last) return; last = key;
    fill(holder, head("Connections", "Activity in the last 24 hours. Updates automatically."), el("div", { class: "cols" }, d.services.map(s => el("section", { class: "service" }, el("h2", {}, s.service), el("p", { class: "muted" }, job[s.service]), el("dl", {}, [
      ["Status", !s.connected ? "Not connected" : s.state === "paused" ? "Paused after errors" : s.last ? "Working" : "No successful calls yet"], ["Requests", s.calls], ["Successful", s.good], ["Blocked before sending", s.blocked], ["Average time", s.ms ? (s.ms / 1000).toFixed(1) + " s" : "None yet"], ["Last success", when(s.last)], ...(s.service === "Nebius" ? [["Tokens used", s.tokens.toLocaleString()], ["Model", d.model], ["Backup model", d.fallback || "None"]] : [])].map(([a, b]) => [el("dt", {}, a), el("dd", {}, String(b))]))))),
      el("p", { class: "section muted" }, `Up to ${d.daily_limit} requests are allowed each day. Policies are looked up again after ${d.policy_hours} hours. Events are deleted after ${d.retention_days} days.`));
  }
  await refresh();
  timer = setInterval(() => refresh(true).catch(() => { }), 5000);
}
async function rules(root) {
  const again = () => route(), [d, w, s] = await Promise.all([api("GET", "/tools"), api("GET", "/code-words"), api("GET", "/data-rules")]), site = el("input", { required: true, maxlength: 253, placeholder: "example.com" }), siteTool = el("input", { required: true, maxlength: 60 }), tool = el("input", { required: true, maxlength: 60 }), acc = pick(ACCOUNTS, "business"), word = el("input", { required: true, minlength: 4, maxlength: 60 });
  add(root, head("Rules", "Changes apply to new events and rechecks."), el("div", { class: "cols" },
    el("section", {}, el("h2", {}, "Approved AI tools"), table(["Tool", "Account", ""], d.approved.map(a => [a.tool, a.account, el("button", { class: "btn danger", onclick: act(async () => { await api("POST", "/approved/remove", a); again(); }) }, "Remove")])),
      el("form", { class: "section", onsubmit: act(async () => { await api("POST", "/approved", { tool: tool.value, account: acc.value }); again(); }) }, el("div", { class: "row" }, field("AI tool", tool), field("Account", acc), el("button", { class: "btn" }, "Approve")))),
    el("section", {}, el("h2", {}, "Confidential names"), el("p", { class: "muted" }, "Project names that mark text as unreleased work. They never leave LeakLevel."), table(["Name", ""], w.map(x => [x.word, el("button", { class: "btn danger", onclick: act(async () => { await api("POST", "/code-words/remove", x); again(); }) }, "Remove")])),
      el("form", { class: "section", onsubmit: act(async () => { await api("POST", "/code-words", { word: word.value }); again(); }) }, el("div", { class: "row" }, field("Name", word), el("button", { class: "btn" }, "Add"))))),
    el("section", { class: "section" }, el("h2", {}, "Data types"), el("p", { class: "muted" }, "How serious each type is, and who handles it. Keys and passwords are always critical."), table(["Data type", "Level", "Who acts", ""], s.data.map(r => {
      if (r.id === "access_key") return [r.name, "Critical", r.owner, ""];
      const lv = pick([["medium", "Medium"], ["high", "High"]], r.level, { "aria-label": "Level for " + r.name }), ow = el("input", { value: r.owner, maxlength: 60, "aria-label": "Who acts on " + r.name });
      return [r.name, lv, ow, el("button", { class: "btn plain", onclick: act(async () => { await api("PUT", "/data-rules", { id: r.id, level: lv.value, owner: ow.value }); toast("Rule saved"); }) }, "Save")];
    }))),
    el("section", { class: "section" }, el("h2", {}, "Official sites"), el("p", { class: "muted" }, "Policies only count if they come from the tool maker's own site."), table(["Tool", "Site", ""], s.sites.map(x => [x.tool, x.domain, el("button", { class: "btn danger", onclick: act(async () => { await api("POST", "/sites/remove", x); again(); }) }, "Remove")])),
      el("form", { class: "section", onsubmit: act(async () => { await api("POST", "/sites", { tool: siteTool.value, domain: site.value }); again(); }) }, el("div", { class: "row" }, field("AI tool", siteTool), field("Site", site), el("button", { class: "btn" }, "Add")))));
}
async function access(root) {
  const [us, ks] = await Promise.all([api("GET", "/users"), api("GET", "/keys")]), i = (p = {}) => el("input", { required: true, maxlength: 60, ...p });
  function addPerson() {
    const name = i(), email = i({ type: "email", maxlength: 254 }), role = pick(ROLES, "viewer"), pw = i({ type: "password", autocomplete: "new-password", minlength: 14, maxlength: 128 });
    const d = dialog("Add a person", el("form", { onsubmit: act(async () => { await api("POST", "/users", { name: name.value, email: email.value, role: role.value, password: pw.value }); d.close(); toast("Person added"); route(); }) }, field("Name", name), field("Email", email), field("Role", role, "Viewers read. Analysts also act on events. Admins also manage rules and access."), field("First password", pw, "At least 14 characters. Ask them to change it."), el("div", { class: "bar" }, el("button", { class: "btn plain", type: "button", onclick: () => d.close() }, "Cancel"), el("button", { class: "btn" }, "Add person"))));
  }
  const edit = (u, c) => act(async () => { try { await api("PUT", "/users/" + u.id, { role: u.role, active: !!u.active, ...c() }); toast("Access changed"); } finally { route(); } });
  const kn = i();
  add(root, head("Access", "People and systems that can use LeakLevel.", el("button", { class: "btn", onclick: addPerson }, "Add a person")),
    table(["Name", "Email", "Role", "Two-step sign-in", ""], us.map(u => { const mine = u.email === me.email, s = pick(ROLES, u.role, { "aria-label": "Role for " + u.name, disabled: mine }); s.addEventListener("change", edit(u, () => ({ role: s.value }))); return [el("b", {}, u.name), u.email, s, u.two_step ? "On" : "Off", mine ? "You" : el("button", { class: "btn " + (u.active ? "danger" : "plain"), onclick: edit(u, () => ({ active: !u.active })) }, u.active ? "Turn off access" : "Turn on access")]; })),
    el("section", { class: "section" }, el("h2", {}, "API keys"), el("p", { class: "muted" }, "Let your monitoring tools send events to LeakLevel. A key can only add events."),
      table(["Name", "Key", "Created", "Last used", ""], ks.map(k => [k.name, "Ends in " + k.hint, when(k.created), when(k.used), k.revoked ? "Revoked" : el("button", { class: "btn danger", onclick: act(async () => { await api("DELETE", "/keys/" + k.id); route(); }) }, "Revoke")])),
      el("form", { class: "section", onsubmit: act(async () => { const r = await api("POST", "/keys", { name: kn.value }); const d = dialog("Copy this key now", el("p", {}, "It won't be shown again."), el("div", { class: "key" }, r.key), el("div", { class: "bar" }, el("button", { class: "btn plain", type: "button", onclick: () => navigator.clipboard?.writeText(r.key).then(() => toast("Key copied")) }, "Copy key"), el("button", { class: "btn", onclick: () => d.close() }, "Done"))); d.addEventListener("close", route); }) }, el("div", { class: "row" }, field("System name", kn), el("button", { class: "btn" }, "Create key")))));
}
async function auditPage(root) {
  const d = await api("GET", "/audit"), say = a => (a[0].toUpperCase() + a.slice(1)).replaceAll("_", " ");
  let q = "";
  const body = el("div"), search = el("input", { class: "search", type: "search", placeholder: "Filter by actor, action, or details...", "aria-label": "Filter audit entries", oninput: ev => { q = ev.target.value; render(); } });
  function render() {
    const term = q.trim().toLowerCase(), rows = d.entries.filter(e => !term || `${e.actor} ${say(e.action)} ${e.target} ${e.ip}`.toLowerCase().includes(term));
    fill(body, rows.length ? table(["Time", "Who", "Action", "Details", "Address"], rows.map(e => [when(e.time), e.actor, say(e.action), e.target, e.ip])) : el("p", { class: "muted" }, "No matching audit entries."));
  }
  render();
  add(root, head("Audit trail", "The latest 300 entries. Each one is signed together with the entry before it.", el("a", { class: "btn plain", href: "/api/audit/export", download: "leaklevel-audit.csv" }, "Export CSV")),
    d.damaged ? el("p", { class: "notice error", role: "alert" }, `Entry ${d.damaged} was changed or an entry before it was removed.`) : el("p", { class: "ok Ignore" }, "All signatures match."),
    el("div", { class: "audit-bar" }, search), body);
}
async function account(root) {
  const pw = (n, a) => el("input", { type: "password", required: true, autocomplete: a, maxlength: 128, minlength: n }), cur = pw(1, "current-password"), next = pw(14, "new-password"), check = pw(1, "current-password"), two = el("section", {}, el("h2", {}, "Two-step sign-in"));
  if (me.two_step) add(two, el("p", {}, "On. You'll need a code from your authenticator app each time you sign in."));
  else add(two, el("p", { class: "muted" }, "Protects your account even if someone learns your password."), el("form", { class: "section", onsubmit: act(async () => {
    const r = await api("POST", "/account/two-step", { password: check.value }), code = el("input", { inputmode: "numeric", pattern: "[0-9]{6}", required: true, maxlength: 6, autocomplete: "one-time-code" });
    const d = dialog("Scan this with your authenticator app", el("img", { class: "qr", src: r.qr, alt: "QR code for your authenticator app" }), el("p", { class: "small muted" }, "Or type in this key"), el("div", { class: "key" }, r.key), el("form", { onsubmit: act(async () => { await api("PUT", "/account/two-step", { code: code.value }); d.close(); toast("Two-step sign-in is on"); await start(); }) }, field("Code from the app", code), el("div", { class: "bar" }, el("button", { class: "btn" }, "Turn on"))));
  }) }, field("Current password", check), el("div", { class: "bar" }, el("button", { class: "btn" }, "Set up"))));
  add(root, head(me.name, `${me.email}, ${me.role}`), el("div", { class: "cols" }, two, el("section", {}, el("h2", {}, "Change password"), el("p", { class: "muted" }, "This signs you out everywhere else."), el("form", { class: "section", onsubmit: act(async e => { await api("POST", "/account/password", { current: cur.value, new: next.value }); e.target.reset(); toast("Password changed"); }) }, field("Current password", cur), field("New password", next, "At least 14 characters."), el("div", { class: "bar" }, el("button", { class: "btn" }, "Change password"))))));
}

addEventListener("hashchange", route);
start().catch(() => signIn());
