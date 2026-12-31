// Pages can't read the saved API key.
chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
chrome.runtime.onInstalled.addListener(d => d.reason === "install" && chrome.runtime.openOptionsPage());
chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());

chrome.runtime.onMessage.addListener((m, sender, reply) => {
  if (sender.id !== chrome.runtime.id || !m.tool) return;
  if (m.visit) { visit(m.tool); return; }
  if (!m.text) return;
  send(m).then(message => reply({ message }));
  return true;
});

async function visit(tool) {
  const today = new Date().toDateString(), s = await chrome.storage.local.get(["server", "key", "team", "account", "visits"]), visits = s.visits || {};
  if (!s.server || !s.key || visits[tool] === today) return;
  try { const r = await post(s, "/api/v1/visits", { team: s.team, tool, account: s.account }); if (r.ok) await chrome.storage.local.set({ visits: { ...visits, [tool]: today } }); } catch { }
}

const post = (s, path, body) => fetch(s.server + path, {
  method: "POST", credentials: "omit", redirect: "error",
  headers: { "Content-Type": "application/json", Authorization: "Bearer " + s.key }, body: JSON.stringify(body)
});

async function send({ tool, text }) {
  const s = await chrome.storage.local.get(["server", "key", "team", "account"]);
  if (!s.server || !s.key) return "LeakLevel isn't set up in this browser yet.";
  try {
    const r = await post(s, "/api/v1/events", { team: s.team, tool, account: s.account, text });
    return r.ok ? "Your paste was checked by LeakLevel." : "LeakLevel couldn't check this paste (error " + r.status + ").";
  } catch { return "LeakLevel can't be reached."; }
}
