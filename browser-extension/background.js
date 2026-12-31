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

// Revalidate the destination before attaching the API key. Settings are checked
// when saved too, but this protects against stale or manually altered storage.
const post = (s, path, body) => {
  const u = new URL(s.server);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  if (u.username || u.password || u.search || u.hash || u.pathname !== "/" ||
      (u.protocol !== "https:" && !(u.protocol === "http:" && local))) {
    throw new Error("Unsafe LeakLevel server address.");
  }
  return fetch(new URL(path, u.origin).toString(), {
    method: "POST", credentials: "omit", redirect: "error",
    signal: AbortSignal.timeout(10000),
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + s.key }, body: JSON.stringify(body)
  });
};

async function send({ tool, text }) {
  const s = await chrome.storage.local.get(["server", "key", "team", "account"]);
  if (!s.server || !s.key) return "LeakLevel isn't set up in this browser yet.";
  try {
    const r = await post(s, "/api/v1/events", { team: s.team, tool, account: s.account, text });
    return r.ok ? "Your paste was checked by LeakLevel." : "LeakLevel couldn't check this paste (error " + r.status + ").";
  } catch (e) {
    return e?.name === "TimeoutError" || e?.name === "AbortError"
      ? "LeakLevel request timed out. Try again."
      : "LeakLevel can't be reached or the server address is invalid.";
  }
}
