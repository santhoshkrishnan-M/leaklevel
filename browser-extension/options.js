const $ = id => document.getElementById(id), FIELDS = ["server", "key", "team", "account"];
chrome.storage.local.get(FIELDS).then(s => FIELDS.forEach(f => { if (s[f]) $(f).value = s[f]; }));
document.querySelector("form").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    const u = new URL($("server").value.trim()), local = ["localhost", "127.0.0.1"].includes(u.hostname);
    if (u.protocol !== "https:" && !local) throw Error("Use an https address so pasted text is protected on the way.");
    if (!local && !await chrome.permissions.request({ origins: [`https://${u.hostname}/*`] })) throw Error("LeakLevel needs permission to contact that server.");
    await chrome.storage.local.set({ server: u.origin, key: $("key").value.trim(), team: $("team").value.trim(), account: $("account").value });
    $("status").textContent = "Settings saved. Paste made-up text into an AI tool to test it.";
  } catch (x) { $("status").textContent = x instanceof TypeError ? "Enter a full address, such as http://localhost:8000" : x.message; }
});
