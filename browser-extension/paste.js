// Runs only on the AI sites listed in manifest.json. It sees that the site was opened and what is pasted, not typing or replies.
const TOOLS = { "chatgpt.com": "ChatGPT", "claude.ai": "Claude", "gemini.google.com": "Gemini", "chat.deepseek.com": "DeepSeek", "www.perplexity.ai": "Perplexity", "copilot.microsoft.com": "Microsoft Copilot", "grok.com": "Grok", "chat.mistral.ai": "Mistral" };
// Tell LeakLevel this AI tool was opened: its name only, at most once a day.
chrome.runtime.sendMessage({ visit: true, tool: TOOLS[location.hostname] }).catch(() => { });

document.addEventListener("paste", e => {
  const text = e.clipboardData?.getData("text/plain").trim();
  if (!e.isTrusted || !text) return;
  chrome.runtime.sendMessage({ tool: TOOLS[location.hostname], text: text.slice(0, 20000) }).then(r => note(r?.message)).catch(() => { });
}, true);

function note(message) {            // employees always see when a paste was checked
  if (!message) return;
  const box = document.createElement("div");
  box.textContent = message;
  Object.assign(box.style, { position: "fixed", right: "20px", bottom: "20px", zIndex: 2147483647, background: "#14304f", color: "#fff", padding: "12px 18px", borderRadius: "4px", font: "15px system-ui, sans-serif" });
  document.documentElement.append(box);
  setTimeout(() => box.remove(), 4000);
}
