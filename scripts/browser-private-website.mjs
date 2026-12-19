// Drives a fresh headless Chrome to a private website through `magicpipes up --no-admin`, as a
// person would open one: the site's own name, with Chrome told where `up` put it
// (`--host-resolver-rules`), since without administrator rights there is no name in the hosts
// file. Checks that the page loads with no sign-in, that the page's own fetch and WebSocket work,
// and that a page of another origin can link to it but gets nothing from it in the background.
// Used by the ignored e2e test `browser_opens_a_private_website_through_up`; plain HTTP clients
// don't apply the browser's rules about other sites, which is what this is for.
//
//   node scripts/browser-private-website.mjs '{"chrome": "...", "site": "https://wiki.home.example/",
//     "other": "http://127.0.0.1:…/", "resolve": "MAP wiki.home.example:443 127.0.0.1:…",
//     "profile": "/tmp/…"}'
//
// The site's `/` shows a page, `/whoami` says who is asking, and `/ws` echoes WebSocket messages.
// The other origin's page links to the site (`#link`) and asks it for an image and a fetch.
//
// Prints one JSON document: {"first": {url, text}, "whoami", "ws", "background": [{url, status or failed}],
// "linked": {url, text}, "errors": [...]}. Needs Node 22 or newer (built-in fetch and WebSocket)
// and Chrome; nothing to install. The certificate is accepted as `browser-sign-in.mjs` accepts it.

import { spawn } from "node:child_process";

const opts = JSON.parse(process.argv[2]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const port = 9300 + Math.floor(Math.random() * 600);
const chrome = spawn(opts.chrome, [
  "--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${opts.profile}`,
  "--ignore-certificate-errors", "--no-first-run", "--no-default-browser-check",
  `--host-resolver-rules=${opts.resolve}`, "about:blank",
], { stdio: "ignore" });

const site = new URL(opts.site).origin;
const errors = [];
// Every answer from the site Chrome saw, by URL: background requests can't be read by the page.
const answers = [];
const urls = new Map();
let recording = false;
try {
  let version;
  for (let i = 0; i < 100 && !version; i++) {
    try { version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); } catch { await sleep(100); }
  }
  if (!version) throw new Error("Chrome did not start");
  const ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.addEventListener("open", r, { once: true }); ws.addEventListener("error", j, { once: true }); });
  let id = 0;
  const pending = new Map();
  ws.addEventListener("message", (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
    const entry = m.method === "Log.entryAdded" ? m.params.entry : null;
    // Before the other origin's page, every error counts; after it, the refusals it asks for are
    // expected, and what they were is in `background`.
    if (!recording && entry?.level === "error" && !entry.url?.endsWith("/favicon.ico")) errors.push(`${entry.text}${entry.url ? ` (${entry.url})` : ""}`);
    if (m.method === "Network.loadingFailed" && m.params.type === "Document") errors.push(`navigation failed: ${m.params.errorText}`);
    if (recording && m.method === "Network.responseReceived" && m.params.response.url.startsWith(site) && m.params.type !== "Document") {
      answers.push({ url: m.params.response.url, status: m.params.response.status });
    }
    if (m.method === "Network.requestWillBeSent") urls.set(m.params.requestId, m.params.request.url);
    // A refusal Chrome itself then hides from the page (ORB) has no answer event, only this.
    const failed = m.method === "Network.loadingFailed" ? urls.get(m.params.requestId) : undefined;
    if (recording && failed?.startsWith(site) && m.params.type !== "Document") answers.push({ url: failed, failed: m.params.errorText });
  });
  const send = (method, params = {}, sessionId) =>
    new Promise((r) => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params, sessionId })); });
  const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank" });
  const { result: { sessionId } } = await send("Target.attachToTarget", { targetId, flatten: true });
  const page = (method, params) => send(method, params, sessionId);
  await page("Page.enable");
  await page("Network.enable");
  await page("Log.enable");
  const evaluate = async (expression) => (await page("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result.result?.value;
  // Waits until the page has been on `origin` with a complete document.
  const settle = async (origin) => {
    for (let i = 0; i < 150; i++) {
      await sleep(100);
      const [href, ready] = [await evaluate("location.href"), await evaluate("document.readyState")];
      if (href?.startsWith(origin) && ready === "complete") return;
    }
  };
  const state = async () => ({ url: await evaluate("location.href"), text: (await evaluate("document.body?.innerText ?? ''")).replace(/\s+/g, " ").trim().slice(0, 300) });

  // The site itself, by its name: no sign-in on the way.
  await page("Page.navigate", { url: opts.site });
  await settle(site);
  const first = await state();
  const whoami = await evaluate(`fetch("/whoami").then((r) => r.text()).catch((e) => "error: " + e)`);
  const echoed = await evaluate(`new Promise((resolve) => {
    const w = new WebSocket("wss://" + location.host + "/ws");
    w.onopen = () => w.send("ping over up");
    w.onmessage = (e) => { resolve(String(e.data)); w.close(); };
    w.onerror = () => resolve("error");
    setTimeout(() => resolve("no answer"), 10000);
  })`);

  // Another origin's page: its image and fetch get nothing; its link opens the site.
  recording = true;
  await page("Page.navigate", { url: opts.other });
  await settle(new URL(opts.other).origin);
  await evaluate(`new Promise((resolve) => setTimeout(resolve, 2000))`);
  await evaluate(`document.getElementById("link").click()`);
  await settle(site);
  recording = false;
  const linked = await state();

  console.log(JSON.stringify({ first, whoami, ws: echoed, background: answers, linked, errors }));
  ws.close();
} catch (e) {
  console.log(JSON.stringify({ errors: [...errors, String(e)] }));
} finally {
  chrome.kill();
}
