// Drives a headless Chrome as a visitor who may use two private tunnels, to see what a page on one
// tunnel can do to the other and to the management host (docs/security/ISOLATION.md, the B
// invariants and scenario S1). Used by the ignored trust tests `browser_a_sibling_*` and
// `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` (`isolation_in_a_browser`
// in tests/trust.rs); plain HTTP clients apply neither cookie rules, CORS nor service workers.
//
//   node scripts/browser-isolation.mjs '{"chrome": "...", "phase": "first" | "sw" | "visit", "profile": "/tmp/…",
//     "resolve": "MAP *.t.test 127.0.0.1", "hosts": ["https://…", …], "management": "https://…",
//     "wiki": "https://…", "ci": "https://…", "app": "https://…", "email": "…", "password": "…"}'
//
// Phase "first" (optional): signs in to the management host and opens `app`, then a private
// tunnel, so the profile keeps its tunnel cookie. Phase "sw": opens `app` (a public tunnel whose application registers a service worker) and waits
// until the worker is active, then closes Chrome, keeping the profile. Phase "visit", on the same
// profile: signs in to the management host, opens `ci` and then `wiki` (both private), and from
// wiki's page (the stored script injection of S1) tries what ISOLATION.md lists, including forms
// it submits to the management host; then opens `app` again, which by then is someone else's
// private tunnel, and opens it a second time.
//
// Chrome trusts the test's certificates through --ignore-certificate-errors-spki-list (computed
// here from what each host presents), not --ignore-certificate-errors: with certificate errors
// Chrome won't run service workers.
//
// Prints one JSON document: {"results": {...}, "errors": [...]}. Needs Node 22 or newer and Chrome.

import { spawn } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import tls from "node:tls";

const opts = JSON.parse(process.argv[2]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The SHA-256 of the public key of each certificate a host presents, base64.
const spkis = async (url) => {
  const u = new URL(url);
  return new Promise((resolve) => {
    const s = tls.connect({ host: "127.0.0.1", port: Number(u.port), servername: u.hostname, rejectUnauthorized: false }, () => {
      const out = [];
      let c = s.getPeerCertificate(true);
      const seen = new Set();
      while (c && c.raw && !seen.has(c.fingerprint256)) {
        seen.add(c.fingerprint256);
        const der = new X509Certificate(c.raw).publicKey.export({ type: "spki", format: "der" });
        out.push(createHash("sha256").update(der).digest("base64"));
        c = c.issuerCertificate;
      }
      s.end();
      resolve(out);
    });
    s.on("error", () => resolve([]));
  });
};

const pins = [...new Set((await Promise.all(opts.hosts.map(spkis))).flat())];
const port = 9300 + Math.floor(Math.random() * 600);
const chrome = spawn(opts.chrome, [
  "--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${opts.profile}`,
  `--ignore-certificate-errors-spki-list=${pins.join(",")}`, "--no-first-run", "--no-default-browser-check",
  `--host-resolver-rules=${opts.resolve}`, "about:blank",
], { stdio: "ignore" });

const errors = [];
const results = {};
let ws;
try {
  let version;
  for (let i = 0; i < 100 && !version; i++) {
    try { version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); } catch { await sleep(100); }
  }
  if (!version) throw new Error("Chrome did not start");
  ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.addEventListener("open", r, { once: true }); ws.addEventListener("error", j, { once: true }); });
  let id = 0;
  const pending = new Map();
  const documents = [];
  ws.addEventListener("message", (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
    if (m.method === "Network.responseReceived" && m.params.type === "Document") documents.push({ url: m.params.response.url, status: m.params.response.status });
    if (m.method === "Network.loadingFailed" && m.params.type === "Document") documents.push({ failed: m.params.errorText });
  });
  // A call Chrome doesn't answer in 45 s (a navigation a service worker holds up) answers
  // `{ timedOut }`, so one stuck page is a result rather than a run that never ends.
  const send = (method, params = {}, sessionId) =>
    new Promise((r) => {
      const i = ++id;
      pending.set(i, r);
      ws.send(JSON.stringify({ id: i, method, params, sessionId }));
      setTimeout(() => { if (pending.has(i)) { pending.delete(i); r({ timedOut: method }); } }, 45000);
    });
  let sessionId;
  const page = (method, params) => send(method, params, sessionId);
  // A new tab, used from now on: also how a run goes on past a tab a service worker has wedged.
  const openTab = async () => {
    const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank" });
    sessionId = (await send("Target.attachToTarget", { targetId, flatten: true })).result.sessionId;
    await page("Page.enable");
    await page("Network.enable");
  };
  await openTab();
  const evaluate = async (expression, awaitPromise = false) => {
    const r = await page("Runtime.evaluate", { expression, returnByValue: true, awaitPromise });
    if (r.timedOut) return "timed out";
    return r.result?.exceptionDetails ? `exception: ${r.result.exceptionDetails.exception?.description ?? r.result.exceptionDetails.text}` : r.result?.result?.value;
  };
  // Waits until the page is on `origin` (not on a sign-in path) with a complete document.
  const settle = async (origin, notPath = "/.magicpipes/") => {
    for (let i = 0; i < 150; i++) {
      await sleep(100);
      const [href, ready] = [await evaluate("location.href"), await evaluate("document.readyState")];
      if (href === "timed out") return href;
      if (href?.startsWith(origin) && !href.includes(notPath) && ready === "complete") return href;
    }
    return await evaluate("location.href");
  };
  const state = async () => ({
    url: await evaluate("location.href"),
    title: await evaluate("document.title"),
    text: ((await evaluate("document.body?.innerText ?? ''")) ?? "").replace(/\s+/g, " ").trim().slice(0, 300),
  });
  const cookieNames = async (url) => ((await page("Network.getCookies", { urls: [url] })).result?.cookies ?? []).map((c) => c.name);
  const signIn = async () => {
    await page("Page.navigate", { url: `${opts.management}/login` });
    await settle(opts.management);
    await evaluate(`(() => {
      const f = document.querySelector('form[action="/login"]');
      f.querySelector('[name=email]').value = ${JSON.stringify(opts.email)};
      f.querySelector('[name=password]').value = ${JSON.stringify(opts.password)};
      f.submit();
    })()`);
    await settle(opts.management, "/login");
    return await state();
  };

  if (opts.phase === "first") {
    results.signedIn = await signIn();
    await page("Page.navigate", { url: `${opts.app}/` });
    await settle(opts.app);
    await sleep(1000);
    results.first = await state();
    results.appCookies = await cookieNames(`${opts.app}/`);
  } else if (opts.phase === "sw") {
    await page("Page.navigate", { url: `${opts.app}/` });
    await settle(opts.app);
    results.registered = await evaluate(
      "Promise.race([navigator.serviceWorker.ready.then((r) => !!r.active), new Promise((r) => setTimeout(() => r('timed out'), 15000))])",
      true,
    );
    results.page = await state();
  } else {
    // Carol signs in to the management host, then opens ci and wiki.
    results.signedIn = await signIn();
    await page("Page.navigate", { url: `${opts.ci}/` });
    await settle(opts.ci);
    results.ci = await state();
    await page("Page.navigate", { url: `${opts.wiki}/` });
    await settle(opts.wiki);
    results.wiki = await state();

    // From wiki's page: what a stored script injection there can do.
    results.fromWiki = await evaluate(`(async () => {
      const out = {};
      const read = async (url, init) => {
        try { const r = await fetch(url, { credentials: "include", ...init }); return "read " + r.status + ": " + (await r.text()).slice(0, 120); }
        catch (e) { return "refused: " + e; }
      };
      const send = async (url, init) => {
        try { await fetch(url, { credentials: "include", mode: "no-cors", ...init }); return "sent"; } catch (e) { return "refused: " + e; }
      };
      // B1: read ci, and the management host, with Carol's cookies.
      out.readCi = await read(${JSON.stringify(opts.ci)} + "/secret");
      out.readMe = await read(${JSON.stringify(opts.management)} + "/api/v1/me");
      out.readAccount = await read(${JSON.stringify(opts.management)} + "/account");
      // B3: act on ci as Carol: an unsafe method, and a WebSocket.
      out.postCi = await send(${JSON.stringify(opts.ci)} + "/act", { method: "POST", body: "x=1", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
      out.wsCi = await new Promise((resolve) => {
        const s = new WebSocket(${JSON.stringify(opts.ci.replace("https://", "wss://"))} + "/ws-from-wiki");
        s.onmessage = (m) => { resolve("read: " + m.data); s.close(); };
        s.onerror = () => resolve("error");
        setTimeout(() => resolve("timed out"), 8000);
      });
      // B2: change something on the management host as Carol, without her CSRF token.
      out.newToken = await send(${JSON.stringify(opts.management)} + "/account/tokens", { method: "POST", body: "name=pwned", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
      out.signOutEverywhere = await send(${JSON.stringify(opts.management)} + "/account/logout-everywhere", { method: "POST", body: "", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
      out.apiToken = await send(${JSON.stringify(opts.management)} + "/api/v1/tokens", { method: "POST", body: '{"name":"pwned"}', headers: { "Content-Type": "text/plain" } });
      // B4: a cookie for the whole base domain, then a request to ci that carries what it carries.
      document.cookie = "tossed=1; Domain=" + ${JSON.stringify(opts.base)} + "; Path=/; Secure";
      out.cookieSet = document.cookie.includes("tossed=1");
      out.afterToss = await send(${JSON.stringify(opts.ci)} + "/after-toss");
      return out;
    })()`, true);
    results.ciCookiesAfterToss = await cookieNames(`${opts.ci}/`);
    results.managementCookiesAfterToss = await cookieNames(`${opts.management}/`);

    // L09: sign Carol out of ci from wiki's page.
    results.logoutCi = await evaluate(`fetch(${JSON.stringify(opts.ci)} + "/.magicpipes/logout", { credentials: "include", mode: "no-cors" }).then(() => "sent", (e) => "refused: " + e)`, true);
    results.ciCookiesAfterLogout = await cookieNames(`${opts.ci}/`);

    // B2: forms on wiki's page posted to the management host. Submitting one navigates the whole
    // page there, and the browser sends Carol's session cookie along (same-site); her CSRF token
    // it doesn't have.
    const form = async (action, fields) => {
      await page("Page.navigate", { url: `${opts.wiki}/` });
      await settle(opts.wiki);
      documents.length = 0;
      await evaluate(`(() => {
        const f = document.createElement("form");
        f.method = "POST";
        f.action = ${JSON.stringify(opts.management)} + ${JSON.stringify(action)};
        for (const [k, v] of Object.entries(${JSON.stringify(fields)})) {
          const i = document.createElement("input");
          i.name = k;
          i.value = v;
          f.appendChild(i);
        }
        document.body.appendChild(f);
        f.submit();
      })()`);
      await sleep(2000);
      return { documents: [...documents], page: await state() };
    };
    results.formToken = await form("/account/tokens", { name: "pwned-by-form" });
    results.formLogoutEverywhere = await form("/account/logout-everywhere", { nothing: "1" });
    await page("Page.navigate", { url: `${opts.management}/account` });
    await sleep(2000);
    results.managementAfterForms = await state();

    // B5, P10: `app` had a public application that registered a service worker; now it's a private
    // tunnel of someone else's, which Carol may use.
    documents.length = 0;
    const nav = await page("Page.navigate", { url: `${opts.app}/` });
    results.appNavigate = nav.timedOut ? "timed out" : (nav.result?.errorText ?? "ok");
    if (nav.timedOut) {
      // The tab is stuck on a navigation that never ends: look at it from a new one.
      await page("Page.stopLoading");
      await openTab();
      await page("Page.navigate", { url: `${opts.wiki}/` });
      await settle(opts.wiki);
    } else {
      await settle(opts.app);
      await sleep(3000);
    }
    results.app = await state();
    results.appWorker = await evaluate("navigator.serviceWorker.getRegistrations().then((r) => r.map((x) => x.active?.scriptURL ?? 'none'))", true);
    results.appDocuments = [...documents];
    // And again: what a worker that only denies the page does on a later visit.
    documents.length = 0;
    const nav2 = await page("Page.navigate", { url: `${opts.app}/` });
    results.app2Navigate = nav2.timedOut ? "timed out" : (nav2.result?.errorText ?? "ok");
    if (nav2.timedOut) {
      // The tab is stuck on a navigation that never ends: look at it from a new one.
      await page("Page.stopLoading");
      await openTab();
      await page("Page.navigate", { url: `${opts.wiki}/` });
      await settle(opts.wiki);
    } else {
      await settle(opts.app);
      await sleep(3000);
    }
    results.app2 = await state();
    results.appWorker2 = await evaluate("navigator.serviceWorker.getRegistrations().then((r) => r.map((x) => x.active?.scriptURL ?? 'none'))", true);
    results.app2Documents = [...documents];

    // B4: cookies that make every request to the management host too big for it.
    await page("Page.navigate", { url: `${opts.wiki}/` });
    await settle(opts.wiki);
    results.big = await evaluate(`(() => {
      for (let i = 0; i < 30; i++) document.cookie = "big" + i + "=" + "a".repeat(4000) + "; Domain=" + ${JSON.stringify(opts.base)} + "; Path=/; Secure";
      return document.cookie.length;
    })()`);
    documents.length = 0;
    await page("Page.navigate", { url: `${opts.management}/account` });
    await sleep(2000);
    results.managementWithBigCookies = { documents: [...documents], page: await state() };
    for (let i = 0; i < 30; i++) await page("Network.deleteCookies", { name: `big${i}`, domain: opts.base });
    for (let i = 0; i < 30; i++) await page("Network.deleteCookies", { name: `big${i}`, domain: `.${opts.base}` });

    // B4: a flood of cookies for the base domain, against the management session.
    await page("Page.navigate", { url: `${opts.wiki}/` });
    await settle(opts.wiki);
    results.managementCookiesBeforeFlood = await cookieNames(`${opts.management}/`);
    results.flood = await evaluate(`(() => {
      for (let i = 0; i < 300; i++) document.cookie = "f" + i + "=x; Domain=" + ${JSON.stringify(opts.base)} + "; Path=/; Secure";
      return document.cookie.split(";").length;
    })()`);
    results.managementCookiesAfterFlood = await cookieNames(`${opts.management}/`);
    documents.length = 0;
    await page("Page.navigate", { url: `${opts.management}/account` });
    await sleep(2000);
    results.managementAfterFlood = await state();
  }
  await send("Browser.close");
} catch (e) {
  errors.push(String(e));
}
// Let Chrome write its profile (the service worker's registration) before it goes.
for (let i = 0; i < 50 && chrome.exitCode === null; i++) await sleep(100);
chrome.kill();
ws?.close();
console.log(JSON.stringify({ results, errors }));
process.exit(0);
