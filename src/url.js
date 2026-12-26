const HEADER_CHECKS = [
  ["strict-transport-security", "Strict-Transport-Security", "WARN"],
  ["content-security-policy", "Content-Security-Policy", "WARN"],
  ["x-frame-options", "X-Frame-Options", "WARN"],
  ["x-content-type-options", "X-Content-Type-Options", "WARN"],
  ["referrer-policy", "Referrer-Policy", "WARN"],
  ["permissions-policy", "Permissions-Policy", "WARN"],
];

const UA = "next-hardening-check (read-only security header check)";

export function normaliseUrl(input) {
  let s = String(input || "").trim();
  if (!s) throw new Error("No URL given");
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  const u = new URL(s);
  if (!/^https?:$/.test(u.protocol)) throw new Error("Only http and https URLs are supported");
  return u;
}

async function request(u, { method = "GET", timeout = 10000, maxBytes = 512 * 1024 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(u, { method, redirect: "follow", signal: ctrl.signal, headers: { "user-agent": UA, accept: "*/*" } });
    let body = "";
    if (method !== "HEAD" && res.body) {
      const reader = res.body.getReader();
      const chunks = [];
      let size = 0;
      while (size < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        size += value.length;
      }
      try { await reader.cancel(); } catch {}
      body = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
    }
    return { status: res.status, headers: res.headers, body, url: res.url };
  } finally {
    clearTimeout(timer);
  }
}

function looksLikeHtml(res) {
  const ct = res.headers.get("content-type") || "";
  return /text\/html/i.test(ct) || /^\s*<(!doctype|html)/i.test(res.body);
}

export async function scanUrl(input, { timeout = 10000 } = {}) {
  const start = normaliseUrl(input);
  const results = [];
  const add = (status, check, message, details = []) => results.push({ status, check, message, details });

  let page;
  try {
    page = await request(start, { timeout });
  } catch (err) {
    throw new Error(`Could not fetch ${start.href}: ${err.name === "AbortError" ? "timed out" : err.cause?.code || err.message}`);
  }
  const finalUrl = new URL(page.url || start.href);
  const origin = finalUrl.origin;
  const h = page.headers;

  if (start.protocol === "http:" && finalUrl.protocol !== "https:" && !/^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/.test(finalUrl.hostname)) {
    add("FAIL", "https", `${origin} is served over plain HTTP.`);
  } else if (start.protocol === "http:") {
    add("PASS", "https", `HTTP redirects to HTTPS (${finalUrl.href}).`);
  }

  // Security headers
  const csp = h.get("content-security-policy") || "";
  const missing = [];
  const present = [];
  for (const [key, name, level] of HEADER_CHECKS) {
    let ok = h.has(key);
    if (key === "x-frame-options" && !ok && /frame-ancestors/i.test(csp)) ok = true;
    if (ok) present.push(name === "X-Frame-Options" && !h.has(key) ? "X-Frame-Options (via CSP frame-ancestors)" : name);
    else missing.push([name, level]);
  }
  if (missing.length) {
    add("WARN", "security-headers", `${missing.length} of ${HEADER_CHECKS.length} recommended security headers are missing.`, [
      ...missing.map(([n]) => `Missing: ${n}`),
      ...present.map((n) => `Present: ${n}`),
    ]);
  } else {
    add("PASS", "security-headers", `All ${HEADER_CHECKS.length} recommended security headers are present.`, present.map((n) => `Present: ${n}`));
  }
  if (h.has("strict-transport-security")) {
    const hsts = h.get("strict-transport-security");
    const age = Number((hsts.match(/max-age=(\d+)/i) || [])[1] || 0);
    if (age < 15552000) add("WARN", "hsts", `Strict-Transport-Security max-age is ${age} seconds, under the recommended 6 months.`);
  }
  if (csp && /script-src[^;]*'unsafe-eval'/i.test(csp)) {
    add("INFO", "csp", "Content-Security-Policy allows 'unsafe-eval' in script-src.");
  }
  const xcto = h.get("x-content-type-options");
  if (xcto && xcto.toLowerCase() !== "nosniff") add("WARN", "security-headers", `X-Content-Type-Options is "${xcto}", expected "nosniff".`);

  // Server leakage
  const leaks = [];
  const powered = h.get("x-powered-by");
  if (powered) leaks.push(`X-Powered-By: ${powered}`);
  const server = h.get("server");
  if (server && /\d+\.\d+/.test(server)) leaks.push(`Server: ${server} (includes a version number)`);
  if (leaks.length) {
    add("WARN", "server-leak", "Response headers reveal server software details.", leaks);
  } else {
    add("PASS", "server-leak", server ? `No version details leaked (Server: ${server}${powered ? "" : ", no X-Powered-By"}).` : "No Server or X-Powered-By header leakage.");
  }

  // Exposed files
  const probes = ["/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config"];
  const exposed = [];
  const probeNotes = [];
  for (const p of probes) {
    let res;
    try { res = await request(origin + p, { timeout }); } catch { probeNotes.push(`${p}  could not be checked`); continue; }
    if (res.status !== 200) { probeNotes.push(`${p}  ${res.status}`); continue; }
    const body = res.body;
    let real = false;
    if (p === "/.git/HEAD") real = /^ref:\s+refs\//.test(body.trim()) || /^[0-9a-f]{40}$/.test(body.trim());
    else if (p === "/.git/config") real = /\[core\]/.test(body) && !looksLikeHtml(res);
    else real = !looksLikeHtml(res) && /^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=/m.test(body);
    if (real) exposed.push(`${p}  200 and the contents look genuine`);
    else probeNotes.push(`${p}  200 but not the real file (likely a custom page)`);
  }
  if (exposed.length) add("FAIL", "exposed-files", "Sensitive files are publicly reachable.", exposed);
  else add("PASS", "exposed-files", "No public .env or .git files found.", probeNotes);

  // Source maps
  const scripts = new Set();
  const sre = /(?:src|href)=["']([^"']*\/_next\/static\/[^"']+?\.js)(?:\?[^"']*)?["']/g;
  let m;
  while ((m = sre.exec(page.body)) && scripts.size < 8) {
    try { scripts.add(new URL(m[1], finalUrl).href); } catch {}
  }
  if (!scripts.size) {
    add("INFO", "source-maps", "No /_next/static JavaScript files found on the page, so source maps were not probed.");
  } else {
    const maps = [];
    const notes = [];
    for (const s of scripts) {
      let res;
      try { res = await request(s + ".map", { timeout }); } catch { notes.push(`${new URL(s).pathname}.map  could not be checked`); continue; }
      const isMap = res.status === 200 && !looksLikeHtml(res) && /"?(version|sources|mappings)"?\s*:/.test(res.body.slice(0, 2000));
      if (isMap) maps.push(`${new URL(s).pathname}.map  200, source map is public`);
      else notes.push(`${new URL(s).pathname}.map  ${res.status}`);
    }
    if (maps.length) add("FAIL", "source-maps", `${maps.length} public JavaScript source map(s) found.`, maps);
    else add("PASS", "source-maps", `Checked ${scripts.size} script(s); no public source maps.`, notes);
  }

  return { kind: "url", target: finalUrl.href, status: page.status, results };
}
