import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scanRepo } from "../src/repo.js";
import { scanUrl, normaliseUrl } from "../src/url.js";

const BIN = fileURLToPath(new URL("../bin/next-hardening-check.js", import.meta.url));

function run(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1" } }, (err, stdout, stderr) => {
      resolve({ code: err ? err.code : 0, stdout, stderr });
    });
  });
}

async function makeProject(files) {
  const dir = await mkdtemp(path.join(tmpdir(), "nhc-"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content);
  }
  return dir;
}

const byCheck = (report, check) => report.results.filter((r) => r.check === check);

test("flags a vulnerable Next.js version, public secrets, source maps and unguarded routes", async () => {
  const dir = await makeProject({
    "package.json": JSON.stringify({ dependencies: { next: "14.2.20" } }),
    ".env.local": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc123\n",
    "next.config.mjs": "export default { productionBrowserSourceMaps: true };\n",
    "app/api/orders/route.js": "export async function POST(req) { return Response.json({ ok: true }); }\n",
    "app/dashboard/page.jsx": '"use client";\nconst s = process.env.STRIPE_SECRET_KEY;\nexport default function P() { return null; }\n',
  });
  try {
    const r = await scanRepo(dir);
    assert.equal(byCheck(r, "next-version")[0].status, "FAIL");
    assert.equal(byCheck(r, "public-secrets")[0].status, "FAIL");
    assert.equal(byCheck(r, "public-secrets")[0].details.length, 2);
    assert.equal(byCheck(r, "source-maps")[0].status, "FAIL");
    assert.equal(byCheck(r, "api-routes")[0].status, "WARN");
    const cli = await run(["--dir", dir]);
    assert.equal(cli.code, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("passes a hardened project", async () => {
  const dir = await makeProject({
    "package.json": JSON.stringify({ dependencies: { next: "15.5.31" } }),
    ".gitignore": "node_modules\n.env*\n",
    "next.config.mjs": `export default {
  async headers() {
    return [{ source: "/(.*)", headers: [
      { key: "Strict-Transport-Security", value: "max-age=63072000" },
      { key: "Content-Security-Policy", value: "default-src 'self'; frame-ancestors 'none'" },
      { key: "X-Frame-Options", value: "DENY" },
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
      { key: "Permissions-Policy", value: "camera=()" },
    ] }];
  },
};\n`,
    "app/api/account/route.js": "import { readSession } from '@/lib/auth';\nexport async function DELETE(req) { const s = await readSession(req); if (!s) return new Response(null, { status: 401 }); return Response.json({ ok: true }); }\n",
    "lib/auth.js": "export async function readSession() { return null; }\n",
  });
  try {
    const cli = await run(["--dir", dir, "--json"]);
    assert.equal(cli.code, 0, cli.stdout);
    const json = JSON.parse(cli.stdout);
    assert.equal(json.summary.warn, 0);
    assert.equal(json.summary.fail, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("usage errors exit with code 2", async () => {
  const cli = await run([]);
  assert.equal(cli.code, 2);
  const bad = await run(["--dir", "/definitely/not/here"]);
  assert.equal(bad.code, 2);
});

let server;
let base;
before(async () => {
  server = http.createServer((req, res) => {
    if (req.url === "/") {
      if (req.headers.host.startsWith("bad")) {
        res.writeHead(200, { "content-type": "text/html", "x-powered-by": "Next.js" });
        return res.end('<html><script src="/_next/static/chunks/main-abc.js"></script></html>');
      }
      res.writeHead(200, {
        "content-type": "text/html",
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()",
        server: "Vercel",
      });
      return res.end('<html><script src="/_next/static/chunks/main-abc.js"></script></html>');
    }
    if (req.url === "/.env") {
      if (req.headers.host.startsWith("bad")) { res.writeHead(200, { "content-type": "text/plain" }); return res.end("DATABASE_URL=postgres://x\n"); }
      res.writeHead(404); return res.end("nope");
    }
    if (req.url === "/_next/static/chunks/main-abc.js.map") {
      if (req.headers.host.startsWith("bad")) { res.writeHead(200, { "content-type": "application/json" }); return res.end('{"version":3,"sources":["a.js"],"mappings":""}'); }
      res.writeHead(403); return res.end("forbidden");
    }
    res.writeHead(404, { "content-type": "text/html" }); res.end("<html>404</html>");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

test("live scan passes a hardened site (frame-ancestors covers X-Frame-Options)", async () => {
  const r = await scanUrl(base);
  const s = r.results.filter((x) => x.status === "WARN" || x.status === "FAIL");
  assert.deepEqual(s, []);
});

test("live scan flags missing headers, X-Powered-By, exposed .env and public source maps", async () => {
  const port = server.address().port;
  // Route by Host header is not possible with 127.0.0.1, so use a separate server instead.
  const bad = http.createServer((req, res) => {
    if (req.url === "/") { res.writeHead(200, { "content-type": "text/html", "x-powered-by": "Next.js" }); return res.end('<html><script src="/_next/static/chunks/main-abc.js"></script></html>'); }
    if (req.url === "/.env") { res.writeHead(200, { "content-type": "text/plain" }); return res.end("DATABASE_URL=postgres://x\n"); }
    if (req.url === "/_next/static/chunks/main-abc.js.map") { res.writeHead(200, { "content-type": "application/json" }); return res.end('{"version":3,"sources":["a.js"],"mappings":""}'); }
    res.writeHead(404); res.end("");
  });
  await new Promise((r) => bad.listen(0, "127.0.0.1", r));
  try {
    const cli = await run(["--url", `http://127.0.0.1:${bad.address().port}`, "--json"]);
    assert.equal(cli.code, 1);
    const json = JSON.parse(cli.stdout);
    const checks = Object.fromEntries(json.scans[0].results.map((x) => [x.check, x.status]));
    assert.equal(checks["security-headers"], "WARN");
    assert.equal(checks["server-leak"], "WARN");
    assert.equal(checks["exposed-files"], "FAIL");
    assert.equal(checks["source-maps"], "FAIL");
  } finally {
    bad.close();
  }
  assert.ok(port);
});

test("normaliseUrl adds https", () => {
  assert.equal(normaliseUrl("example.com").href, "https://example.com/");
});

async function versionStatus(version) {
  const dir = await makeProject({ "package.json": JSON.stringify({ dependencies: { next: version } }) });
  try {
    const r = await scanRepo(dir);
    return byCheck(r, "next-security-releases");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("flags Next.js 15.5.28 as missing the November and December 2026 security releases", async () => {
  const [res] = await versionStatus("15.5.28");
  assert.equal(res.status, "FAIL");
  assert.match(res.message, /3 November and 15 December 2026/);
  assert.match(res.message, /15\.5\.31/);
});

test("passes Next.js 15.5.31 for the November and December 2026 security releases", async () => {
  const [res] = await versionStatus("15.5.31");
  assert.equal(res.status, "PASS");
});

test("flags 15.5.29, 14.2.35, 15.4.11, 16.4.5 and 16.5.1, and passes 16.5.2 and 16.5.3", async () => {
  for (const v of ["15.5.29", "14.2.35", "15.4.11", "16.5.1", "16.4.5"]) {
    const [res] = await versionStatus(v);
    assert.equal(res.status, "FAIL", v);
  }
  for (const v of ["16.5.2", "16.5.3"]) {
    const [res] = await versionStatus(v);
    assert.equal(res.status, "PASS", v);
  }
  const [dec] = await versionStatus("15.5.29");
  assert.match(dec.message, /missing the 15 December 2026/);
});
