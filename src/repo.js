import { readFile, readdir, stat } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { execFile } from "node:child_process";

const SKIP_DIRS = new Set(["node_modules", ".next", ".git", "dist", "build", "out", "coverage", ".vercel", ".turbo", ".cache"]);
const SOURCE_EXT = new Set([".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"]);

// Minimum patched releases for CVE-2025-29927 (middleware authorisation bypass), per major line.
const CVE_2025_29927 = { 12: "12.3.5", 13: "13.5.9", 14: "14.2.25", 15: "15.2.3" };

// Next.js security releases of 3 November 2026 (15.5.29 / 16.4.5) and 15 December 2026 (15.5.31 / 16.5.2).
// Sources: https://nextjs.org/blog/november-2026-security-release, https://nextjs.org/blog/december-2026-security-release
// and the vercel/next.js GitHub security advisories.
// Each entry: lowest affected version, highest affected version, patched release to upgrade to.
// Lines with no backport (13.x, 14.x and 15.0 to 15.4) are pointed at the 15.5 maintenance release.
const SECURITY_RELEASES_2026 = [
  { from: "13.0.0", to: "15.5.29", fixed: "15.5.31" },
  { from: "16.0.0", to: "16.5.1", fixed: "16.5.2" },
];
const NOVEMBER_2026 = [
  { from: "0.0.0", to: "15.5.28" },
  { from: "16.0.0", to: "16.4.4" },
];

function inRange(parts, from, to) {
  return cmp(parts, parseVersion(from).parts) >= 0 && cmp(parts, parseVersion(to).parts) <= 0;
}
const CURRENT_MAJOR = 16;

const SECRET_NAME = /(SERVICE_ROLE|SECRET|PRIVATE_KEY|PRIVATE|PASSWORD|PASSWD|DATABASE_URL|DB_URL|API_KEY|ACCESS_KEY|AUTH_TOKEN|SIGNING_KEY|WEBHOOK)/i;
const PUBLIC_OK = /(PUBLISHABLE|ANON_KEY|PUBLIC_KEY|SITE_KEY|MEASUREMENT_ID)/i;

function cmp(a, b) {
  for (let i = 0; i < 3; i++) {
    const d = (a[i] || 0) - (b[i] || 0);
    if (d) return d;
  }
  return 0;
}

function parseVersion(spec) {
  const m = String(spec || "").match(/(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/);
  if (!m) return null;
  return { parts: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] || null, raw: m[0] };
}

async function readText(file) {
  try { return await readFile(file, "utf8"); } catch { return null; }
}

async function walk(dir, root, files = []) {
  let entries;
  try { entries = await readdir(dir, { withFileTypes: true }); } catch { return files; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      await walk(full, root, files);
    } else if (e.isFile()) {
      files.push(path.relative(root, full));
    }
  }
  return files;
}

function git(args, cwd) {
  return new Promise((resolve) => {
    execFile("git", args, { cwd, timeout: 10000 }, (err, stdout) => resolve(err ? null : stdout));
  });
}

function lineOf(text, index) {
  return text.slice(0, index).split("\n").length;
}

function isClientComponent(text) {
  return /^\s*(?:\/\*[\s\S]*?\*\/\s*)?["']use client["']/m.test(text.slice(0, 500));
}

function stripComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " ")).replace(/(^|[^:])\/\/[^\n]*/g, (m, p) => p + " ".repeat(m.length - p.length));
}

export async function scanRepo(dirInput) {
  const root = path.resolve(dirInput);
  const st = await stat(root).catch(() => null);
  if (!st || !st.isDirectory()) throw new Error(`Not a folder: ${dirInput}`);

  const results = [];
  const add = (status, check, message, details = []) => results.push({ status, check, message, details });
  const files = await walk(root, root);
  const rel = (f) => f.split(path.sep).join("/");

  // 1. Next.js version
  const pkgText = await readText(path.join(root, "package.json"));
  let nextSpec = null;
  if (pkgText) {
    try {
      const pkg = JSON.parse(pkgText);
      nextSpec = pkg.dependencies?.next ?? pkg.devDependencies?.next ?? null;
    } catch {
      add("WARN", "next-version", "package.json could not be parsed as JSON.");
    }
  }
  let installed = null;
  const installedText = await readText(path.join(root, "node_modules", "next", "package.json"));
  if (installedText) {
    try { installed = JSON.parse(installedText).version; } catch {}
  }
  if (!pkgText) {
    add("INFO", "next-version", "No package.json found, so the Next.js version was not checked.");
  } else if (!nextSpec) {
    add("INFO", "next-version", "Next.js is not listed in package.json.");
  } else {
    const declared = parseVersion(nextSpec);
    const actual = installed ? parseVersion(installed) : null;
    const v = actual || declared;
    const label = actual ? `next@${actual.raw} (installed; package.json says "${nextSpec}")` : `next "${nextSpec}" (from package.json; node_modules not installed)`;
    if (!v) {
      add("INFO", "next-version", `Could not read a version number from ${label}.`);
    } else {
      const [major] = v.parts;
      const fixed = CVE_2025_29927[major];
      if (major < 12) {
        add("WARN", "next-version", `${label} is an old major version that no longer receives security fixes.`);
      } else if (fixed && cmp(v.parts, parseVersion(fixed).parts) < 0) {
        add("FAIL", "next-version", `${label} is affected by CVE-2025-29927 (middleware authorisation bypass). Upgrade to ${fixed} or later on the ${major}.x line.`);
      } else if (major < CURRENT_MAJOR - 1) {
        add("WARN", "next-version", `${label} is on an outdated major version. Plan an upgrade to a supported release line.`);
      } else {
        add("PASS", "next-version", `${label} is not affected by CVE-2025-29927.`);
      }
      const dec = SECURITY_RELEASES_2026.find((r) => inRange(v.parts, r.from, r.to));
      if (dec) {
        const nov = NOVEMBER_2026.some((r) => inRange(v.parts, r.from, r.to));
        const which = nov ? "the 3 November and 15 December 2026" : "the 15 December 2026";
        const target = major < 15 || (major === 15 && v.parts[1] < 5) ? `${dec.fixed} or later (the maintained 15.5 line)` : `${dec.fixed} or later on the ${major}.x line`;
        add("FAIL", "next-security-releases", `${label} is missing ${which} Next.js security releases. Upgrade to ${target}.`);
      } else if (major >= 13) {
        add("PASS", "next-security-releases", `${label} includes the 3 November and 15 December 2026 Next.js security releases.`);
      }
      if (v.pre && /canary|rc|beta/.test(v.pre)) {
        add("WARN", "next-version", `${label} is a pre-release build. Pre-release builds do not get the same security backports as stable releases.`);
      }
    }
  }

  // 2. NEXT_PUBLIC_ secret leaks
  const leaks = [];
  const envFiles = files.filter((f) => path.basename(f).startsWith(".env"));
  for (const f of envFiles) {
    const text = await readText(path.join(root, f));
    if (!text) continue;
    for (const [i, line] of text.split("\n").entries()) {
      const m = line.match(/^\s*(?:export\s+)?(NEXT_PUBLIC_[A-Z0-9_]+)\s*=\s*(.*)$/);
      if (m && SECRET_NAME.test(m[1]) && !PUBLIC_OK.test(m[1])) {
        leaks.push(`${rel(f)}:${i + 1}  ${m[1]} looks like a secret but is exposed to the browser`);
      }
    }
  }
  const sourceFiles = files.filter((f) => SOURCE_EXT.has(path.extname(f)));
  const sources = new Map();
  for (const f of sourceFiles) {
    const text = await readText(path.join(root, f));
    if (text != null) sources.set(f, text);
  }
  for (const [f, text] of sources) {
    const re = /NEXT_PUBLIC_[A-Z0-9_]+/g;
    const seen = new Set();
    let m;
    while ((m = re.exec(text))) {
      const name = m[0];
      if (seen.has(name)) continue;
      seen.add(name);
      if (SECRET_NAME.test(name) && !PUBLIC_OK.test(name)) {
        leaks.push(`${rel(f)}:${lineOf(text, m.index)}  ${name} looks like a secret but NEXT_PUBLIC_* values are shipped to the browser`);
      }
    }
    if (isClientComponent(text)) {
      const code = stripComments(text);
      const sre = /process\.env\.([A-Z][A-Z0-9_]*)/g;
      const seenS = new Set();
      while ((m = sre.exec(code))) {
        const name = m[1];
        if (name.startsWith("NEXT_PUBLIC_") || seenS.has(name)) continue;
        seenS.add(name);
        if (SECRET_NAME.test(name) && !PUBLIC_OK.test(name)) {
          leaks.push(`${rel(f)}:${lineOf(code, m.index)}  client component reads process.env.${name}; move this to server-only code`);
        }
      }
      const lit = /["'`](sk_live_[0-9A-Za-z]{8,}|sk-[A-Za-z0-9_-]{20,}|whsec_[0-9A-Za-z]{8,})/g;
      while ((m = lit.exec(code))) {
        leaks.push(`${rel(f)}:${lineOf(code, m.index)}  client component contains what looks like a hard-coded secret key (${m[1].slice(0, 8)}...)`);
      }
    }
  }
  if (leaks.length) add("FAIL", "public-secrets", `${leaks.length} possible secret leak(s) to the browser.`, leaks);
  else add("PASS", "public-secrets", "No secrets found in NEXT_PUBLIC_* variables or client components.");

  // 3. .env files and git
  const insideGit = (await git(["rev-parse", "--is-inside-work-tree"], root))?.trim() === "true";
  const envProblems = [];
  let envStatus = "PASS";
  if (insideGit) {
    const tracked = ((await git(["ls-files", "-z"], root)) || "").split("\0").filter(Boolean);
    const badTracked = tracked.filter((f) => {
      const b = path.basename(f);
      return b.startsWith(".env") && !/\.(example|sample|template)$/.test(b) && b !== ".env.example";
    });
    for (const f of badTracked) envProblems.push(`${f} is tracked by git. Remove it with "git rm --cached" and rotate any secrets it holds.`);
    if (badTracked.length) envStatus = "FAIL";
  }
  const ignoreFiles = [".gitignore", ".git/info/exclude"].map((f) => path.join(root, f));
  let ignoreText = "";
  for (const f of ignoreFiles) ignoreText += (await readText(f)) || "";
  const ignoreLines = ignoreText.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const ignoresEnv = ignoreLines.some((l) => {
    const p = l.replace(/^\//, "");
    return !p.startsWith("!") && /^(\.env(\*|\.\*)?|\*\.env|\.env\*?\.local|\*\.local|\.env\.local|\*)$/.test(p);
  });
  const presentEnv = envFiles.filter((f) => !/\.(example|sample|template)$/.test(f)).map(rel);
  if (!ignoresEnv) {
    envProblems.push(`${existsSync(path.join(root, ".gitignore")) ? ".gitignore does not ignore" : "There is no .gitignore, so nothing ignores"} .env / .env.local. Add a ".env*" line.`);
    if (envStatus !== "FAIL") envStatus = "WARN";
  }
  if (!insideGit) envProblems.push("This folder is not a git repository, so tracked .env files could not be checked.");
  if (envStatus === "PASS") {
    add("PASS", "env-files", `.env files are covered by .gitignore${insideGit ? " and none are tracked by git" : ""}.`, presentEnv.length ? [`Present locally (ignored): ${presentEnv.join(", ")}`] : []);
  } else {
    add(envStatus, "env-files", envStatus === "FAIL" ? "Environment files are committed to git." : "Environment files are not safely ignored.", envProblems);
  }

  // 4. next.config security headers
  const configName = ["next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs", "next.config.mts"].find((f) => existsSync(path.join(root, f)));
  if (!configName) {
    if (nextSpec) add("WARN", "next-config", "No next.config.* file found, so no security headers are set there.");
    else add("INFO", "next-config", "No next.config.* file found.");
  } else {
    const text = (await readText(path.join(root, configName))) || "";
    const code = stripComments(text);
    if (/productionBrowserSourceMaps\s*:\s*true/.test(code)) {
      add("FAIL", "source-maps", `${configName} sets productionBrowserSourceMaps: true, which publishes your source code as .map files.`);
    } else {
      add("PASS", "source-maps", `${configName} does not enable production browser source maps.`);
    }
    const wanted = [
      ["Strict-Transport-Security", /strict-transport-security/i],
      ["Content-Security-Policy", /content-security-policy/i],
      ["X-Frame-Options / frame-ancestors", /x-frame-options|frame-ancestors/i],
      ["X-Content-Type-Options", /x-content-type-options/i],
      ["Referrer-Policy", /referrer-policy/i],
      ["Permissions-Policy", /permissions-policy/i],
    ];
    const hasHeadersFn = /\bheaders\s*(?:\(|:)/.test(code);
    const missing = wanted.filter(([, re]) => !re.test(code)).map(([n]) => n);
    if (!hasHeadersFn && missing.length === wanted.length) {
      add("WARN", "config-headers", `${configName} does not define any security headers. Add a headers() function, or set them at your host or CDN.`, wanted.map(([n]) => `Missing: ${n}`));
    } else if (missing.length) {
      add("WARN", "config-headers", `${configName} is missing ${missing.length} recommended security header(s).`, missing.map((n) => `Missing: ${n}`));
    } else {
      add("PASS", "config-headers", `${configName} sets the recommended security headers.`);
    }
    if (/poweredByHeader\s*:\s*true/.test(code)) add("WARN", "powered-by", `${configName} sets poweredByHeader: true, which advertises Next.js in the X-Powered-By header.`);
  }

  // 5. API route heuristics
  const routeFiles = [...sources.keys()].filter((f) => {
    const r = rel(f);
    const base = path.basename(f).replace(/\.[^.]+$/, "");
    return /(^|\/)(src\/)?app\/api\/.*\/route\.[jt]sx?$/.test(r) || /(^|\/)(src\/)?app\/api\/route\.[jt]sx?$/.test(r) || /(^|\/)(src\/)?pages\/api\//.test(r) || (base === "route" && /(^|\/)app\//.test(r) && false);
  });
  const AUTH_RE = /(auth|session|cookies\(|\.cookies\b|jwt|jose|verify|token|currentUser|getUser|getServerSession|clerk|requireUser|requireAuth|isAdmin|unauthori[sz]ed|forbidden|status:\s*40[13]|\b40[13]\b|signature|constructEvent|webhook|rate.?limit|ratelimit|limited\(|throttle|429|api[_-]?key|x-api-key|cron_secret|timingSafeEqual|password)/i;
  const PUBLIC_ROUTE_RE = /(^|\/)(login|logout|signin|sign-in|signout|sign-up|signup|register|auth|callback|webhook|webhooks|health|healthz|status|contact|newsletter|subscribe|check|og|preview|revalidate)(\/|$)/i;
  const flagged = [];
  const noted = [];
  let handlersChecked = 0;
  for (const f of routeFiles) {
    const text = sources.get(f);
    const code = stripComments(text);
    const r = rel(f);
    const routePath = r.replace(/^.*?((?:src\/)?(?:app|pages)\/api)/, "$1").replace(/\/(route)?\.[jt]sx?$/, "");
    const methods = new Set();
    const mre = /export\s+(?:async\s+)?(?:function|const|let)\s+(GET|POST|PUT|PATCH|DELETE)\b/g;
    let m;
    while ((m = mre.exec(code))) methods.add(m[1]);
    const isPagesApi = /(^|\/)pages\/api\//.test(r);
    if (isPagesApi && methods.size === 0) {
      const mm = /req\.method\s*(?:===|==)\s*["'](POST|PUT|PATCH|DELETE)["']/g;
      while ((m = mm.exec(code))) methods.add(m[1]);
      if (/req\.method/.test(code) && methods.size === 0) methods.add("POST");
    }
    const mutating = [...methods].filter((x) => x !== "GET");
    const sensitiveGet = methods.has("GET") && /(account|admin|user|users|billing|customer|order|invoice|profile|private|payment|settings|member)/i.test(routePath);
    if (!mutating.length && !sensitiveGet) continue;
    handlersChecked++;
    // Guards must be visible in the route file itself: an imported auth module
    // does not help if the handler never calls it.
    const guardText = code.replace(/^\s*(?:import|export)\s[^;]*?from\s*["'][^"']+["'];?/gm, "").replace(/\b(?:import|require)\s*\(\s*["'][^"']+["']\s*\)/g, "");
    const guarded = AUTH_RE.test(guardText);
    const label = `${r}  [${(mutating.length ? mutating : ["GET"]).join(", ")}]`;
    if (guarded) continue;
    if (PUBLIC_ROUTE_RE.test(routePath)) { noted.push(`${label}  looks like a public endpoint; check it cannot be abused`); continue; }
    flagged.push(label + (sensitiveGet && !mutating.length ? "  reads account-style data with no visible session or ownership check" : "  no visible auth, session or rate-limit check"));
  }
  if (!routeFiles.length) {
    add("INFO", "api-routes", "No app/api or pages/api route handlers found.");
  } else if (flagged.length) {
    add("WARN", "api-routes", `${flagged.length} API route(s) may be missing an auth, session or rate-limit check. This is a heuristic, so review each one by hand.`, [...flagged, ...noted]);
  } else {
    add("PASS", "api-routes", `${routeFiles.length} API route file(s) found; ${handlersChecked} checked for guards, none flagged.`, noted);
  }

  return { kind: "dir", target: root, results };
}
