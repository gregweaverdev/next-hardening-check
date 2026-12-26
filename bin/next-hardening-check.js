#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { scanRepo } from "../src/repo.js";
import { scanUrl } from "../src/url.js";
import { formatReport, toJson } from "../src/report.js";

export const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;

const HELP = `next-hardening-check ${VERSION}

Read-only security hardening checks for Next.js and React apps.
Scans a local project folder, a live URL, or both.

Usage:
  next-hardening-check --dir <path> [options]
  next-hardening-check --url <https://...> [options]
  next-hardening-check --dir . --url https://example.com

Options:
  --dir <path>       Scan a local Next.js / React project folder
  --url <url>        Scan a live site (https:// is assumed if missing)
  --json             Print the full result as JSON
  --no-color         Turn off coloured output
  --timeout <ms>     Timeout for each live request (default 10000)
  -h, --help         Show this help
  -v, --version      Show the version

Local checks:
  Next.js version against CVE-2025-29927, the November and December 2026 security releases, and outdated major versions
  Secrets exposed through NEXT_PUBLIC_* variables or client components
  .env / .env.local tracked in git or not covered by .gitignore
  Security headers and productionBrowserSourceMaps in next.config.*
  API route handlers that change data with no visible auth, session or rate-limit check

Live checks:
  HTTP security headers
  Server and X-Powered-By header leakage
  Publicly reachable /.env, /.git/HEAD and JavaScript source maps

Exit codes:
  0  No warnings or failures
  1  One or more warnings or failures
  2  Usage error, or the scan could not run
`;

function parseArgs(argv) {
  const opts = { color: true, timeout: 10000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === "--dir") opts.dir = next();
    else if (a.startsWith("--dir=")) opts.dir = a.slice(6);
    else if (a === "--url") opts.url = next();
    else if (a.startsWith("--url=")) opts.url = a.slice(6);
    else if (a === "--json") opts.json = true;
    else if (a === "--no-color") opts.color = false;
    else if (a === "--timeout") opts.timeout = Number(next());
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (!a.startsWith("-") && !opts.dir && !opts.url) {
      if (/^https?:\/\//i.test(a) || /^[\w-]+(\.[\w-]+)+/.test(a)) opts.url = a;
      else opts.dir = a;
    } else throw new Error(`Unknown option: ${a}`);
  }
  if (!Number.isFinite(opts.timeout) || opts.timeout <= 0) throw new Error("--timeout must be a positive number of milliseconds");
  return opts;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}\n`);
    console.error(HELP);
    return 2;
  }
  if (opts.help) { console.log(HELP); return 0; }
  if (opts.version) { console.log(VERSION); return 0; }
  if (!opts.dir && !opts.url) { console.error(HELP); return 2; }

  const reports = [];
  try {
    if (opts.dir) reports.push(await scanRepo(opts.dir));
    if (opts.url) reports.push(await scanUrl(opts.url, { timeout: opts.timeout }));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    return 2;
  }

  if (opts.json) console.log(toJson(reports, VERSION));
  else process.stdout.write(formatReport(reports, { color: opts.color && process.stdout.isTTY && !process.env.NO_COLOR, version: VERSION }));

  const findings = reports.reduce((n, r) => n + r.results.filter((x) => x.status === "WARN" || x.status === "FAIL").length, 0);
  return findings > 0 ? 1 : 0;
}

main().then((code) => { process.exitCode = code; });
