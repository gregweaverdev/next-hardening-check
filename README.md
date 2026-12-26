# next-hardening-check

A small, zero-dependency command-line tool that runs read-only security hardening checks on a Next.js or React app. Point it at a project folder, a live URL, or both.

Local project checks (`--dir`):

- the Next.js version in `package.json` (and the installed version in `node_modules`, if present) against CVE-2025-29927, the middleware authorisation bypass fixed in 12.3.5, 13.5.9, 14.2.25 and 15.2.3, plus outdated major versions
- the same Next.js version against the 3 November 2026 and 15 December 2026 Next.js security releases. Versions up to 15.5.29 (and 13.x, 14.x and 15.0 to 15.4) are flagged with an upgrade to 15.5.31 or later, and 16.0.0 to 16.5.1 are flagged with an upgrade to 16.5.2 or later
- secrets exposed to the browser through `NEXT_PUBLIC_*` variables, such as `SERVICE_ROLE`, `SECRET`, `PRIVATE_KEY`, `STRIPE_SECRET`, `OPENAI_API_KEY` and `DATABASE_URL`, and server-only secrets read inside `"use client"` components
- `.env` and `.env.local` files tracked by git, or not covered by `.gitignore`
- security headers set in `next.config.*`, and whether `productionBrowserSourceMaps: true` is switched on
- `app/api/**` and `pages/api/**` handlers that change data (POST, PUT, PATCH, DELETE), or GET handlers on account-style routes, with no visible auth, session or rate-limit check

Live site checks (`--url`):

- HTTP security headers: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options (or CSP `frame-ancestors`), X-Content-Type-Options, Referrer-Policy and Permissions-Policy
- `X-Powered-By` and versioned `Server` header leakage
- publicly reachable `/.env`, `/.env.local`, `/.env.production`, `/.git/HEAD` and `/.git/config`
- public JavaScript source maps under `/_next/static/`

Every live request is a plain GET with a timeout. Nothing is written, submitted or changed.

It is a quick first pass, not a penetration test. The API route check in particular is a heuristic: it looks for signs of a guard in the handler and can miss checks done in unusual ways, so review anything it flags by hand.

## Requirements

Node.js 18.17 or later. No packages to install.

## Usage

```sh
git clone https://github.com/gregweaverdev/next-hardening-check.git
cd next-hardening-check

node bin/next-hardening-check.js --dir ../my-next-app
node bin/next-hardening-check.js --url https://example.com
node bin/next-hardening-check.js --dir . --url https://example.com --json
```

Run `npm link` to make `next-hardening-check` available as a command.

### Options

| Option | Description |
| --- | --- |
| `--dir <path>` | Scan a local Next.js or React project folder |
| `--url <url>` | Scan a live site (`https://` is assumed if missing) |
| `--json` | Print the full result as JSON |
| `--no-color` | Turn off coloured output |
| `--timeout <ms>` | Timeout for each live request (default 10000) |
| `-h, --help` | Show help |
| `-v, --version` | Show the version |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No warnings or failures |
| 1 | One or more warnings or failures |
| 2 | Usage error, or the scan could not run |

### Use in CI

```sh
node bin/next-hardening-check.js --dir . --url https://example.com || echo "Hardening check found issues"
```

## Tests

```sh
npm test
```

The tests build temporary projects and run a local HTTP server, so they do not need an internet connection.

## Help with fixes

If you would like these issues fixed for you, I offer fixed-fee Next.js hardening sprints: [gregweaver.dev/nextjs-security](https://gregweaver.dev/nextjs-security).

## Licence

MIT. Copyright (c) 2026 Greg Weaver. See [LICENSE](LICENSE).
