const FOOTER = "Want these fixed for you? Fixed-fee Next.js hardening sprints: https://gregweaver.dev/nextjs-security";

const COLORS = { PASS: "\x1b[32m", WARN: "\x1b[33m", FAIL: "\x1b[31m", INFO: "\x1b[36m", dim: "\x1b[2m", bold: "\x1b[1m", reset: "\x1b[0m" };

export function summarise(results) {
  const s = { pass: 0, warn: 0, fail: 0, info: 0 };
  for (const r of results) s[r.status.toLowerCase()]++;
  return s;
}

export function formatReport(reports, { color = false, version = "" } = {}) {
  const c = (k, t) => (color ? COLORS[k] + t + COLORS.reset : t);
  const lines = [];
  lines.push(c("bold", `next-hardening-check ${version}`.trim()));
  for (const rep of reports) {
    lines.push("");
    lines.push(`${rep.kind === "dir" ? "Local scan" : "Live scan "}  ${rep.target}`);
    lines.push("");
    for (const r of rep.results) {
      lines.push(`  ${c(r.status, r.status.padEnd(4))}  ${r.message}`);
      for (const d of r.details || []) lines.push(`        ${c("dim", "- " + d)}`);
    }
    const s = summarise(rep.results);
    lines.push("");
    lines.push(`  Summary: ${c("PASS", s.pass + " PASS")}, ${c("WARN", s.warn + " WARN")}, ${c("FAIL", s.fail + " FAIL")}${s.info ? `, ${s.info} INFO` : ""}`);
  }
  if (reports.length > 1) {
    const all = summarise(reports.flatMap((r) => r.results));
    lines.push("");
    lines.push(`Overall: ${all.pass} PASS, ${all.warn} WARN, ${all.fail} FAIL`);
  }
  lines.push("");
  lines.push(c("dim", FOOTER));
  return lines.join("\n") + "\n";
}

export function toJson(reports, version) {
  return JSON.stringify(
    {
      tool: "next-hardening-check",
      version,
      scans: reports.map((rep) => ({ kind: rep.kind, target: rep.target, summary: summarise(rep.results), results: rep.results })),
      summary: summarise(reports.flatMap((r) => r.results)),
      more: "https://gregweaver.dev/nextjs-security",
    },
    null,
    2
  );
}
