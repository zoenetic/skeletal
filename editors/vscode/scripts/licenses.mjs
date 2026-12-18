// Every package in package-lock.json has a licence we accept (the npm side
// of deny.toml's licence list; `npm audit` covers advisories).
import { readFileSync } from "node:fs";

const ALLOWED = new Set(["MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BlueOak-1.0.0", "0BSD"]);
const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
const bad = [];
for (const [path, pkg] of Object.entries(lock.packages ?? {})) {
  if (path === "") {
    continue;
  }
  const lic = pkg.license ?? "";
  const ok = lic.split(/\s+OR\s+/).some((l) => ALLOWED.has(l.replace(/[()]/g, "")));
  if (!ok) {
    bad.push(`${path}: ${lic || "no licence"}`);
  }
  if (pkg.resolved && !pkg.resolved.startsWith("https://registry.npmjs.org/")) {
    bad.push(`${path}: not from the npm registry (${pkg.resolved})`);
  }
}
if (bad.length) {
  console.error(bad.join("\n"));
  process.exit(1);
}
console.log(`licences ok (${Object.keys(lock.packages).length - 1} packages)`);
