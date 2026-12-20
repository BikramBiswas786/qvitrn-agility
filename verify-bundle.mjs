#!/usr/bin/env node
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalJson, sha256Hex } from "./lib/crypto.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_OUT_DIR = resolve(HERE, "output");
const SUPPORTED_SCHEMAS = new Set([
  "qvitrn-pq-compliance-bundle-v1",
  "qvitrn-pq-compliance-live-v1",
]);

export function verifyBundleFile(bundlePath) {
  const resolved = resolve(bundlePath);
  const errors = [];
  if (!existsSync(resolved)) {
    return { ok: false, bundlePath: resolved, errors: [`Bundle file not found: ${resolved}`] };
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(resolved, "utf8"));
  } catch (err) {
    return { ok: false, bundlePath: resolved, errors: [`Invalid JSON: ${err.message}`] };
  }

  if (!SUPPORTED_SCHEMAS.has(parsed.schemaVersion)) {
    errors.push(`Unsupported schemaVersion: ${parsed.schemaVersion}`);
  }
  const { manifestSha256, ...withoutRoot } = parsed;
  const computed = sha256Hex(canonicalJson(withoutRoot));
  if (computed !== manifestSha256) {
    errors.push(`manifestSha256 mismatch: expected ${manifestSha256}, computed ${computed}`);
  }
  if (parsed.claims?.mlDsaOnChain !== false) errors.push("claims.mlDsaOnChain must be false");
  if (parsed.claims?.endToEndPostQuantum !== false) errors.push("claims.endToEndPostQuantum must be false");
  if (parsed.claims?.mainnet !== false) errors.push("claims.mainnet must be false");
  if (parsed.status !== "pass") errors.push(`Unexpected bundle status: ${parsed.status}`);

  if (parsed.schemaVersion === "qvitrn-pq-compliance-live-v1" && Array.isArray(parsed.contracts)) {
    for (const c of parsed.contracts) {
      const entry = parsed.manifest?.contracts?.[c.id];
      if (!entry) errors.push(`Contract '${c.id}' missing from manifest`);
      else if (sha256Hex(canonicalJson(c)) !== entry.recordSha256) {
        errors.push(`Contract '${c.id}' recordSha256 mismatch`);
      }
    }
  }

  const reportFile = parsed.manifest?.reportFile;
  const reportPath = reportFile ? join(dirname(resolved), reportFile) : null;
  if (!reportPath || !existsSync(reportPath)) {
    errors.push(`Companion report missing: ${reportPath ?? "(none)"}`);
  } else if (sha256Hex(readFileSync(reportPath)) !== parsed.manifest?.reportSha256) {
    errors.push(`Report SHA-256 mismatch (${reportFile})`);
  }

  return { ok: errors.length === 0, schemaVersion: parsed.schemaVersion, bundlePath: resolved, reportPath, manifestSha256: computed, errors };
}

export function verifyOutputDirectory(outDir = DEFAULT_OUT_DIR) {
  const dir = resolve(outDir);
  if (!existsSync(dir)) return { ok: false, bundlesChecked: 0, results: [], errors: [`Directory not found: ${dir}`] };
  const files = readdirSync(dir).filter((f) => f.endsWith("-bundle.json")).sort().map((f) => join(dir, f));
  if (files.length === 0) return { ok: false, bundlesChecked: 0, results: [], errors: [`No *-bundle.json files in ${dir}`] };
  const results = files.map((f) => verifyBundleFile(f));
  return { ok: results.every((r) => r.ok), bundlesChecked: results.length, results };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const arg = process.argv[2];
  const res = arg ? verifyBundleFile(resolve(arg)) : verifyOutputDirectory(DEFAULT_OUT_DIR);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
}
