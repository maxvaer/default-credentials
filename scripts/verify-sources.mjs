#!/usr/bin/env node
// Vendor-doc verifier (approach c).
//
// For every credential with a source URL, fetch the page and check if
// username + password both appear in the page text. On match, set
// verified: true on that credential.
//
// Fetches are cached in scripts/.cache. 2s rate-limit between live fetches.
//
// Usage:
//   node scripts/verify-sources.mjs               # verify everything
//   node scripts/verify-sources.mjs --dry-run     # print results, don't write

import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import { load as loadHtml } from "cheerio";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const DATA_DIR = join(ROOT, "data");
const CACHE_DIR = join(__dirname, ".cache");
const UA = "default-credentials-verifier/0.1 (+https://github.com/maxvaer/default-credentials)";
const FETCH_DELAY_MS = 2_000;
const REQUEST_TIMEOUT_MS = 15_000;

const args = new Set(process.argv.slice(2));
const DRY_RUN = args.has("--dry-run");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchCached(url) {
  await mkdir(CACHE_DIR, { recursive: true });
  const key = "verify_" + url.replace(/[^a-zA-Z0-9]+/g, "_").slice(0, 200) + ".html";
  const cachePath = join(CACHE_DIR, key);
  if (existsSync(cachePath)) {
    return readFile(cachePath, "utf8");
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": UA, Accept: "text/html,*/*" },
      signal: ctrl.signal,
      redirect: "follow",
    });
    if (!res.ok) {
      await writeFile(cachePath, ""); // cache the miss so we don't retry
      return "";
    }
    const body = await res.text();
    await writeFile(cachePath, body);
    return body;
  } catch {
    await writeFile(cachePath, "");
    return "";
  } finally {
    clearTimeout(timer);
    await sleep(FETCH_DELAY_MS);
  }
}

function extractText(html) {
  if (!html) return "";
  // PDFs and binary downloads come back as garbage text; only handle HTML cleanly.
  if (/^%PDF/.test(html) || !/<\w/.test(html)) return html;
  const $ = loadHtml(html);
  $("script, style, noscript").remove();
  return $.text();
}

function containsToken(text, token) {
  if (!token) return false;
  // Match whole tokens to avoid false hits like "admin" matching "administrator"
  // for very short or generic strings, require a word boundary. For tokens that
  // contain regex meta chars (rare in passwords), fall back to substring.
  const t = token.trim();
  if (!t) return false;
  try {
    const re = new RegExp(`(?:^|[^A-Za-z0-9_])${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:[^A-Za-z0-9_]|$)`, "i");
    return re.test(text);
  } catch {
    return text.toLowerCase().includes(t.toLowerCase());
  }
}

let totalCreds = 0;
let credsWithSource = 0;
let credsVerified = 0;
let credsFetchFailed = 0;
let credsTextMissing = 0;
const files = (await readdir(DATA_DIR)).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));

for (const file of files) {
  const path = join(DATA_DIR, file);
  const raw = await readFile(path, "utf8");
  const doc = parseYaml(raw);
  let dirty = false;

  for (const cred of doc.credentials || []) {
    totalCreds++;
    if (!cred.source) continue;
    credsWithSource++;
    if (cred.verified === true) continue; // already verified
    // The verifier requires both username and password as recognizable tokens.
    // Empty username/password is valid data (blank-default), but unverifiable here.
    const u = cred.username ?? "";
    const p = cred.password ?? "";
    if (!u && !p) continue;

    const html = await fetchCached(cred.source);
    if (!html) { credsFetchFailed++; continue; }
    const text = extractText(html);
    if (!text || text.length < 50) { credsTextMissing++; continue; }

    const uHit = u ? containsToken(text, u) : true; // blank user passes if pw matches
    const pHit = p ? containsToken(text, p) : true;
    if (uHit && pHit) {
      cred.verified = true;
      dirty = true;
      credsVerified++;
      console.log(`✓ ${doc.slug}: ${u || "(blank)"} / ${p || "(blank)"}`);
    }
  }

  if (dirty && !DRY_RUN) {
    const header = raw.startsWith("#") ? raw.split("\n")[0] + "\n" : "";
    await writeFile(path, header + stringifyYaml(doc, { lineWidth: 0 }));
  }
}

console.error("\n--- verifier summary ---");
console.error(`total credentials:     ${totalCreds}`);
console.error(`with source URL:       ${credsWithSource}`);
console.error(`verified by page text: ${credsVerified}`);
console.error(`fetch failures:        ${credsFetchFailed}`);
console.error(`empty/non-text pages:  ${credsTextMissing}`);
console.error(DRY_RUN ? "(dry run — no files written)" : "files updated");
