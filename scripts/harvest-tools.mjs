#!/usr/bin/env node
// Harvest default credentials from offensive-tool repositories that have
// strong provenance (the credential ships in committed module/wordlist source).
//
// Sources:
//   - routersploit modules/creds/**/*.py — per-device default cred + devices tuple
//   - metasploit-framework product-scoped wordlists (tomcat_mgr_default_userpass.txt,
//     oracle_default_userpass.txt, etc.)
//
// Matching strategy:
//   - For each harvested (vendor, product, username, password):
//     * If an existing entry has the same canonical (vendor, product) AND the same
//       (username, password) → set verified: true on that credential (it now has
//       two independent attestations: CIRT + the tool).
//     * If an existing entry has the same (vendor, product) but lacks the cred →
//       append the credential with verified: false and source = the tool URL.
//     * If no entry exists → create a new product file with this credential as the
//       sole cred, verified: false.

import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join, basename } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const DATA_DIR = join(ROOT, "data");
const EXT_DIR = join(__dirname, "external");

const args = new Set(process.argv.slice(2));
const DRY_RUN = args.has("--dry-run");

const RSF_REPO_URL = "https://github.com/threat9/routersploit/blob/master";
const MSF_REPO_URL = "https://github.com/rapid7/metasploit-framework/blob/master";

function slugify(s) {
  return s.toLowerCase().normalize("NFKD").replace(/[^\w\s-]/g, "").trim()
    .replace(/[\s_]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "");
}

function canon(vendor, product) {
  return `${slugify(vendor)}|${slugify(product)}`;
}

// ---- load existing dataset into a lookup by canonical (vendor, product) ----
const existingByCanon = new Map(); // canon → { file, doc }
{
  const files = (await readdir(DATA_DIR)).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
  for (const file of files) {
    const path = join(DATA_DIR, file);
    const doc = parseYaml(await readFile(path, "utf8"));
    if (!doc || !doc.product) continue;
    const key = canon(doc.vendor || "", doc.product);
    existingByCanon.set(key, { path, doc, dirty: false });
  }
}
console.error(`loaded ${existingByCanon.size} existing entries`);

// ---- helpers for applying a harvested cred ----
function credEq(a, b) {
  const u1 = (a.username ?? "").toLowerCase();
  const u2 = (b.username ?? "").toLowerCase();
  const p1 = a.password ?? "";
  const p2 = b.password ?? "";
  return u1 === u2 && p1 === p2;
}

const stats = { sourceMatched: 0, credsVerified: 0, credsAppended: 0, productsCreated: 0 };

function applyHarvested({ vendor, product, username, password, source }) {
  const key = canon(vendor, product);
  const entry = existingByCanon.get(key);
  const candidate = { username, password };

  if (entry) {
    stats.sourceMatched++;
    const match = entry.doc.credentials?.find((c) => credEq(c, candidate));
    if (match) {
      if (match.verified !== true) {
        match.verified = true;
        entry.dirty = true;
        stats.credsVerified++;
      }
    } else {
      entry.doc.credentials = entry.doc.credentials || [];
      entry.doc.credentials.push({ username, password, source, verified: false });
      entry.dirty = true;
      stats.credsAppended++;
    }
    return;
  }

  // No existing entry — create a new one
  const slug = slugify(`${vendor}-${product}`);
  if (!slug) return;
  const newPath = join(DATA_DIR, `${slug}.yml`);
  if (existsSync(newPath)) return; // slug collision, skip
  const doc = {
    product,
    vendor,
    slug,
    credentials: [{ username, password, source, verified: false }],
    sources: [source],
  };
  existingByCanon.set(key, { path: newPath, doc, dirty: true });
  stats.productsCreated++;
}

// ---- routersploit harvest ----
const RSF_ROOT = join(EXT_DIR, "routersploit");
if (existsSync(RSF_ROOT)) {
  await harvestRoutersploit();
} else {
  console.error("(routersploit not cloned — skipping)");
}

async function walk(dir, out = []) {
  for (const ent of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, ent.name);
    if (ent.isDirectory()) await walk(p, out);
    else if (ent.isFile() && ent.name.endsWith(".py")) out.push(p);
  }
  return out;
}

async function harvestRoutersploit() {
  const root = join(RSF_ROOT, "routersploit", "modules", "creds");
  const files = await walk(root);
  let added = 0;
  for (const file of files) {
    const name = basename(file);
    if (!name.includes("default")) continue; // skip bruteforce and generic
    const src = await readFile(file, "utf8");

    const defaults = src.match(/defaults\s*=\s*OptWordlist\(\s*["']([^"']+)["']/);
    if (!defaults) continue;
    const credSpec = defaults[1];
    if (credSpec.startsWith("file://") || credSpec.includes("\n")) continue;
    if (credSpec.includes(":") === false) continue;
    const [username, password = ""] = credSpec.split(":", 2).map((s) => s.trim());
    if (!username && !password) continue;

    const devicesMatch = src.match(/devices\s*=\s*\(([^)]+)\)/s);
    let products = [];
    if (devicesMatch) {
      products = [...devicesMatch[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1].trim()).filter(Boolean);
    }
    if (products.length === 0) {
      const infoName = src.match(/__info__\s*=\s*\{[^}]*?"name"\s*:\s*"([^"]+)"/s);
      if (infoName) products = [infoName[1].replace(/\bDefault\b.*$/, "").trim()];
    }
    if (products.length === 0) continue;

    // Derive vendor from the path: modules/creds/<category>/<vendor>/...
    const parts = file.split("/");
    const credsIdx = parts.indexOf("creds");
    const vendorFolder = parts[credsIdx + 2]; // creds/routers/mikrotik/...
    const vendor = vendorFolder ? vendorFolder[0].toUpperCase() + vendorFolder.slice(1) : "Unknown";

    const repoRelPath = file.slice(RSF_ROOT.length + 1);
    const source = `${RSF_REPO_URL}/${repoRelPath}`;

    for (const product of products) {
      applyHarvested({ vendor, product, username, password, source });
      added++;
    }
  }
  console.error(`routersploit: ${added} (vendor, product, cred) tuples harvested from ${files.length} modules`);
}

// ---- metasploit harvest (product-scoped wordlists) ----
const MSF_ROOT = join(EXT_DIR, "metasploit-framework");
if (existsSync(MSF_ROOT)) {
  await harvestMetasploit();
} else {
  console.error("(metasploit-framework not cloned — skipping)");
}

async function harvestMetasploit() {
  // Hand-mapped product-scoped wordlists.
  const map = [
    { file: "data/wordlists/tomcat_mgr_default_userpass.txt", vendor: "Apache", product: "Apache Tomcat", service: "http", role: "manager-gui" },
    { file: "data/wordlists/db2_default_userpass.txt",         vendor: "IBM",    product: "DB2" },
    { file: "data/wordlists/oracle_default_userpass.txt",      vendor: "Oracle", product: "Oracle Database" },
    { file: "data/wordlists/postgres_default_userpass.txt",    vendor: "PostgreSQL Global Development Group", product: "PostgreSQL" },
    { file: "data/wordlists/cms400net_default_userpass.txt",   vendor: "Ektron", product: "CMS400.NET" },
    // Dropped: scada_default_userpass.txt and mirai_user_pass.txt — these are
    // multi-vendor brute-force lists, not single-product defaults.
  ];

  let added = 0;
  for (const entry of map) {
    const filePath = join(MSF_ROOT, entry.file);
    if (!existsSync(filePath)) continue;
    const lines = (await readFile(filePath, "utf8")).split("\n");
    const source = `${MSF_REPO_URL}/${entry.file}`;
    for (const lineRaw of lines) {
      const line = lineRaw.replace(/\r$/, "");
      if (!line.trim() || line.startsWith("#")) continue;
      // Split on whitespace OR colon; allow empty user or empty pass
      const parts = line.split(/\s+|:/);
      const username = (parts[0] ?? "").trim();
      const password = (parts.slice(1).join(" ") ?? "").trim();
      if (!username && !password) continue;
      applyHarvested({
        vendor: entry.vendor,
        product: entry.product,
        username,
        password,
        source,
      });
      added++;
    }
  }
  console.error(`metasploit: ${added} (vendor, product, cred) tuples harvested`);
}

// ---- write back ----
let filesWritten = 0;
for (const { path, doc, dirty } of existingByCanon.values()) {
  if (!dirty) continue;
  if (DRY_RUN) { filesWritten++; continue; }
  const header = existsSync(path) ? (await readFile(path, "utf8")).split("\n")[0] : "";
  const preserveHeader = header.startsWith("#") ? header + "\n" : "";
  await writeFile(path, preserveHeader + stringifyYaml(doc, { lineWidth: 0 }));
  filesWritten++;
}

console.error("\n--- harvest summary ---");
console.error(`existing entries matched:        ${stats.sourceMatched}`);
console.error(`credentials marked verified:     ${stats.credsVerified}`);
console.error(`credentials appended to entries: ${stats.credsAppended}`);
console.error(`new product files created:       ${stats.productsCreated}`);
console.error(`files written:                   ${filesWritten}${DRY_RUN ? " (dry run)" : ""}`);
