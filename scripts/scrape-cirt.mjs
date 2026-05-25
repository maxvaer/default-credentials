#!/usr/bin/env node
// CIRT.net default-password scraper.
//
// Honors robots.txt Crawl-delay: 10 (so a full scrape of ~531 vendors takes ~90 min).
// Caches HTML in scripts/.cache to make re-runs cheap.
//
// Usage:
//   node scripts/scrape-cirt.mjs --list           # fetch + print vendor list, then exit
//   node scripts/scrape-cirt.mjs --vendor=Cisco   # scrape one vendor (testing)
//   node scripts/scrape-cirt.mjs                  # scrape all vendors
//
// Output: one YAML file per (vendor + product) in data/.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadHtml } from "cheerio";
import { stringify as stringifyYaml } from "yaml";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const DATA_DIR = join(ROOT, "data");
const CACHE_DIR = join(__dirname, ".cache");
const BASE = "https://cirt.net";
const UA = "default-credentials-scraper/0.1 (+https://github.com/maxvaer/default-credentials)";
const CRAWL_DELAY_MS = 10_000;

const args = new Map(
  process.argv.slice(2).map((a) => {
    const m = a.match(/^--([^=]+)(?:=(.*))?$/);
    return m ? [m[1], m[2] ?? true] : [a, true];
  }),
);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchCached(url) {
  await mkdir(CACHE_DIR, { recursive: true });
  const key = url.replace(/[^a-zA-Z0-9]+/g, "_") + ".html";
  const cachePath = join(CACHE_DIR, key);
  if (existsSync(cachePath)) {
    return readFile(cachePath, "utf8");
  }
  console.error(`fetch ${url}`);
  const res = await fetch(url, { headers: { "User-Agent": UA, Accept: "text/html" } });
  if (!res.ok) throw new Error(`${url} -> ${res.status}`);
  const body = await res.text();
  await writeFile(cachePath, body);
  await sleep(CRAWL_DELAY_MS);
  return body;
}

function slugify(s) {
  return s
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/[\s_]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

async function getVendors() {
  const html = await fetchCached(`${BASE}/passwords`);
  const $ = loadHtml(html);
  const vendors = new Set();
  $("a[href*='?vendor=']").each((_, el) => {
    const href = $(el).attr("href") || "";
    const m = href.match(/[?&]vendor=([^&]+)/);
    if (m) vendors.add(decodeURIComponent(m[1].replace(/\+/g, " ")));
  });
  return [...vendors].sort();
}

// CIRT renders each credential as a <table> with rows of
// <tr><th>Field</th><td>Value</td></tr>, separated by spacer rows
// (<tr><td colspan="2">). Accumulate field/value pairs and flush on spacer
// or when we see "Product" again.
const FIELD_MAP = {
  Product: "product",
  Version: "version",
  Method: "method",
  User: "user",
  Pass: "pass",
  Level: "level",
  Note: "note",
  Link: "link",
};

function parseVendorPage(html) {
  const $ = loadHtml(html);
  const entries = [];
  let current = {};

  const flush = () => {
    if (current.product) entries.push(current);
    current = {};
  };

  $(".cirt-dp-vendor table tr").each((_, tr) => {
    const $tr = $(tr);
    const $th = $tr.find("th").first();
    if (!$th.length) {
      flush();
      return;
    }
    const label = $th.text().trim();
    const key = FIELD_MAP[label];
    if (!key) return;
    const $td = $tr.find("td").first();
    let value;
    if (key === "link") {
      const $a = $td.find("a").first();
      value = $a.length ? $a.attr("href") : $td.text().trim();
    } else {
      value = $td.text().trim();
    }
    if (key === "product" && current.product) flush();
    current[key] = value;
  });
  flush();
  return entries;
}

const METHOD_TO_SERVICE = {
  HTTP: "http",
  HTTPS: "https",
  Telnet: "telnet",
  SSH: "ssh",
  FTP: "ftp",
  SNMP: "snmp",
  Console: "console",
  CONSOLE: "console",
  Serial: "serial",
};

function normalize(entry) {
  const productName = entry.product || "";
  if (!productName) return null;
  const cred = {};
  cred.username = entry.user === "(none)" ? "" : (entry.user ?? "");
  if (entry.pass === "(none)" || entry.pass === "") cred.password = "";
  else if (entry.pass !== undefined) cred.password = entry.pass;
  if (entry.version && entry.version !== "(none)" && entry.version !== "N/A") {
    cred.versions = [entry.version];
  }
  if (entry.level && entry.level !== "N/A") cred.role = entry.level;
  if (entry.method && entry.method !== "Multi" && entry.method !== "N/A" && entry.method !== "Multiple") {
    const svc = METHOD_TO_SERVICE[entry.method];
    if (svc) cred.service = svc;
  }
  if (entry.note) cred.notes = entry.note;
  if (entry.link && /^https?:\/\//.test(entry.link)) cred.source = entry.link;
  return { productName, credential: cred };
}

function categoryGuess(vendor, productName) {
  const s = `${vendor} ${productName}`.toLowerCase();
  if (/router|switch|firewall|vpn|access point|wifi|wireless|gateway|wlse|aironet|pix/.test(s)) return "network";
  if (/printer|scanner|camera|nvr|dvr|iot|surveillance|codec/.test(s)) return "iot";
  if (/sql|postgres|mongo|mysql|oracle|db2|database/.test(s)) return "database";
  return undefined;
}

async function scrapeVendor(vendor) {
  const html = await fetchCached(`${BASE}/passwords/?vendor=${encodeURIComponent(vendor)}`);
  const raw = parseVendorPage(html);
  const byProduct = new Map();
  for (const e of raw) {
    const norm = normalize(e);
    if (!norm) continue;
    const key = norm.productName;
    if (!byProduct.has(key)) byProduct.set(key, []);
    byProduct.get(key).push(norm.credential);
  }
  const products = [];
  for (const [productName, credentials] of byProduct) {
    const slug = slugify(`${vendor}-${productName}`);
    if (!slug) continue;
    const doc = {
      product: productName,
      vendor,
      slug,
      credentials,
    };
    const cat = categoryGuess(vendor, productName);
    if (cat) doc.category = cat;
    doc.sources = [`https://cirt.net/passwords/?vendor=${encodeURIComponent(vendor)}`];
    products.push(doc);
  }
  return products;
}

async function writeProductFile(doc) {
  const path = join(DATA_DIR, `${doc.slug}.yml`);
  if (existsSync(path)) {
    const existing = await readFile(path, "utf8");
    if (!existing.includes("cirt.net/passwords")) {
      console.error(`skip ${doc.slug} (existing hand-curated file)`);
      return;
    }
  }
  const yaml =
    "# Imported from CIRT.net. Review fields, then drop this comment.\n" +
    stringifyYaml(doc, { lineWidth: 0 });
  await writeFile(path, yaml);
}

async function main() {
  await mkdir(DATA_DIR, { recursive: true });

  let vendors;
  if (args.has("vendor")) {
    vendors = [String(args.get("vendor"))];
  } else {
    vendors = await getVendors();
    console.error(`discovered ${vendors.length} vendors`);
    if (args.has("list")) {
      for (const v of vendors) console.log(v);
      return;
    }
  }

  let total = 0;
  for (const vendor of vendors) {
    try {
      const products = await scrapeVendor(vendor);
      for (const p of products) {
        await writeProductFile(p);
        total++;
      }
      console.error(`✓ ${vendor}: ${products.length} product(s)`);
    } catch (err) {
      console.error(`✗ ${vendor}: ${err.message}`);
    }
  }
  console.error(`\nwrote ${total} product file(s) to ${DATA_DIR}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
