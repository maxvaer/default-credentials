#!/usr/bin/env node
import { readdir, readFile } from "node:fs/promises";
import { basename, join } from "node:path";
import Ajv from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { parse as parseYaml } from "yaml";

const ROOT = new URL("..", import.meta.url).pathname;
const DATA_DIR = join(ROOT, "data");
const SCHEMA_PATH = join(ROOT, "schema", "product.schema.json");

const ajv = new Ajv({ allErrors: true, strict: true });
addFormats(ajv);
const schema = JSON.parse(await readFile(SCHEMA_PATH, "utf8"));
const validate = ajv.compile(schema);

const files = (await readdir(DATA_DIR)).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
const slugs = new Set();
let failed = 0;

for (const file of files) {
  const path = join(DATA_DIR, file);
  const raw = await readFile(path, "utf8");
  let doc;
  try {
    doc = parseYaml(raw);
  } catch (err) {
    console.error(`✗ ${file}: YAML parse error — ${err.message}`);
    failed++;
    continue;
  }

  if (!validate(doc)) {
    console.error(`✗ ${file}: schema violation`);
    for (const err of validate.errors) {
      console.error(`    ${err.instancePath || "/"} ${err.message}`);
    }
    failed++;
    continue;
  }

  const expectedSlug = basename(file).replace(/\.(ya?ml)$/, "");
  if (doc.slug !== expectedSlug) {
    console.error(`✗ ${file}: slug "${doc.slug}" does not match filename "${expectedSlug}"`);
    failed++;
    continue;
  }

  if (slugs.has(doc.slug)) {
    console.error(`✗ ${file}: duplicate slug "${doc.slug}"`);
    failed++;
    continue;
  }
  slugs.add(doc.slug);
}

if (failed > 0) {
  console.error(`\n${failed} file(s) failed validation.`);
  process.exit(1);
}
console.log(`✓ ${files.length} product file(s) valid.`);
