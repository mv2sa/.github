#!/usr/bin/env node
// Idempotent, non-destructive canonical label sync for @mv2sa repositories.
// Dry-run by default; pass --apply to create, update, or rename canonical labels.
// Never deletes repository-local or standard GitHub labels.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CATALOG = path.resolve(__dirname, "..", "labels.json");
const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const COLOR_RE = /^[0-9a-f]{6}$/i;

function usage(exitCode = 0) {
  console.log(
    "Usage: node scripts/sync-labels.mjs --repo <owner/repo> [--apply] [--catalog <path>]\n\n" +
      "Dry-run by default. Pass --apply to create, update, or rename canonical labels.\n" +
      "Existing repository-local labels are never deleted.",
  );
  process.exit(exitCode);
}

function parseArgs(argv) {
  const opts = { repo: "", apply: false, catalog: DEFAULT_CATALOG };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") usage(0);
    else if (arg === "--apply") opts.apply = true;
    else if (arg === "--repo") opts.repo = argv[++i] ?? "";
    else if (arg === "--catalog") opts.catalog = path.resolve(argv[++i] ?? "");
    else {
      console.error(`Unknown argument: ${arg}`);
      usage(1);
    }
  }
  if (!REPO_RE.test(opts.repo)) {
    console.error(`Invalid or missing --repo '${opts.repo}'. Expected <owner>/<repo>.`);
    usage(1);
  }
  return opts;
}

function loadCatalog(catalogPath) {
  const raw = JSON.parse(fs.readFileSync(catalogPath, "utf8"));
  if (!raw || !Array.isArray(raw.labels)) {
    throw new Error(`Invalid label catalog at ${catalogPath}: expected { labels: [...] }`);
  }
  for (const label of raw.labels) {
    if (typeof label.name !== "string" || !label.name || label.name.length > 50) {
      throw new Error(`Invalid label name: ${JSON.stringify(label.name)}`);
    }
    if (typeof label.color !== "string" || !COLOR_RE.test(label.color)) {
      throw new Error(`Invalid label color for '${label.name}': ${JSON.stringify(label.color)}`);
    }
    if (typeof label.description !== "string" || label.description.length > 100) {
      throw new Error(`Invalid description (>100 chars) for '${label.name}'`);
    }
  }
  return raw.labels;
}

function ghApi(args) {
  const out = execFileSync("gh", ["api", ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  return out.trim() ? JSON.parse(out) : null;
}

function fetchExistingLabels(repo) {
  const raw = execFileSync(
    "gh",
    ["api", "--paginate", "--slurp", `repos/${repo}/labels?per_page=100`],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  );
  const pages = raw.trim() ? JSON.parse(raw) : [];
  return pages.flat();
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const catalog = loadCatalog(opts.catalog);
  const existing = fetchExistingLabels(opts.repo);
  const byLower = new Map(existing.map((item) => [item.name.toLowerCase(), item]));
  const canonicalKeys = new Set();

  const stats = { create: 0, rename: 0, update: 0, unchanged: 0, preserved: 0 };

  console.log(
    `${opts.apply ? "APPLY" : "DRY-RUN"} label sync for ${opts.repo} (${catalog.length} canonical labels)`,
  );

  for (const target of catalog) {
    const key = target.name.toLowerCase();
    canonicalKeys.add(key);
    const desiredColor = target.color.toLowerCase();
    const desiredDesc = target.description;

    const match = byLower.get(key);
    if (match) {
      const needsUpdate =
        match.name !== target.name ||
        (match.color ?? "").toLowerCase() !== desiredColor ||
        (match.description ?? "") !== desiredDesc;
      if (!needsUpdate) {
        stats.unchanged += 1;
        continue;
      }
      stats.update += 1;
      console.log(`  update    ${match.name} -> color=#${desiredColor}`);
      if (opts.apply) {
        ghApi([
          "--method",
          "PATCH",
          `repos/${opts.repo}/labels/${encodeURIComponent(match.name)}`,
          "-f",
          `new_name=${target.name}`,
          "-f",
          `color=${desiredColor}`,
          "-f",
          `description=${desiredDesc}`,
        ]);
      }
      continue;
    }

    const aliasMatch = (target.aliases ?? [])
      .map((alias) => byLower.get(alias.toLowerCase()))
      .find(Boolean);

    if (aliasMatch) {
      canonicalKeys.add(aliasMatch.name.toLowerCase());
      stats.rename += 1;
      console.log(`  rename    ${aliasMatch.name} -> ${target.name} (color=#${desiredColor})`);
      if (opts.apply) {
        ghApi([
          "--method",
          "PATCH",
          `repos/${opts.repo}/labels/${encodeURIComponent(aliasMatch.name)}`,
          "-f",
          `new_name=${target.name}`,
          "-f",
          `color=${desiredColor}`,
          "-f",
          `description=${desiredDesc}`,
        ]);
      }
      continue;
    }

    stats.create += 1;
    console.log(`  create    ${target.name} (color=#${desiredColor})`);
    if (opts.apply) {
      ghApi([
        "--method",
        "POST",
        `repos/${opts.repo}/labels`,
        "-f",
        `name=${target.name}`,
        "-f",
        `color=${desiredColor}`,
        "-f",
        `description=${desiredDesc}`,
      ]);
    }
  }

  for (const item of existing) {
    if (!canonicalKeys.has(item.name.toLowerCase())) {
      stats.preserved += 1;
    }
  }

  console.log(
    `Summary: create=${stats.create}, rename=${stats.rename}, update=${stats.update}, unchanged=${stats.unchanged}, preserved_local=${stats.preserved}`,
  );
  if (!opts.apply && stats.create + stats.rename + stats.update > 0) {
    console.log("Re-run with --apply to commit these label changes.");
  }
}

main();
