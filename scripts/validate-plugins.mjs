#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_PLUGINS_DIR = path.resolve(__dirname, "..", "plugins");

const ALLOWED_KEYS = new Set([
  "id",
  "name",
  "version",
  "description",
  "author",
  "enabled",
  "category",
  "hooks",
  "permissions",
  "config",
]);

const ALLOWED_CATEGORIES = new Set([
  "security",
  "formatter",
  "privacy",
  "snippets",
]);

const ALLOWED_HOOKS = new Set([
  "on_copy",
  "on_store",
  "on_paste",
  "on_format",
  "on_sweep",
]);

const ALLOWED_PERMISSIONS = new Set([
  "read_clip",
  "transform_clip",
  "set_ttl",
  "block_app",
  "register_snippet",
]);

const ID_REGEX = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const SEMVER_REGEX = /^[0-9]+\.[0-9]+\.[0-9]+$/;

function validateManifest(manifest, schema) {
  const errors = [];

  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return ["manifest root must be a JSON object"];
  }

  const required = Array.isArray(schema.required) ? schema.required : [];
  for (const key of required) {
    if (!(key in manifest)) {
      errors.push(`missing required field '${key}'`);
    }
  }

  for (const key of Object.keys(manifest)) {
    if (!ALLOWED_KEYS.has(key)) {
      errors.push(`unexpected property '${key}' (additionalProperties is false)`);
    }
  }

  if (typeof manifest.id !== "string" || !ID_REGEX.test(manifest.id)) {
    errors.push(`id '${manifest.id}' must match kebab-case pattern ${ID_REGEX}`);
  }
  if (
    typeof manifest.name !== "string" ||
    manifest.name.trim().length === 0 ||
    manifest.name.length > 80
  ) {
    errors.push("name must be a non-empty string (max 80 chars)");
  }
  if (
    typeof manifest.version !== "string" ||
    !SEMVER_REGEX.test(manifest.version)
  ) {
    errors.push(`version '${manifest.version}' must match MAJOR.MINOR.PATCH`);
  }
  if (
    typeof manifest.description !== "string" ||
    manifest.description.trim().length === 0 ||
    manifest.description.length > 240
  ) {
    errors.push("description must be a non-empty string (max 240 chars)");
  }
  if (
    typeof manifest.author !== "string" ||
    manifest.author.trim().length === 0 ||
    manifest.author.length > 80
  ) {
    errors.push("author must be a non-empty string (max 80 chars)");
  }
  if (typeof manifest.enabled !== "boolean") {
    errors.push("enabled must be a boolean");
  }
  if (
    typeof manifest.category !== "string" ||
    !ALLOWED_CATEGORIES.has(manifest.category)
  ) {
    errors.push(`category '${manifest.category}' is not an allowed value`);
  }

  if (!Array.isArray(manifest.hooks) || manifest.hooks.length === 0) {
    errors.push("hooks must be a non-empty array");
  } else {
    const seen = new Set();
    for (const hook of manifest.hooks) {
      if (!ALLOWED_HOOKS.has(hook)) {
        errors.push(`invalid hook '${hook}'`);
      }
      if (seen.has(hook)) {
        errors.push(`duplicate hook '${hook}'`);
      }
      seen.add(hook);
    }
  }

  if (!Array.isArray(manifest.permissions) || manifest.permissions.length === 0) {
    errors.push("permissions must be a non-empty array");
  } else {
    const seen = new Set();
    for (const perm of manifest.permissions) {
      if (!ALLOWED_PERMISSIONS.has(perm)) {
        errors.push(`invalid permission '${perm}'`);
      }
      if (seen.has(perm)) {
        errors.push(`duplicate permission '${perm}'`);
      }
      seen.add(perm);
    }
  }

  if (
    !manifest.config ||
    typeof manifest.config !== "object" ||
    Array.isArray(manifest.config)
  ) {
    errors.push("config must be a JSON object");
  } else {
    const cfg = manifest.config;
    if (manifest.category === "security") {
      if ("ttl_secs" in cfg) {
        if (
          !Number.isInteger(cfg.ttl_secs) ||
          cfg.ttl_secs < 5 ||
          cfg.ttl_secs > 3600
        ) {
          errors.push("config.ttl_secs must be an integer between 5 and 3600");
        }
      }
      if ("blocked_apps" in cfg) {
        if (
          !Array.isArray(cfg.blocked_apps) ||
          cfg.blocked_apps.length === 0 ||
          !cfg.blocked_apps.every(
            (a) => typeof a === "string" && a.trim().length > 0
          )
        ) {
          errors.push("config.blocked_apps must be a non-empty string array");
        }
      }
    }
    if (manifest.category === "privacy") {
      if ("strip_utm" in cfg && typeof cfg.strip_utm !== "boolean") {
        errors.push("config.strip_utm must be a boolean");
      }
      if (
        "extra_params" in cfg &&
        (!Array.isArray(cfg.extra_params) ||
          !cfg.extra_params.every((p) => typeof p === "string"))
      ) {
        errors.push("config.extra_params must be an array of strings");
      }
    }
    if (manifest.category === "formatter") {
      if (
        "indent_spaces" in cfg &&
        (!Number.isInteger(cfg.indent_spaces) ||
          cfg.indent_spaces < 1 ||
          cfg.indent_spaces > 8)
      ) {
        errors.push("config.indent_spaces must be an integer between 1 and 8");
      }
    }
    if (manifest.category === "snippets") {
      if (
        !Array.isArray(cfg.templates) ||
        cfg.templates.length === 0 ||
        !cfg.templates.every(
          (t) =>
            t &&
            typeof t === "object" &&
            typeof t.title === "string" &&
            t.title.trim().length > 0 &&
            typeof t.content === "string" &&
            t.content.trim().length > 0 &&
            typeof t.tag === "string" &&
            t.tag.trim().length > 0
        )
      ) {
        errors.push(
          "config.templates must be a non-empty array of {title, content, tag}"
        );
      }
    }
  }

  return errors;
}

function main() {
  const dirArg = process.argv[2];
  const pluginsDir = dirArg ? path.resolve(dirArg) : DEFAULT_PLUGINS_DIR;
  const schemaPath = path.join(pluginsDir, "schema.json");

  if (!fs.existsSync(schemaPath)) {
    console.error(`FAIL: missing schema file at ${schemaPath}`);
    process.exit(1);
  }

  const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
  const files = fs
    .readdirSync(pluginsDir)
    .filter((f) => f.endsWith(".json") && f !== "schema.json")
    .sort();

  if (files.length === 0) {
    console.error(`FAIL: no plugin manifests found in ${pluginsDir}`);
    process.exit(1);
  }

  let passed = 0;
  const seenIds = new Set();

  for (const file of files) {
    const fullPath = path.join(pluginsDir, file);
    let manifest;
    try {
      manifest = JSON.parse(fs.readFileSync(fullPath, "utf8"));
    } catch (err) {
      console.error(`[FAIL] ${file}: invalid JSON (${err.message})`);
      continue;
    }

    const errors = validateManifest(manifest, schema);
    if (manifest.id && seenIds.has(manifest.id)) {
      errors.push(`duplicate plugin id '${manifest.id}'`);
    }
    if (manifest.id) seenIds.add(manifest.id);

    if (errors.length === 0) {
      passed += 1;
      console.log(`[PASS] ${file} (${manifest.id}@${manifest.version})`);
    } else {
      console.error(`[FAIL] ${file}:`);
      for (const err of errors) {
        console.error(`  - ${err}`);
      }
    }
  }

  console.log(`\nPlugin schema check: ${passed}/${files.length} PASS`);
  if (passed !== files.length) {
    process.exit(1);
  }
}

main();
