#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

function parseArgs(argv) {
  const opts = {
    dir: path.join(os.homedir(), ".clipcrypt"),
    passphrase: process.env.CLIPCRYPT_PASSPHRASE || "",
    yes: false,
    force: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dir" && argv[i + 1]) {
      opts.dir = path.resolve(argv[++i]);
    } else if (arg === "--passphrase" && argv[i + 1]) {
      opts.passphrase = argv[++i];
    } else if (arg === "--yes" || arg === "-y") {
      opts.yes = true;
    } else if (arg === "--force") {
      opts.force = true;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    }
  }
  return opts;
}

function printHelp() {
  console.log(`create-clipcrypt v1.0.0

Usage:
  npx create-clipcrypt [options]

Options:
  --dir <path>         Target ClipCrypt home directory (default: ~/.clipcrypt)
  --passphrase <text>  Passphrase for initializing vault.ccrypt (or set CLIPCRYPT_PASSPHRASE)
  --force              Overwrite existing config and vault file
  -y, --yes            Skip interactive prompts
  -h, --help           Show this help message
`);
}

function copyPlugins(targetDir) {
  const srcPluginsDir = path.join(REPO_ROOT, "plugins");
  const destPluginsDir = path.join(targetDir, "plugins");
  fs.mkdirSync(destPluginsDir, { recursive: true });

  let copied = 0;
  for (const name of fs.readdirSync(srcPluginsDir)) {
    if (!name.endsWith(".json")) continue;
    fs.copyFileSync(
      path.join(srcPluginsDir, name),
      path.join(destPluginsDir, name)
    );
    copied += 1;
  }
  return { destPluginsDir, copied };
}

function writeDefaultConfig(targetDir, force) {
  const configPath = path.join(targetDir, "config.json");
  if (fs.existsSync(configPath) && !force) {
    return { configPath, created: false };
  }
  const config = {
    version: 1,
    vault_file: path.join(targetDir, "vault.ccrypt"),
    plugins_dir: path.join(targetDir, "plugins"),
    kdf_profile: "standard",
    ephemeral_ttl_secs: 30,
    strip_url_trackers: true,
    blocked_apps: ["1Password", "Bitwarden", "KeePassXC", "vault-zero"],
    hotkey: "CmdOrCtrl+Shift+V",
  };
  fs.writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
  return { configPath, created: true };
}

function findClipcryptBinary() {
  const ext = process.platform === "win32" ? ".exe" : "";
  const candidates = [
    path.join(REPO_ROOT, "target", "release", `clipcrypt${ext}`),
    path.join(REPO_ROOT, "dist", `clipcrypt-windows-amd64${ext}`),
    `clipcrypt${ext}`,
  ];
  for (const candidate of candidates) {
    if (candidate.includes(path.sep)) {
      if (fs.existsSync(candidate)) return candidate;
    } else {
      try {
        execFileSync(candidate, ["version"], { stdio: "ignore" });
        return candidate;
      } catch {
        // Continue probing candidates.
      }
    }
  }
  return null;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  console.log("ClipCrypt initializer (v1.0.0)");
  console.log(`Target directory: ${opts.dir}`);

  fs.mkdirSync(opts.dir, { recursive: true });
  const { destPluginsDir, copied } = copyPlugins(opts.dir);
  const { configPath, created } = writeDefaultConfig(opts.dir, opts.force);

  console.log(
    `[OK] Installed ${copied} plugin manifests and schema to ${destPluginsDir}`
  );
  console.log(
    `[OK] Configuration ${created ? "written" : "preserved"} at ${configPath}`
  );

  let passphrase = opts.passphrase;
  if (!passphrase && !opts.yes && process.stdin.isTTY) {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    try {
      passphrase = (
        await rl.question("Enter passphrase to initialize vault.ccrypt (leave blank to skip): ")
      ).trim();
    } finally {
      rl.close();
    }
  }

  const vaultPath = path.join(opts.dir, "vault.ccrypt");
  const binary = findClipcryptBinary();

  if (passphrase && binary) {
    const args = ["--vault", vaultPath, "--passphrase", passphrase, "init"];
    if (opts.force) args.push("--force");
    execFileSync(binary, args, { stdio: "inherit" });
  } else if (passphrase && !binary) {
    console.log(
      "[INFO] clipcrypt binary not built yet. Build and initialize with:"
    );
    console.log("  cargo build --release -p clipcrypt-core");
    console.log(
      `  ./target/release/clipcrypt --vault "${vaultPath}" init`
    );
  } else {
    console.log(
      `[NEXT] Initialize your encrypted vault when ready: clipcrypt --vault "${vaultPath}" init`
    );
  }
}

main().catch((err) => {
  console.error(`error: ${err.message}`);
  process.exit(1);
});
