<p align="center">
  <img src="assets/banner.svg" alt="ClipCrypt banner" width="100%" />
</p>

# clipcrypt

An encrypted, local-first clipboard history manager and snippet vault built in Rust and Tauri v2.

Most clipboard managers keep everything you copy—API keys, one-time passwords, private keys, database URIs, payment card numbers—sitting in a plaintext SQLite file or synced through a third-party server. I built `clipcrypt` because I wanted fast Spotlight-style clipboard search and reusable snippets without turning my clipboard history into a permanent credential leak.

Everything stays on disk inside a single `.ccrypt` file encrypted with Argon2id + AES-256-GCM (with header metadata bound via AAD). Sensitive clips are masked on sight and wiped automatically after 30 seconds, password managers are blocked from capture by default, and marketing tracking parameters are stripped from copied URLs before they hit your history.

<p align="center">
  <img src="assets/demo-clipboard.svg" alt="ClipCrypt Spotlight picker preview" width="100%" />
</p>

## What It Does

- **Authenticated `.ccrypt` Vault:** Derives a 256-bit key with Argon2id v1.3 (`19 MiB`, `t=2`, `p=1` default OWASP desktop profile) and encrypts the history payload with AES-256-GCM. Magic bytes, schema version, KDF parameters, salt, and nonce are bound into Additional Authenticated Data (AAD), and key buffers are wiped in RAM via volatile zeroing (`zero_bytes`) on drop.
- **Sensitive-Clip Auto-Shield:** Inspects every incoming clip for Luhn-validated payment cards (with IIN verification), PEM private key blocks, API tokens, JWTs, database connection strings with embedded passwords, and high-entropy credentials. Flagged items are masked in history and automatically zero-wiped after 30 seconds.
- **Password Manager App Blocklist:** Ignores clipboard capture originating from `1Password`, `Bitwarden`, `KeePassXC`, and `vault-zero` so copied master secrets never touch the vault.
- **URL Tracking Parameter Hygiene:** Parses copied `http(s)://` URLs and removes `utm_*`, `fbclid`, `gclid`, `dclid`, `msclkid`, `mc_cid`, `mc_eid`, and configurable extras while preserving functional query parameters and URL fragments.
- **SHA-256 Deduplication & Instant Fuzzy Search:** Deduplicates repeated copies by SHA-256 digest, classifies entries automatically (`code`, `url`, `json`, `email`, `text`, `snippet`), and ranks fuzzy + substring matches in under a millisecond.
- **Pure-Rust Core + Tauri v2 Desktop UI:** `crates/clipcrypt-core` has zero C or OpenSSL dependencies and compiles cleanly on Windows (`x86_64-pc-windows-gnu`), macOS, and Linux. The desktop shell (`src-tauri/` + `ui/`) provides a `Cmd/Ctrl+Shift+V` Spotlight picker with light/dark themes, pinned snippets, live TTL indicators, JSON pretty-formatting, and a plugins drawer.

## Architecture

```text
clipcrypt/
├── Cargo.toml                  # Workspace containing crates/clipcrypt-core (excludes src-tauri)
├── crates/clipcrypt-core/      # Pure-Rust crypto, guard, store, clipboard adapter, plugins, CLI
│   └── src/
│       ├── crypto.rs           # Argon2id + AES-256-GCM AAD (.ccrypt) & volatile zero_bytes()
│       ├── guard.rs            # Sensitive-Clip Auto-Shield, Luhn check, URL tracker stripper
│       ├── store.rs            # SHA-256 dedup store, fuzzy search, auto-classifier, atomic save
│       ├── clipboard.rs        # OS clipboard trait (PowerShell, pbpaste/pbcopy, wl-paste/xclip)
│       ├── plugins.rs          # Plugin manifest schema validator & runtime policy loader
│       └── bin/clipcrypt.rs    # Standalone CLI binary
├── plugins/                    # JSON Schema + 5 validated built-in plugins
├── src-tauri/                  # Tauri v2 desktop bridge & global shortcut registration
├── ui/                         # React 19 + TypeScript + Vite Spotlight interface
├── bin/create-clipcrypt.mjs    # 1-click initializer (npx create-clipcrypt)
└── scripts/validate-plugins.mjs
```

## Quick Start

### 1. Build the Pure-Rust CLI

```bash
cargo build --release -p clipcrypt-core
```

### 2. Initialize a Local Vault

Use the 1-click initializer to scaffold `~/.clipcrypt` with default configuration and validated plugins:

```bash
node bin/create-clipcrypt.mjs --yes
```

Or initialize directly with the CLI:

```bash
export CLIPCRYPT_PASSPHRASE="choose-a-strong-passphrase"
clipcrypt init
```

### 3. Daily CLI Commands

```bash
# Push normal text, code, or a dirty URL (utm_* and fbclid stripped automatically)
clipcrypt push "https://docs.rs/aes-gcm/latest/aes_gcm/?utm_source=feed&fbclid=123#usage"

# Push from a blocked password manager (ignored cleanly, never persisted)
clipcrypt push "master-credential" --app Bitwarden

# Instant fuzzy search across decrypted history and pinned snippets
clipcrypt search "aesgcm" --tag url

# Pin a reusable snippet by ID or unique prefix
clipcrypt pin <entry-id-prefix> --title "AES-GCM Docs"

# List active entries (ephemeral sensitive items remain masked unless --reveal is passed)
clipcrypt list

# Sweep and zero-wipe expired sensitive entries
clipcrypt purge-expired

# Watch the system clipboard continuously (or run a single tick with --once)
clipcrypt watch --interval-ms 500 --plugins-dir plugins

# Validate plugin manifests against the schema
clipcrypt validate-plugins --dir plugins
```

## Vault Envelope Specification (`.ccrypt`)

Every vault file begins with an 8-byte ASCII magic header (`CCRYPT01\n`) followed by a JSON envelope:

```json
{
  "version": 1,
  "kdf": { "m_cost": 19456, "t_cost": 2, "p_cost": 1 },
  "salt_b64": "<16-byte random OS salt>",
  "nonce_b64": "<12-byte random OS nonce>",
  "ciphertext_b64": "<AES-256-GCM ciphertext + 16-byte tag>"
}
```

Before encryption and decryption, `clipcrypt-core` builds canonical Additional Authenticated Data:

```text
AAD = "CCRYPT01" || version_be32 || m_cost_be32 || t_cost_be32 || p_cost_be32 || salt[16] || nonce[12]
```

Tampering with any header parameter, salt, nonce, or ciphertext byte fails AEAD authentication immediately. Saves write to a temporary file in the same directory, flush with `sync_all()`, and atomically rename into place.

## Bundled Plugins

All five manifests under `plugins/` conform to `plugins/schema.json` and are validated by both the Rust CLI and `scripts/validate-plugins.mjs`:

| Plugin ID | Category | Purpose |
| --- | --- | --- |
| `password-ttl-30s` | `security` | Marks detected secrets ephemeral with automatic 30s TTL wipe |
| `sensitive-app-blocklist` | `security` | Blocks capture from `1Password`, `Bitwarden`, `KeePassXC`, and `vault-zero` |
| `url-tracker-stripper` | `privacy` | Strips `utm_*`, `fbclid`, `gclid`, and marketing query params |
| `json-pretty-formatter` | `formatter` | Pretty-prints minified JSON clips with 2-space indentation |
| `code-snippet-templates` | `snippets` | Starter shell/Git/Cargo snippets for quick pinning |

## Running the Desktop UI

```bash
npm --prefix ui install
npm --prefix ui run dev
```

For the full Tauri v2 desktop window:

```bash
cargo tauri dev
```

## Verification & Tests

```bash
# Pure-Rust core tests & zero-warning Clippy check
cargo test -p clipcrypt-core -- --nocapture
cargo clippy -p clipcrypt-core --all-targets -- -D warnings

# Plugin manifest schema check (5/5 PASS)
node scripts/validate-plugins.mjs

# React 19 + TypeScript UI checks
npm --prefix ui run typecheck
npm --prefix ui run test
npm --prefix ui run build
```

## License

MIT — see [LICENSE](LICENSE).
