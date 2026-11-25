# Contributing to ClipCrypt

Thanks for taking the time to improve ClipCrypt. The codebase is intentionally split into small, self-contained pieces so contributors can run tests locally without heavy system SDKs or external services.

## Repository Layout

- `crates/clipcrypt-core` — Pure-Rust cryptographic vault (`Argon2id` + `AES-256-GCM` AAD), Sensitive-Clip Auto-Shield, SHA-256 deduplicated store, fuzzy search, cross-platform clipboard adapter, plugin engine, and CLI binary.
- `plugins/` — Formal JSON Schema (`schema.json`) and bundled declarative plugins.
- `src-tauri/` — Tauri v2 desktop bridge exposing `clipcrypt-core` commands and global `Cmd/Ctrl+Shift+V` shortcut registration.
- `ui/` — React 19 + TypeScript + Vite Spotlight clipboard picker.
- `bin/` & `scripts/` — 1-click initializer (`create-clipcrypt`) and plugin manifest validator.

## Local Development Checks

Before opening a pull request, run the full local check matrix:

```bash
# 1. Rust unit tests and strict Clippy lints
cargo test -p clipcrypt-core -- --nocapture
cargo clippy -p clipcrypt-core --all-targets -- -D warnings

# 2. Plugin manifest validation (both Node and Rust validators)
node scripts/validate-plugins.mjs
cargo run -p clipcrypt-core -- validate-plugins --dir plugins

# 3. Frontend typecheck, Vitest suite, and production bundle
npm --prefix ui install
npm --prefix ui run typecheck
npm --prefix ui run test
npm --prefix ui run build
```

## Security Guidelines

- Do not add C bindings or OpenSSL dependencies to `clipcrypt-core`. Keeping the core 100% pure Rust ensures deterministic cross-compilation across Windows, macOS, and Linux.
- Never commit real credentials, private keys, or live tokens in unit tests. Construct synthetic test fixtures dynamically at runtime when testing secret detectors.
- Any modification to `.ccrypt` header fields must remain bound into AES-256-GCM Additional Authenticated Data (AAD).

## Authoring a Plugin

1. Create a new kebab-case manifest under `plugins/<plugin-id>.json` matching `plugins/schema.json`.
2. Declare explicit `hooks` and minimal `permissions`.
3. Validate with both `node scripts/validate-plugins.mjs` and `clipcrypt validate-plugins --dir plugins`.
