use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde_json::json;

use clipcrypt_core::clipboard::{ClipboardWatcher, SystemClipboard};
use clipcrypt_core::crypto::KdfParams;
use clipcrypt_core::error::ClipCryptError;
use clipcrypt_core::guard::GuardConfig;
use clipcrypt_core::plugins::{apply_plugins_to_guard, load_and_validate_dir};
use clipcrypt_core::store::{utc_now, ClipEntry, ClipTag, ClipboardStore, PushOptions, PushOutcome};
use clipcrypt_core::VERSION;

#[derive(Debug, Parser)]
#[command(
    name = "clipcrypt",
    version = VERSION,
    about = "Encrypted local clipboard manager and secret-safe snippet vault"
)]
struct Cli {
    /// Path to encrypted .ccrypt vault file (defaults to ~/.clipcrypt/vault.ccrypt).
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    /// Vault passphrase (can also be supplied via CLIPCRYPT_PASSPHRASE).
    #[arg(long, global = true)]
    passphrase: Option<String>,

    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new Argon2id + AES-256-GCM encrypted vault file.
    Init {
        /// Overwrite an existing vault file.
        #[arg(long)]
        force: bool,
        /// Use fast Argon2id parameters intended for CI and test scripts.
        #[arg(long)]
        fast_kdf: bool,
    },
    /// Push a clipboard entry through Sensitive-Clip Auto-Shield into the vault.
    Push {
        /// Text content to store (omit if using --stdin).
        text: Option<String>,
        /// Read clipboard text from standard input.
        #[arg(long)]
        stdin: bool,
        /// Optional source application name (checked against blocked password managers).
        #[arg(long)]
        app: Option<String>,
        /// Pin the stored entry as a reusable snippet.
        #[arg(long)]
        pin: bool,
        /// Optional snippet title when pinning or organizing entries.
        #[arg(long)]
        title: Option<String>,
        /// Disable automatic URL tracking parameter stripping for this push.
        #[arg(long)]
        no_strip_trackers: bool,
        /// Optional plugins directory to merge security/privacy rules.
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
    },
    /// Instant fuzzy + substring search across clipboard history and snippets.
    Search {
        /// Fuzzy or substring search query.
        query: String,
        /// Filter by classification tag (code, url, json, email, text, snippet).
        #[arg(long)]
        tag: Option<ClipTag>,
        /// Search pinned snippets only.
        #[arg(long)]
        pinned: bool,
        /// Maximum number of results to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Reveal full content of ephemeral masked entries.
        #[arg(long)]
        reveal: bool,
    },
    /// Pin or unpin an entry as a persistent snippet by ID or unique prefix.
    Pin {
        /// Entry ID or unique prefix.
        id: String,
        /// Remove pin status instead of pinning.
        #[arg(long)]
        unpin: bool,
        /// Assign or update the snippet title.
        #[arg(long)]
        title: Option<String>,
    },
    /// List stored clipboard entries ordered by pinned first, then recency.
    List {
        /// Filter by tag (code, url, json, email, text, snippet).
        #[arg(long)]
        tag: Option<ClipTag>,
        /// Show pinned snippets only.
        #[arg(long)]
        pinned: bool,
        /// Maximum number of entries to display.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Reveal full content of ephemeral masked entries.
        #[arg(long)]
        reveal: bool,
    },
    /// Sweep and zero-wipe expired ephemeral sensitive entries from the vault.
    PurgeExpired,
    /// Watch the OS clipboard, shield sensitive items, and persist encrypted updates.
    Watch {
        /// Poll interval in milliseconds.
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        /// Execute a single clipboard poll tick and exit.
        #[arg(long)]
        once: bool,
        /// Optional maximum number of poll ticks before exiting cleanly.
        #[arg(long)]
        max_ticks: Option<u64>,
        /// Optional source application label for watcher capture.
        #[arg(long)]
        source_app: Option<String>,
        /// Optional plugins directory to merge security/privacy policies.
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
    },
    /// Validate all JSON plugin manifests in a directory against the ClipCrypt schema.
    ValidatePlugins {
        /// Path to the plugins directory.
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    /// Print ClipCrypt version and cryptographic profile information.
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), ClipCryptError> {
    match cli.command {
        Commands::Version => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": "clipcrypt",
                        "version": VERSION,
                        "cipher": "AES-256-GCM-AAD",
                        "kdf": "Argon2id-v1.3"
                    }))?
                );
            } else {
                println!("clipcrypt {VERSION} (argon2id + aes-256-gcm aad)");
            }
            Ok(())
        }
        Commands::ValidatePlugins { dir } => cmd_validate_plugins(&dir, cli.json),
        Commands::Init { force, fast_kdf } => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            cmd_init(&vault_path, &passphrase, force, fast_kdf, cli.json)
        }
        Commands::Push {
            text,
            stdin,
            app,
            pin,
            title,
            no_strip_trackers,
            plugins_dir,
        } => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            let content = resolve_push_text(text, stdin)?;
            let guard = load_guard_config(plugins_dir.as_deref())?;
            let mut store = ClipboardStore::load_encrypted(&vault_path, &passphrase)?;
            let outcome = store.push(
                &content,
                PushOptions {
                    source_app: app,
                    pin,
                    snippet_title: title,
                    strip_trackers: Some(!no_strip_trackers),
                    now: utc_now(),
                },
                &guard,
            )?;

            match &outcome {
                PushOutcome::Stored {
                    entry,
                    deduplicated,
                } => {
                    store.save_encrypted(&vault_path, &passphrase, KdfParams::standard())?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "status": "stored",
                                "deduplicated": deduplicated,
                                "entry": redact_entry_for_json(entry, false)
                            }))?
                        );
                    } else {
                        let status = if *deduplicated { "updated" } else { "stored" };
                        let tags = format_tags(entry);
                        let shield = if entry.ephemeral { " [ephemeral 30s]" } else { "" };
                        let stripped = if entry.tracker_stripped {
                            " [trackers stripped]"
                        } else {
                            ""
                        };
                        println!(
                            "{status} {} [{tags}]{shield}{stripped} {}",
                            entry.id, entry.preview
                        );
                    }
                    Ok(())
                }
                PushOutcome::Blocked { app_name } => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "status": "blocked",
                                "app_name": app_name
                            }))?
                        );
                    } else {
                        println!("blocked clipboard capture from protected app: {app_name}");
                    }
                    Ok(())
                }
            }
        }
        Commands::Search {
            query,
            tag,
            pinned,
            limit,
            reveal,
        } => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            let store = ClipboardStore::load_encrypted(&vault_path, &passphrase)?;
            let now = utc_now();
            let hits = store.search(&query, tag, pinned, limit, now);

            if cli.json {
                let items: Vec<_> = hits
                    .iter()
                    .map(|h| {
                        json!({
                            "score": h.score,
                            "entry": redact_entry_for_json(&h.entry, reveal)
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if hits.is_empty() {
                println!("no matching clips found");
            } else {
                for hit in hits {
                    print_entry_line(&hit.entry, Some(hit.score), reveal, now);
                }
            }
            Ok(())
        }
        Commands::Pin { id, unpin, title } => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            let mut store = ClipboardStore::load_encrypted(&vault_path, &passphrase)?;
            let updated = store.set_pin(&id, !unpin, title)?;
            store.save_encrypted(&vault_path, &passphrase, KdfParams::standard())?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&redact_entry_for_json(&updated, false))?
                );
            } else {
                let action = if updated.pinned { "pinned" } else { "unpinned" };
                let label = updated
                    .snippet_title
                    .as_deref()
                    .unwrap_or(&updated.preview);
                println!("{action} {} — {label}", updated.id);
            }
            Ok(())
        }
        Commands::List {
            tag,
            pinned,
            limit,
            reveal,
        } => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            let store = ClipboardStore::load_encrypted(&vault_path, &passphrase)?;
            let now = utc_now();
            let entries = store.list(tag, pinned, limit, now);

            if cli.json {
                let items: Vec<_> = entries
                    .iter()
                    .map(|e| redact_entry_for_json(e, reveal))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if entries.is_empty() {
                println!("vault is empty");
            } else {
                for entry in entries {
                    print_entry_line(&entry, None, reveal, now);
                }
            }
            Ok(())
        }
        Commands::PurgeExpired => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            let mut store = ClipboardStore::load_encrypted(&vault_path, &passphrase)?;
            let purged = store.purge_expired(utc_now());
            store.save_encrypted(&vault_path, &passphrase, KdfParams::standard())?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "purged": purged,
                        "remaining": store.entries.len()
                    }))?
                );
            } else {
                println!(
                    "purged {purged} expired entries ({} remaining)",
                    store.entries.len()
                );
            }
            Ok(())
        }
        Commands::Watch {
            interval_ms,
            once,
            max_ticks,
            source_app,
            plugins_dir,
        } => {
            let vault_path = resolve_vault_path(cli.vault)?;
            let passphrase = resolve_passphrase(cli.passphrase)?;
            let guard = load_guard_config(plugins_dir.as_deref())?;
            let mut store = ClipboardStore::load_encrypted(&vault_path, &passphrase)?;
            let mut watcher = ClipboardWatcher::new(SystemClipboard);

            let limit = if once { Some(1) } else { max_ticks };
            let mut ticks = 0u64;

            loop {
                let report =
                    watcher.poll_once(&mut store, &guard, source_app.clone(), utc_now())?;
                let dirty = report.purged_expired > 0
                    || matches!(report.captured, Some(PushOutcome::Stored { .. }));

                if dirty {
                    store.save_encrypted(&vault_path, &passphrase, KdfParams::standard())?;
                }

                if cli.json {
                    println!("{}", serde_json::to_string(&report)?);
                } else if let Some(outcome) = report.captured {
                    match outcome {
                        PushOutcome::Stored { entry, .. } => {
                            println!("captured {} {}", entry.id, entry.preview);
                        }
                        PushOutcome::Blocked { app_name } => {
                            println!("blocked capture from {app_name}");
                        }
                    }
                } else if report.purged_expired > 0 {
                    println!("swept {} expired entries", report.purged_expired);
                }

                ticks += 1;
                if limit.is_some_and(|max| ticks >= max) {
                    break;
                }
                thread::sleep(Duration::from_millis(interval_ms.max(100)));
            }
            Ok(())
        }
    }
}

fn cmd_init(
    vault_path: &Path,
    passphrase: &str,
    force: bool,
    fast_kdf: bool,
    as_json: bool,
) -> Result<(), ClipCryptError> {
    if vault_path.exists() && !force {
        return Err(ClipCryptError::InvalidVault(format!(
            "vault already exists at {} (pass --force to overwrite)",
            vault_path.display()
        )));
    }

    let store = ClipboardStore::default();
    let kdf = if fast_kdf {
        KdfParams::fast_for_test()
    } else {
        KdfParams::standard()
    };
    store.save_encrypted(vault_path, passphrase, kdf)?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "initialized",
                "vault": vault_path.display().to_string(),
                "cipher": "AES-256-GCM-AAD",
                "kdf": kdf
            }))?
        );
    } else {
        println!("initialized encrypted vault at {}", vault_path.display());
    }
    Ok(())
}

fn cmd_validate_plugins(dir: &Path, as_json: bool) -> Result<(), ClipCryptError> {
    let reports = load_and_validate_dir(dir)?;
    if reports.is_empty() {
        return Err(ClipCryptError::PluginValidation(format!(
            "no plugin manifests found in {}",
            dir.display()
        )));
    }

    let valid_count = reports.iter().filter(|r| r.valid).count();
    let total = reports.len();

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "directory": dir.display().to_string(),
                "valid": valid_count,
                "total": total,
                "plugins": reports
            }))?
        );
    } else {
        for report in &reports {
            let status = if report.valid { "PASS" } else { "FAIL" };
            let id = report.id.as_deref().unwrap_or("unknown");
            println!("[{status}] {} ({id})", report.file);
            for err in &report.errors {
                println!("  - {err}");
            }
        }
        println!("validated {valid_count}/{total} plugin manifests");
    }

    if valid_count != total {
        return Err(ClipCryptError::PluginValidation(format!(
            "{} of {total} plugin manifests failed validation",
            total - valid_count
        )));
    }
    Ok(())
}

fn resolve_vault_path(arg: Option<PathBuf>) -> Result<PathBuf, ClipCryptError> {
    if let Some(path) = arg {
        return Ok(path);
    }
    if let Ok(env_path) = std::env::var("CLIPCRYPT_VAULT") {
        if !env_path.trim().is_empty() {
            return Ok(PathBuf::from(env_path));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| {
            ClipCryptError::InvalidVault(
                "could not resolve home directory; pass --vault <path>".to_string(),
            )
        })?;
    Ok(PathBuf::from(home).join(".clipcrypt").join("vault.ccrypt"))
}

fn resolve_passphrase(arg: Option<String>) -> Result<String, ClipCryptError> {
    if let Some(pass) = arg {
        if !pass.is_empty() {
            return Ok(pass);
        }
    }
    if let Ok(pass) = std::env::var("CLIPCRYPT_PASSPHRASE") {
        if !pass.is_empty() {
            return Ok(pass);
        }
    }
    Err(ClipCryptError::Crypto(
        "passphrase required: pass --passphrase or set CLIPCRYPT_PASSPHRASE".to_string(),
    ))
}

fn resolve_push_text(text: Option<String>, use_stdin: bool) -> Result<String, ClipCryptError> {
    if use_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        return Ok(buf);
    }
    text.ok_or_else(|| {
        ClipCryptError::InvalidVault("provide clipboard text argument or pass --stdin".to_string())
    })
}

fn load_guard_config(plugins_dir: Option<&Path>) -> Result<GuardConfig, ClipCryptError> {
    let mut guard = GuardConfig::default();
    if let Some(dir) = plugins_dir {
        let reports = load_and_validate_dir(dir)?;
        let valid_manifests: Vec<_> = reports
            .into_iter()
            .filter(|r| r.valid)
            .filter_map(|r| r.manifest)
            .collect();
        apply_plugins_to_guard(&valid_manifests, &mut guard);
    }
    Ok(guard)
}

fn format_tags(entry: &ClipEntry) -> String {
    entry
        .tags
        .iter()
        .map(|t| t.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn redact_entry_for_json(entry: &ClipEntry, reveal: bool) -> serde_json::Value {
    let content_val = if entry.ephemeral && !reveal {
        entry.preview.clone()
    } else {
        entry.content.clone()
    };

    json!({
        "id": entry.id,
        "content": content_val,
        "preview": entry.preview,
        "tags": entry.tags,
        "source_app": entry.source_app,
        "created_at": entry.created_at,
        "updated_at": entry.updated_at,
        "copy_count": entry.copy_count,
        "pinned": entry.pinned,
        "snippet_title": entry.snippet_title,
        "ephemeral": entry.ephemeral,
        "expires_at": entry.expires_at,
        "sensitive_reasons": entry.sensitive_reasons,
        "tracker_stripped": entry.tracker_stripped
    })
}

fn print_entry_line(
    entry: &ClipEntry,
    score: Option<i64>,
    reveal: bool,
    now: chrono::DateTime<chrono::Utc>,
) {
    let pin_mark = if entry.pinned { "PIN" } else { "   " };
    let tags = format_tags(entry);
    let ttl_part = entry
        .remaining_ttl_secs(now)
        .map(|s| format!(" ttl:{s}s"))
        .unwrap_or_default();
    let score_part = score.map(|s| format!(" score:{s}")).unwrap_or_default();
    let display = if entry.ephemeral && reveal {
        &entry.content
    } else if let Some(title) = &entry.snippet_title {
        title
    } else {
        &entry.preview
    };
    println!(
        "{pin_mark} {} [{tags}]{ttl_part}{score_part} {display}",
        entry.id
    );
}
