use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{Manager, State};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut};

use clipcrypt_core::clipboard::{ClipboardBackend, SystemClipboard};
use clipcrypt_core::crypto::{zero_bytes, KdfParams};
use clipcrypt_core::guard::{strip_tracking_params, GuardConfig};
use clipcrypt_core::plugins::{
    apply_plugins_to_guard, format_json_pretty, load_and_validate_dir, PluginManifest,
};
use clipcrypt_core::store::{utc_now, ClipEntry, ClipTag, ClipboardStore, PushOptions, PushOutcome, SearchHit};

/// Managed in-memory vault session state for the desktop shell.
pub struct VaultSession {
    vault_path: PathBuf,
    passphrase: Option<String>,
    store: Option<ClipboardStore>,
    plugins: Vec<PluginManifest>,
    guard: GuardConfig,
}

impl VaultSession {
    fn new(vault_path: PathBuf, plugins_dir: PathBuf) -> Self {
        let plugins = load_and_validate_dir(&plugins_dir)
            .map(|reports| {
                reports
                    .into_iter()
                    .filter(|r| r.valid)
                    .filter_map(|r| r.manifest)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let mut guard = GuardConfig::default();
        apply_plugins_to_guard(&plugins, &mut guard);

        Self {
            vault_path,
            passphrase: None,
            store: None,
            plugins,
            guard,
        }
    }

    fn persist(&self) -> Result<(), String> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| "vault is locked".to_string())?;
        let pass = self
            .passphrase
            .as_deref()
            .ok_or_else(|| "vault is locked".to_string())?;
        store
            .save_encrypted(&self.vault_path, pass, KdfParams::standard())
            .map_err(|e| e.to_string())
    }

    fn lock(&mut self) {
        if let Some(mut store) = self.store.take() {
            for entry in &mut store.entries {
                entry.wipe_content();
            }
        }
        if let Some(mut pass) = self.passphrase.take() {
            // SAFETY: overwriting UTF-8 bytes with zeroes keeps valid UTF-8 prior to clearing.
            unsafe {
                zero_bytes(pass.as_bytes_mut());
            }
            pass.clear();
        }
    }
}

pub struct AppState(pub Mutex<VaultSession>);

#[derive(Debug, Serialize)]
pub struct VaultStatus {
    pub unlocked: bool,
    pub vault_path: String,
    pub entry_count: usize,
    pub pinned_count: usize,
    pub ephemeral_count: usize,
}

#[derive(Debug, Deserialize)]
pub struct PushClipRequest {
    pub content: String,
    pub source_app: Option<String>,
    pub pin: Option<bool>,
    pub snippet_title: Option<String>,
}

#[tauri::command]
fn get_vault_status(state: State<'_, AppState>) -> Result<VaultStatus, String> {
    let session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let (entry_count, pinned_count, ephemeral_count) = match &session.store {
        Some(store) => (
            store.entries.len(),
            store.entries.iter().filter(|e| e.pinned).count(),
            store.entries.iter().filter(|e| e.ephemeral).count(),
        ),
        None => (0, 0, 0),
    };
    Ok(VaultStatus {
        unlocked: session.store.is_some(),
        vault_path: session.vault_path.display().to_string(),
        entry_count,
        pinned_count,
        ephemeral_count,
    })
}

#[tauri::command]
fn unlock_vault(passphrase: String, state: State<'_, AppState>) -> Result<VaultStatus, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let store = if session.vault_path.exists() {
        ClipboardStore::load_encrypted(&session.vault_path, &passphrase)
            .map_err(|e| e.to_string())?
    } else {
        let fresh = ClipboardStore::default();
        fresh
            .save_encrypted(&session.vault_path, &passphrase, KdfParams::standard())
            .map_err(|e| e.to_string())?;
        fresh
    };

    let status = VaultStatus {
        unlocked: true,
        vault_path: session.vault_path.display().to_string(),
        entry_count: store.entries.len(),
        pinned_count: store.entries.iter().filter(|e| e.pinned).count(),
        ephemeral_count: store.entries.iter().filter(|e| e.ephemeral).count(),
    };
    session.store = Some(store);
    session.passphrase = Some(passphrase);
    Ok(status)
}

#[tauri::command]
fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    session.lock();
    Ok(())
}

#[tauri::command]
fn search_clips(
    query: String,
    tag: Option<ClipTag>,
    pinned_only: bool,
    limit: Option<usize>,
    state: State<'_, AppState>,
) -> Result<Vec<SearchHit>, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let store = session
        .store
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let now = utc_now();
    let purged = store.purge_expired(now);
    let hits = store.search(&query, tag, pinned_only, limit.unwrap_or(50), now);
    if purged > 0 {
        session.persist()?;
    }
    Ok(hits)
}

#[tauri::command]
fn push_clip(request: PushClipRequest, state: State<'_, AppState>) -> Result<PushOutcome, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let guard = session.guard.clone();
    let store = session
        .store
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let outcome = store
        .push(
            &request.content,
            PushOptions {
                source_app: request.source_app,
                pin: request.pin.unwrap_or(false),
                snippet_title: request.snippet_title,
                strip_trackers: None,
                now: utc_now(),
            },
            &guard,
        )
        .map_err(|e| e.to_string())?;

    if matches!(outcome, PushOutcome::Stored { .. }) {
        session.persist()?;
    }
    Ok(outcome)
}

#[tauri::command]
fn toggle_pin(
    id: String,
    pinned: bool,
    title: Option<String>,
    state: State<'_, AppState>,
) -> Result<ClipEntry, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let store = session
        .store
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let updated = store
        .set_pin(&id, pinned, title)
        .map_err(|e| e.to_string())?;
    session.persist()?;
    Ok(updated)
}

#[tauri::command]
fn delete_clip(id: String, state: State<'_, AppState>) -> Result<String, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let store = session
        .store
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let deleted = store.delete(&id).map_err(|e| e.to_string())?;
    session.persist()?;
    Ok(deleted)
}

#[tauri::command]
fn purge_expired(state: State<'_, AppState>) -> Result<usize, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let store = session
        .store
        .as_mut()
        .ok_or_else(|| "vault is locked".to_string())?;
    let count = store.purge_expired(utc_now());
    if count > 0 {
        session.persist()?;
    }
    Ok(count)
}

#[tauri::command]
fn copy_clip_to_clipboard(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    let store = session
        .store
        .as_ref()
        .ok_or_else(|| "vault is locked".to_string())?;
    let entry = store.get(&id).map_err(|e| e.to_string())?;
    SystemClipboard
        .write_text(&entry.content)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_plugins(state: State<'_, AppState>) -> Result<Vec<PluginManifest>, String> {
    let session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    Ok(session.plugins.clone())
}

#[tauri::command]
fn toggle_plugin(id: String, enabled: bool, state: State<'_, AppState>) -> Result<Vec<PluginManifest>, String> {
    let mut session = state.0.lock().map_err(|_| "state lock poisoned".to_string())?;
    for plugin in &mut session.plugins {
        if plugin.id == id {
            plugin.enabled = enabled;
        }
    }
    let mut next_guard = GuardConfig::default();
    apply_plugins_to_guard(&session.plugins, &mut next_guard);
    session.guard = next_guard;
    Ok(session.plugins.clone())
}

#[tauri::command]
fn format_json_clip(content: String, indent_spaces: Option<usize>) -> Result<String, String> {
    format_json_pretty(&content, indent_spaces.unwrap_or(2)).map_err(|e| e.to_string())
}

#[tauri::command]
fn strip_url_clip(url: String) -> Option<String> {
    strip_tracking_params(&url, &[])
}

fn default_vault_path() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".clipcrypt").join("vault.ccrypt")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vault_path = default_vault_path();
    let plugins_dir = PathBuf::from("plugins");
    let session = VaultSession::new(vault_path, plugins_dir);

    tauri::Builder::default()
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .manage(AppState(Mutex::new(session)))
        .setup(|app| {
            // Register Cmd/Ctrl+Shift+V Spotlight picker shortcut.
            let shortcut = Shortcut::new(Some(Modifiers::SUPER | Modifiers::SHIFT), Code::KeyV);
            let handle = app.handle().clone();
            let _ = app
                .global_shortcut()
                .on_shortcut(shortcut, move |_app, _shortcut, _event| {
                    if let Some(win) = handle.get_webview_window("main") {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_vault_status,
            unlock_vault,
            lock_vault,
            search_clips,
            push_clip,
            toggle_pin,
            delete_clip,
            purge_expired,
            copy_clip_to_clipboard,
            list_plugins,
            toggle_plugin,
            format_json_clip,
            strip_url_clip,
        ])
        .run(tauri::generate_context!())
        .expect("error running ClipCrypt desktop shell");
}
