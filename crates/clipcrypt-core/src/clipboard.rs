use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::ClipCryptError;
use crate::guard::GuardConfig;
use crate::store::{ClipboardStore, PushOptions, PushOutcome};

/// Platform-agnostic OS clipboard read/write abstraction.
pub trait ClipboardBackend: Send + Sync {
    /// Reads the current plaintext contents from the clipboard.
    fn read_text(&self) -> Result<String, ClipCryptError>;

    /// Writes `text` to the clipboard.
    fn write_text(&self, text: &str) -> Result<(), ClipCryptError>;
}

/// Cross-platform OS clipboard adapter using native shell utilities
/// (`powershell.exe` on Windows, `pbpaste`/`pbcopy` on macOS, `wl-paste`/`xclip` on Linux).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClipboard;

impl ClipboardBackend for SystemClipboard {
    fn read_text(&self) -> Result<String, ClipCryptError> {
        read_system_clipboard()
    }

    fn write_text(&self, text: &str) -> Result<(), ClipCryptError> {
        write_system_clipboard(text)
    }
}

#[cfg(target_os = "windows")]
fn read_system_clipboard() -> Result<String, ClipCryptError> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-Clipboard -Raw",
        ])
        .output()
        .map_err(|err| ClipCryptError::Clipboard(format!("failed to invoke powershell.exe: {err}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClipCryptError::Clipboard(format!(
            "Get-Clipboard failed: {}",
            stderr.trim()
        )));
    }

    let text = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    Ok(text)
}

#[cfg(target_os = "windows")]
fn write_system_clipboard(text: &str) -> Result<(), ClipCryptError> {
    let mut child = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$val = [Console]::In.ReadToEnd(); Set-Clipboard -Value $val",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| ClipCryptError::Clipboard(format!("failed to invoke powershell.exe: {err}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(text.as_bytes()).map_err(|err| {
            ClipCryptError::Clipboard(format!("failed piping text to Set-Clipboard: {err}"))
        })?;
    }

    let output = child.wait_with_output().map_err(|err| {
        ClipCryptError::Clipboard(format!("failed awaiting Set-Clipboard: {err}"))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClipCryptError::Clipboard(format!(
            "Set-Clipboard failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_system_clipboard() -> Result<String, ClipCryptError> {
    let output = Command::new("pbpaste")
        .output()
        .map_err(|err| ClipCryptError::Clipboard(format!("failed to invoke pbpaste: {err}")))?;
    if !output.status.success() {
        return Err(ClipCryptError::Clipboard("pbpaste exited non-zero".to_string()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(target_os = "macos")]
fn write_system_clipboard(text: &str) -> Result<(), ClipCryptError> {
    pipe_to_command("pbcopy", &[], text)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_system_clipboard() -> Result<String, ClipCryptError> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        if let Ok(output) = Command::new("wl-paste").arg("--no-newline").output() {
            if output.status.success() {
                return Ok(String::from_utf8_lossy(&output.stdout).to_string());
            }
        }
    }

    let output = Command::new("xclip")
        .args(["-selection", "clipboard", "-o"])
        .output()
        .map_err(|err| {
            ClipCryptError::Clipboard(format!("failed to invoke wl-paste/xclip: {err}"))
        })?;
    if !output.status.success() {
        return Err(ClipCryptError::Clipboard("xclip exited non-zero".to_string()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn write_system_clipboard(text: &str) -> Result<(), ClipCryptError> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && pipe_to_command("wl-copy", &[], text).is_ok()
    {
        return Ok(());
    }
    pipe_to_command("xclip", &["-selection", "clipboard", "-i"], text)
}

#[cfg(unix)]
fn pipe_to_command(program: &str, args: &[&str], text: &str) -> Result<(), ClipCryptError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| ClipCryptError::Clipboard(format!("failed to invoke {program}: {err}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(text.as_bytes()).map_err(|err| {
            ClipCryptError::Clipboard(format!("failed writing stdin to {program}: {err}"))
        })?;
    }

    let output = child.wait_with_output().map_err(|err| {
        ClipCryptError::Clipboard(format!("failed awaiting {program}: {err}"))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClipCryptError::Clipboard(format!(
            "{program} failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

/// Deterministic in-memory clipboard backend for automated tests and embedded previews.
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    buffer: Mutex<String>,
}

impl MemoryClipboard {
    pub fn new(initial: impl Into<String>) -> Self {
        Self {
            buffer: Mutex::new(initial.into()),
        }
    }
}

impl ClipboardBackend for MemoryClipboard {
    fn read_text(&self) -> Result<String, ClipCryptError> {
        let guard = self
            .buffer
            .lock()
            .map_err(|_| ClipCryptError::Clipboard("memory clipboard lock poisoned".to_string()))?;
        Ok(guard.clone())
    }

    fn write_text(&self, text: &str) -> Result<(), ClipCryptError> {
        let mut guard = self
            .buffer
            .lock()
            .map_err(|_| ClipCryptError::Clipboard("memory clipboard lock poisoned".to_string()))?;
        guard.clear();
        guard.push_str(text);
        Ok(())
    }
}

/// Outcome of a single clipboard polling tick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollTickReport {
    pub purged_expired: usize,
    pub captured: Option<PushOutcome>,
    pub unchanged: bool,
}

/// Change-detecting watcher bridging any [`ClipboardBackend`] into a [`ClipboardStore`].
pub struct ClipboardWatcher<B: ClipboardBackend> {
    backend: B,
    last_seen_hash: Option<String>,
}

impl<B: ClipboardBackend> ClipboardWatcher<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            last_seen_hash: None,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Reads the clipboard once, purges expired entries, and captures new content when changed.
    pub fn poll_once(
        &mut self,
        store: &mut ClipboardStore,
        guard: &GuardConfig,
        source_app: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<PollTickReport, ClipCryptError> {
        let purged_expired = store.purge_expired(now);
        let text = self.backend.read_text()?;
        if text.trim().is_empty() {
            return Ok(PollTickReport {
                purged_expired,
                captured: None,
                unchanged: true,
            });
        }

        let current_hash = ClipboardStore::hash_content(&text);
        if self.last_seen_hash.as_deref() == Some(current_hash.as_str()) {
            return Ok(PollTickReport {
                purged_expired,
                captured: None,
                unchanged: true,
            });
        }

        self.last_seen_hash = Some(current_hash);
        let outcome = store.push(
            &text,
            PushOptions {
                source_app,
                now,
                ..PushOptions::default()
            },
            guard,
        )?;

        Ok(PollTickReport {
            purged_expired,
            captured: Some(outcome),
            unchanged: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::store::utc_now;

    #[test]
    fn memory_clipboard_and_watcher_capture_dedupe_and_purge() {
        let clip = MemoryClipboard::new("https://example.org/item?utm_source=x&id=7");
        let mut watcher = ClipboardWatcher::new(clip);
        let mut store = ClipboardStore::default();
        let guard = GuardConfig::default();
        let t0 = utc_now();

        let first = watcher
            .poll_once(&mut store, &guard, Some("Firefox".to_string()), t0)
            .expect("poll 1");
        assert!(!first.unchanged);
        assert!(matches!(first.captured, Some(PushOutcome::Stored { .. })));
        assert_eq!(store.entries[0].content, "https://example.org/item?id=7");

        // Second poll with identical clipboard text reports unchanged.
        let second = watcher
            .poll_once(&mut store, &guard, Some("Firefox".to_string()), t0)
            .expect("poll 2");
        assert!(second.unchanged);
        assert!(second.captured.is_none());

        // Write a sensitive Luhn card, verify capture and later TTL sweep.
        let card = ["4111", "1111", "1111", "1111"].join("-");
        watcher.backend().write_text(&card).expect("write");
        let third = watcher
            .poll_once(&mut store, &guard, None, t0 + Duration::seconds(1))
            .expect("poll 3");
        assert!(!third.unchanged);
        assert_eq!(store.entries.len(), 2);

        let fourth = watcher
            .poll_once(&mut store, &guard, None, t0 + Duration::seconds(40))
            .expect("poll 4");
        assert_eq!(fourth.purged_expired, 1);
        assert_eq!(store.entries.len(), 1);
    }
}
