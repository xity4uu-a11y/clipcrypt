use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};

/// Returns the current UTC timestamp using `std::time::SystemTime` (zero OS timezone DLL deps).
pub fn utc_now() -> DateTime<Utc> {
    DateTime::<Utc>::from(SystemTime::now())
}
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{decrypt_vault_bytes, encrypt_vault_bytes, zero_bytes, KdfParams};
use crate::error::ClipCryptError;
use crate::guard::{evaluate_clip, strip_tracking_params, GuardConfig, GuardVerdict, SensitiveKind};

/// Automatic classification tags for clipboard entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClipTag {
    Code,
    Url,
    Json,
    Email,
    Text,
    Snippet,
}

impl ClipTag {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Url => "url",
            Self::Json => "json",
            Self::Email => "email",
            Self::Text => "text",
            Self::Snippet => "snippet",
        }
    }
}

impl fmt::Display for ClipTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClipTag {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "code" => Ok(Self::Code),
            "url" => Ok(Self::Url),
            "json" => Ok(Self::Json),
            "email" => Ok(Self::Email),
            "text" => Ok(Self::Text),
            "snippet" => Ok(Self::Snippet),
            other => Err(format!(
                "unknown tag '{other}' (expected: code, url, json, email, text, snippet)"
            )),
        }
    }
}

/// Single clipboard history item or pinned snippet inside an encrypted vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipEntry {
    pub id: String,
    pub content_hash: String,
    pub content: String,
    pub preview: String,
    pub tags: Vec<ClipTag>,
    pub source_app: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub copy_count: u64,
    pub pinned: bool,
    pub snippet_title: Option<String>,
    pub ephemeral: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub sensitive_reasons: Vec<SensitiveKind>,
    pub tracker_stripped: bool,
}

impl ClipEntry {
    /// Returns true if this entry has an expiry timestamp at or before `now`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    /// Remaining seconds before TTL expiry, or `None` if not ephemeral.
    pub fn remaining_ttl_secs(&self, now: DateTime<Utc>) -> Option<i64> {
        self.expires_at.map(|exp| (exp - now).num_seconds().max(0))
    }

    /// Wipes in-memory content bytes before disposal.
    pub fn wipe_content(&mut self) {
        // SAFETY: zeroing all bytes leaves valid UTF-8 (NUL bytes), immediately cleared afterward.
        unsafe {
            zero_bytes(self.content.as_bytes_mut());
            zero_bytes(self.preview.as_bytes_mut());
        }
        self.content.clear();
        self.preview.clear();
    }
}

/// Options supplied when pushing a clipboard item into the store.
#[derive(Debug, Clone)]
pub struct PushOptions {
    pub source_app: Option<String>,
    pub pin: bool,
    pub snippet_title: Option<String>,
    pub strip_trackers: Option<bool>,
    pub now: DateTime<Utc>,
}

impl Default for PushOptions {
    fn default() -> Self {
        Self {
            source_app: None,
            pin: false,
            snippet_title: None,
            strip_trackers: None,
            now: utc_now(),
        }
    }
}

/// Result returned by [`ClipboardStore::push`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PushOutcome {
    Stored {
        entry: Box<ClipEntry>,
        deduplicated: bool,
    },
    Blocked {
        app_name: String,
    },
}

/// Scored fuzzy/substring search result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub score: i64,
    pub entry: ClipEntry,
}

/// Decrypted in-memory clipboard history and snippet database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardStore {
    pub version: u32,
    pub max_entries: usize,
    pub entries: Vec<ClipEntry>,
}

impl Default for ClipboardStore {
    fn default() -> Self {
        Self {
            version: 1,
            max_entries: 500,
            entries: Vec::new(),
        }
    }
}

impl ClipboardStore {
    /// Creates an empty store with a custom unpinned history retention cap.
    pub fn with_capacity_limit(max_entries: usize) -> Self {
        Self {
            version: 1,
            max_entries: max_entries.max(1),
            entries: Vec::new(),
        }
    }

    /// Computes lowercase SHA-256 hex digest for deduplication and entry IDs.
    pub fn hash_content(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    }

    /// Evaluates Sensitive-Clip Auto-Shield, strips URL trackers when configured,
    /// deduplicates by SHA-256, classifies content, and stores the clipboard item.
    pub fn push(
        &mut self,
        raw_content: &str,
        opts: PushOptions,
        guard: &GuardConfig,
    ) -> Result<PushOutcome, ClipCryptError> {
        if raw_content.trim().is_empty() {
            return Err(ClipCryptError::InvalidVault(
                "cannot store empty clipboard content".to_string(),
            ));
        }

        // Always purge already-expired sensitive items first.
        self.purge_expired(opts.now);

        let verdict = evaluate_clip(raw_content, opts.source_app.as_deref(), guard);
        let (ephemeral, expires_at, sensitive_reasons, masked_preview) = match verdict {
            GuardVerdict::BlockApp { app_name } => {
                return Ok(PushOutcome::Blocked { app_name });
            }
            GuardVerdict::Ephemeral {
                ttl_secs,
                reasons,
                masked_preview,
            } => (
                true,
                Some(opts.now + Duration::seconds(ttl_secs as i64)),
                reasons,
                Some(masked_preview),
            ),
            GuardVerdict::Allow => (false, None, Vec::new(), None),
        };

        let should_strip = opts.strip_trackers.unwrap_or(guard.strip_url_trackers);
        let (final_content, tracker_stripped) = if !ephemeral && should_strip {
            match strip_tracking_params(raw_content, &guard.extra_tracking_params) {
                Some(cleaned) => (cleaned, true),
                None => (raw_content.to_string(), false),
            }
        } else {
            (raw_content.to_string(), false)
        };

        let content_hash = Self::hash_content(&final_content);

        // Deduplicate by SHA-256 hash.
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.content_hash == content_hash)
        {
            let mut existing = self.entries.remove(pos);
            existing.updated_at = opts.now;
            existing.copy_count += 1;
            if opts.source_app.is_some() {
                existing.source_app = opts.source_app;
            }
            if opts.pin && !existing.ephemeral {
                existing.pinned = true;
            }
            if let Some(title) = opts.snippet_title {
                existing.snippet_title = Some(title);
                if !existing.tags.contains(&ClipTag::Snippet) {
                    existing.tags.push(ClipTag::Snippet);
                }
            }
            if ephemeral {
                existing.ephemeral = true;
                existing.expires_at = expires_at;
                existing.sensitive_reasons = sensitive_reasons;
                if let Some(preview) = masked_preview {
                    existing.preview = preview;
                }
            }
            let clone = Box::new(existing.clone());
            self.entries.insert(0, existing);
            return Ok(PushOutcome::Stored {
                entry: clone,
                deduplicated: true,
            });
        }

        let mut tags = classify_content(&final_content);
        let pinned = opts.pin && !ephemeral;
        if (pinned || opts.snippet_title.is_some()) && !tags.contains(&ClipTag::Snippet) {
            tags.push(ClipTag::Snippet);
        }

        let preview = masked_preview.unwrap_or_else(|| make_plain_preview(&final_content));
        let id = content_hash[..16].to_string();

        let entry = ClipEntry {
            id,
            content_hash,
            content: final_content,
            preview,
            tags,
            source_app: opts.source_app,
            created_at: opts.now,
            updated_at: opts.now,
            copy_count: 1,
            pinned,
            snippet_title: opts.snippet_title,
            ephemeral,
            expires_at,
            sensitive_reasons,
            tracker_stripped,
        };

        let stored = Box::new(entry.clone());
        self.entries.insert(0, entry);
        self.enforce_history_cap();

        Ok(PushOutcome::Stored {
            entry: stored,
            deduplicated: false,
        })
    }

    fn enforce_history_cap(&mut self) {
        let mut unpinned_seen = 0usize;
        let mut idx = 0usize;
        while idx < self.entries.len() {
            if !self.entries[idx].pinned {
                unpinned_seen += 1;
                if unpinned_seen > self.max_entries {
                    let mut evicted = self.entries.remove(idx);
                    evicted.wipe_content();
                    continue;
                }
            }
            idx += 1;
        }
    }

    /// Wipes and removes all ephemeral entries whose `expires_at <= now`.
    pub fn purge_expired(&mut self, now: DateTime<Utc>) -> usize {
        let mut purged = 0usize;
        let mut idx = 0usize;
        while idx < self.entries.len() {
            if self.entries[idx].is_expired(now) {
                let mut expired = self.entries.remove(idx);
                expired.wipe_content();
                purged += 1;
            } else {
                idx += 1;
            }
        }
        purged
    }

    /// Pins or unpins an entry by full ID or unique ID prefix.
    pub fn set_pin(
        &mut self,
        id_prefix: &str,
        pinned: bool,
        title: Option<String>,
    ) -> Result<ClipEntry, ClipCryptError> {
        let idx = self.find_index_by_id(id_prefix)?;
        if pinned && self.entries[idx].ephemeral {
            return Err(ClipCryptError::InvalidVault(
                "cannot pin an ephemeral sensitive clip; clear sensitivity policy first".to_string(),
            ));
        }

        let entry = &mut self.entries[idx];
        entry.pinned = pinned;
        if let Some(t) = title {
            entry.snippet_title = Some(t);
        }
        if pinned && !entry.tags.contains(&ClipTag::Snippet) {
            entry.tags.push(ClipTag::Snippet);
        }
        entry.updated_at = utc_now();
        Ok(entry.clone())
    }

    /// Deletes an entry by ID or unique prefix, wiping its in-memory content first.
    pub fn delete(&mut self, id_prefix: &str) -> Result<String, ClipCryptError> {
        let idx = self.find_index_by_id(id_prefix)?;
        let mut removed = self.entries.remove(idx);
        let id = removed.id.clone();
        removed.wipe_content();
        Ok(id)
    }

    /// Finds an entry by exact ID or unambiguous prefix.
    pub fn get(&self, id_prefix: &str) -> Result<&ClipEntry, ClipCryptError> {
        let idx = self.find_index_by_id(id_prefix)?;
        Ok(&self.entries[idx])
    }

    fn find_index_by_id(&self, id_prefix: &str) -> Result<usize, ClipCryptError> {
        let needle = id_prefix.trim();
        if needle.is_empty() {
            return Err(ClipCryptError::NotFound(id_prefix.to_string()));
        }
        if let Some(exact) = self.entries.iter().position(|e| e.id == needle) {
            return Ok(exact);
        }
        let matches: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.id.starts_with(needle).then_some(i))
            .collect();
        match matches.as_slice() {
            [only] => Ok(*only),
            _ => Err(ClipCryptError::NotFound(id_prefix.to_string())),
        }
    }

    /// Lists non-expired entries ordered by pinned first, then most recently updated.
    pub fn list(
        &self,
        tag: Option<ClipTag>,
        pinned_only: bool,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Vec<ClipEntry> {
        let mut items: Vec<ClipEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_expired(now))
            .filter(|e| !pinned_only || e.pinned)
            .filter(|e| tag.is_none_or(|t| e.tags.contains(&t)))
            .cloned()
            .collect();

        items.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });
        if limit > 0 && items.len() > limit {
            items.truncate(limit);
        }
        items
    }

    /// Instant fuzzy + substring search across clipboard history and pinned snippets.
    pub fn search(
        &self,
        query: &str,
        tag: Option<ClipTag>,
        pinned_only: bool,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Vec<SearchHit> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return self
                .list(tag, pinned_only, limit, now)
                .into_iter()
                .map(|entry| SearchHit {
                    score: if entry.pinned { 100 } else { 0 },
                    entry,
                })
                .collect();
        }

        let needle = trimmed.to_ascii_lowercase();
        let mut hits = Vec::new();

        for entry in &self.entries {
            if entry.is_expired(now) {
                continue;
            }
            if pinned_only && !entry.pinned {
                continue;
            }
            if let Some(req_tag) = tag {
                if !entry.tags.contains(&req_tag) {
                    continue;
                }
            }

            let mut best_score: Option<i64> = None;

            if let Some(title) = &entry.snippet_title {
                if let Some(s) = fuzzy_score(&needle, title) {
                    best_score = Some(best_score.map_or(s + 180, |prev| prev.max(s + 180)));
                }
            }

            if !entry.ephemeral {
                if let Some(s) = fuzzy_score(&needle, &entry.content) {
                    best_score = Some(best_score.map_or(s, |prev| prev.max(s)));
                }
            } else {
                // Ephemeral items only match metadata & redaction labels to avoid leaking secrets via search.
                if let Some(s) = fuzzy_score(&needle, &entry.preview) {
                    best_score = Some(best_score.map_or(s, |prev| prev.max(s)));
                }
                for reason in &entry.sensitive_reasons {
                    if let Some(s) = fuzzy_score(&needle, reason.label()) {
                        best_score = Some(best_score.map_or(s + 80, |prev| prev.max(s + 80)));
                    }
                }
            }

            for t in &entry.tags {
                if let Some(s) = fuzzy_score(&needle, t.as_str()) {
                    best_score = Some(best_score.map_or(s + 60, |prev| prev.max(s + 60)));
                }
            }

            if let Some(app) = &entry.source_app {
                if let Some(s) = fuzzy_score(&needle, app) {
                    best_score = Some(best_score.map_or(s + 40, |prev| prev.max(s + 40)));
                }
            }

            if let Some(mut score) = best_score {
                if entry.pinned {
                    score += 120;
                }
                hits.push(SearchHit {
                    score,
                    entry: entry.clone(),
                });
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.entry.updated_at.cmp(&a.entry.updated_at))
        });

        if limit > 0 && hits.len() > limit {
            hits.truncate(limit);
        }
        hits
    }

    /// Atomically encrypts and saves the store to `path` using Argon2id + AES-256-GCM AAD.
    pub fn save_encrypted(
        &self,
        path: &Path,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<(), ClipCryptError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut plaintext = serde_json::to_vec(self)?;
        let encrypted_res = encrypt_vault_bytes(&plaintext, passphrase, kdf);
        zero_bytes(&mut plaintext);
        let encrypted = encrypted_res?;

        let mut suffix_bytes = [0u8; 6];
        OsRng.fill_bytes(&mut suffix_bytes);
        let mut suffix_hex = String::with_capacity(12);
        for b in suffix_bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix_hex, "{b:02x}");
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault.ccrypt");
        let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{suffix_hex}"));

        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&encrypted)?;
            file.sync_all()?;
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        Ok(())
    }

    /// Loads, authenticates, decrypts, and sweeps expired items from an encrypted `.ccrypt` vault.
    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self, ClipCryptError> {
        let raw = fs::read(path)?;
        let mut plaintext = decrypt_vault_bytes(&raw, passphrase)?;
        let parsed = serde_json::from_slice::<Self>(&plaintext);
        zero_bytes(&mut plaintext);

        let mut store = parsed?;
        store.purge_expired(utc_now());
        Ok(store)
    }
}

/// Automatically classifies clipboard content into semantic tags (`json`, `url`, `email`, `code`, `text`).
pub fn classify_content(content: &str) -> Vec<ClipTag> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return vec![ClipTag::Text];
    }

    let mut tags = Vec::new();

    let looks_like_json = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if looks_like_json && serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
        tags.push(ClipTag::Json);
    }

    if is_single_url(trimmed) {
        tags.push(ClipTag::Url);
    }

    if is_single_email(trimmed) {
        tags.push(ClipTag::Email);
    }

    if tags.is_empty() && looks_like_code(trimmed) {
        tags.push(ClipTag::Code);
    }

    if tags.is_empty() {
        tags.push(ClipTag::Text);
    }

    tags
}

fn is_single_url(s: &str) -> bool {
    if s.contains(char::is_whitespace) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://")) && s.len() > 10
}

fn is_single_email(s: &str) -> bool {
    if s.contains(char::is_whitespace) || s.len() > 254 {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    tld.len() >= 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn looks_like_code(s: &str) -> bool {
    const CODE_PREFIXES: &[&str] = &[
        "#!/",
        "fn ",
        "pub fn ",
        "async fn ",
        "struct ",
        "enum ",
        "impl ",
        "use ",
        "def ",
        "async def ",
        "class ",
        "import ",
        "export ",
        "const ",
        "let ",
        "var ",
        "function ",
        "SELECT ",
        "select ",
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "CREATE TABLE",
        "git ",
        "cargo ",
        "docker ",
        "kubectl ",
        "curl ",
        "npm ",
        "pnpm ",
    ];

    if CODE_PREFIXES.iter().any(|prefix| s.starts_with(prefix)) {
        return true;
    }

    let syntax_signals = [
        "=>", "->", "::", "();", "{}", "&&", "||", "==", "!=", "</", "return ", "async ",
    ];
    let hit_count = syntax_signals.iter().filter(|sig| s.contains(*sig)).count();
    if hit_count >= 2 {
        return true;
    }

    s.contains('\n') && (s.contains('{') && s.contains('}') || s.contains("    ") && s.contains(';'))
}

fn make_plain_preview(content: &str) -> String {
    let single_line: String = content
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = single_line.chars();
    let preview: String = chars.by_ref().take(140).collect();
    if chars.next().is_some() {
        format!("{preview}...")
    } else {
        preview
    }
}

/// Computes a fast fuzzy + substring relevance score for `needle_lower` against `haystack`.
pub fn fuzzy_score(needle_lower: &str, haystack: &str) -> Option<i64> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let hay_lower = haystack.to_ascii_lowercase();

    // Exact full-string match.
    if hay_lower == needle_lower {
        return Some(1000);
    }

    // Fast path: exact substring match with prefix and word-boundary bonuses.
    if let Some(pos) = hay_lower.find(needle_lower) {
        let mut score = 400 - (pos.min(200) as i64);
        if pos == 0 {
            score += 300;
        } else if is_boundary_char(hay_lower.as_bytes()[pos - 1]) {
            score += 120;
        }
        return Some(score);
    }

    // Subsequence fuzzy match over ASCII/UTF-8 characters.
    let needle_chars: Vec<char> = needle_lower.chars().collect();
    let hay_chars: Vec<char> = hay_lower.chars().collect();
    if needle_chars.len() > hay_chars.len() {
        return None;
    }

    let mut score = 0i64;
    let mut n_idx = 0usize;
    let mut prev_match: Option<usize> = None;

    for (h_idx, &hc) in hay_chars.iter().enumerate() {
        if hc == needle_chars[n_idx] {
            score += 25;
            if let Some(prev) = prev_match {
                let gap = h_idx - prev - 1;
                if gap == 0 {
                    score += 20;
                } else {
                    score -= (gap as i64 * 2).min(20);
                }
            } else if h_idx == 0 {
                score += 35;
            }

            if h_idx > 0 && is_boundary_unicode(hay_chars[h_idx - 1]) {
                score += 15;
            }

            prev_match = Some(h_idx);
            n_idx += 1;
            if n_idx == needle_chars.len() {
                return Some(score.max(1));
            }
        }
    }

    None
}

fn is_boundary_char(b: u8) -> bool {
    matches!(b, b' ' | b'_' | b'-' | b'/' | b'.' | b':' | b'\n' | b'\t')
}

fn is_boundary_unicode(c: char) -> bool {
    c.is_whitespace() || matches!(c, '_' | '-' | '/' | '.' | ':')
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn deduplicates_classifies_strips_trackers_and_pins() {
        let mut store = ClipboardStore::default();
        let guard = GuardConfig::default();

        let url = "https://rust-lang.org/learn?utm_source=feed&fbclid=123&topic=cargo";
        let out1 = store
            .push(url, PushOptions::default(), &guard)
            .expect("push 1");
        let entry1 = match out1 {
            PushOutcome::Stored { entry, deduplicated } => {
                assert!(!deduplicated);
                assert!(entry.tracker_stripped);
                assert_eq!(entry.content, "https://rust-lang.org/learn?topic=cargo");
                assert!(entry.tags.contains(&ClipTag::Url));
                entry
            }
            PushOutcome::Blocked { .. } => panic!("unexpected block"),
        };

        // Pushing the same URL (even with different trackers that normalize identically) deduplicates.
        let out2 = store
            .push(
                "https://rust-lang.org/learn?topic=cargo&gclid=999",
                PushOptions::default(),
                &guard,
            )
            .expect("push 2");
        match out2 {
            PushOutcome::Stored { entry, deduplicated } => {
                assert!(deduplicated);
                assert_eq!(entry.id, entry1.id);
                assert_eq!(entry.copy_count, 2);
            }
            PushOutcome::Blocked { .. } => panic!("unexpected block"),
        }

        let pinned = store
            .set_pin(&entry1.id[..8], true, Some("Rust Cargo Docs".to_string()))
            .expect("pin");
        assert!(pinned.pinned);
        assert_eq!(pinned.snippet_title.as_deref(), Some("Rust Cargo Docs"));
    }

    #[test]
    fn classifies_json_email_code_and_text() {
        assert_eq!(
            classify_content("{\"service\":\"clipcrypt\",\"ok\":true}"),
            vec![ClipTag::Json]
        );
        assert_eq!(classify_content("dev@example.org"), vec![ClipTag::Email]);
        assert_eq!(
            classify_content("pub fn verify(x: u32) -> bool { x > 0 }"),
            vec![ClipTag::Code]
        );
        assert_eq!(
            classify_content("Remember to rotate deployment certificates on Friday."),
            vec![ClipTag::Text]
        );
    }

    #[test]
    fn expires_ephemeral_sensitive_clips_after_ttl() {
        let mut store = ClipboardStore::default();
        let guard = GuardConfig::default();
        let t0 = utc_now();

        let card = ["4111", "1111", "1111", "1111"].join("-");
        let outcome = store
            .push(
                &card,
                PushOptions {
                    now: t0,
                    ..PushOptions::default()
                },
                &guard,
            )
            .expect("push sensitive");

        assert!(matches!(
            outcome,
            PushOutcome::Stored { ref entry, .. } if entry.ephemeral && entry.expires_at.is_some()
        ));
        assert_eq!(store.entries.len(), 1);

        // Before 30s: still present.
        assert_eq!(store.purge_expired(t0 + Duration::seconds(15)), 0);
        assert_eq!(store.entries.len(), 1);

        // At 31s: wiped and removed.
        assert_eq!(store.purge_expired(t0 + Duration::seconds(31)), 1);
        assert!(store.entries.is_empty());
    }

    #[test]
    fn instant_fuzzy_search_across_500_entries() {
        let mut store = ClipboardStore::with_capacity_limit(600);
        let guard = GuardConfig::default();
        let now = utc_now();

        for i in 0..500 {
            let content = format!("fn process_batch_{i}(items: &[u8]) -> usize {{ items.len() + {i} }}");
            let _ = store.push(
                &content,
                PushOptions {
                    now,
                    ..PushOptions::default()
                },
                &guard,
            );
        }

        let start = Instant::now();
        let hits = store.search("prcsbtch492", Some(ClipTag::Code), false, 10, now);
        let elapsed = start.elapsed();

        assert!(!hits.is_empty());
        assert!(hits[0].entry.content.contains("process_batch_492"));
        assert!(
            elapsed.as_millis() < 50,
            "search took unexpectedly long: {elapsed:?}"
        );
    }

    #[test]
    fn encrypted_atomic_save_overwrite_and_reload() {
        let mut store = ClipboardStore::default();
        let guard = GuardConfig::default();
        store
            .push("docker compose up -d", PushOptions::default(), &guard)
            .expect("push 1");

        let mut rand_id = [0u8; 4];
        OsRng.fill_bytes(&mut rand_id);
        let vault_path = std::env::temp_dir().join(format!(
            "clipcrypt-test-{:02x}{:02x}{:02x}{:02x}.ccrypt",
            rand_id[0], rand_id[1], rand_id[2], rand_id[3]
        ));

        store
            .save_encrypted(&vault_path, "vault-pass-123", KdfParams::fast_for_test())
            .expect("initial save");

        // Second write verifies atomic overwrite works on Windows and Unix.
        store
            .push("cargo test --workspace", PushOptions::default(), &guard)
            .expect("push 2");
        store
            .save_encrypted(&vault_path, "vault-pass-123", KdfParams::fast_for_test())
            .expect("atomic overwrite save");

        let reloaded =
            ClipboardStore::load_encrypted(&vault_path, "vault-pass-123").expect("reload");
        assert_eq!(reloaded.entries.len(), 2);
        assert_eq!(reloaded.entries[0].content, "cargo test --workspace");

        let _ = fs::remove_file(&vault_path);
    }
}
