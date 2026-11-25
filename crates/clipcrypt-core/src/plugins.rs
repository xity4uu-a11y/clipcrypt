use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::ClipCryptError;
use crate::guard::GuardConfig;

/// Functional category declared by a ClipCrypt plugin manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginCategory {
    Security,
    Formatter,
    Privacy,
    Snippets,
}

/// Lifecycle hooks a plugin can subscribe to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginHook {
    OnCopy,
    OnStore,
    OnPaste,
    OnFormat,
    OnSweep,
}

/// Explicit capability permissions required by a plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginPermission {
    ReadClip,
    TransformClip,
    SetTtl,
    BlockApp,
    RegisterSnippet,
}

/// Strongly-typed plugin manifest matching `plugins/schema.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub enabled: bool,
    pub category: PluginCategory,
    pub hooks: Vec<PluginHook>,
    pub permissions: Vec<PluginPermission>,
    pub config: Map<String, Value>,
}

/// Validation result for an individual plugin file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginReport {
    pub file: String,
    pub id: Option<String>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub manifest: Option<PluginManifest>,
}

/// Reusable snippet template provided by a `snippets` plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetTemplate {
    pub title: String,
    pub content: String,
    pub tag: String,
}

/// Validates a parsed [`PluginManifest`] against ClipCrypt's schema and semantic constraints.
pub fn validate_manifest(manifest: &PluginManifest) -> Vec<String> {
    let mut errors = Vec::new();

    if !is_valid_kebab_id(&manifest.id) {
        errors.push(format!(
            "id '{}' must be 3-64 lowercase kebab-case characters",
            manifest.id
        ));
    }
    if manifest.name.trim().is_empty() || manifest.name.len() > 80 {
        errors.push("name must be 1-80 non-whitespace characters".to_string());
    }
    if !is_valid_semver(&manifest.version) {
        errors.push(format!(
            "version '{}' must be valid MAJOR.MINOR.PATCH semver",
            manifest.version
        ));
    }
    if manifest.description.trim().is_empty() || manifest.description.len() > 240 {
        errors.push("description must be 1-240 non-whitespace characters".to_string());
    }
    if manifest.author.trim().is_empty() {
        errors.push("author must not be empty".to_string());
    }
    if manifest.hooks.is_empty() {
        errors.push("hooks must declare at least one lifecycle hook".to_string());
    } else {
        let unique: HashSet<_> = manifest.hooks.iter().copied().collect();
        if unique.len() != manifest.hooks.len() {
            errors.push("hooks must not contain duplicates".to_string());
        }
    }
    if manifest.permissions.is_empty() {
        errors.push("permissions must declare at least one capability".to_string());
    } else {
        let unique: HashSet<_> = manifest.permissions.iter().copied().collect();
        if unique.len() != manifest.permissions.len() {
            errors.push("permissions must not contain duplicates".to_string());
        }
    }

    // Category-specific configuration validation.
    match manifest.category {
        PluginCategory::Security => {
            if let Some(ttl) = manifest.config.get("ttl_secs") {
                match ttl.as_u64() {
                    Some(v) if (5..=3600).contains(&v) => {}
                    _ => errors.push("config.ttl_secs must be an integer between 5 and 3600".to_string()),
                }
            }
            if let Some(apps) = manifest.config.get("blocked_apps") {
                match apps.as_array() {
                    Some(arr) if !arr.is_empty() && arr.iter().all(|v| v.as_str().is_some_and(|s| !s.trim().is_empty())) => {}
                    _ => errors.push("config.blocked_apps must be a non-empty array of strings".to_string()),
                }
            }
        }
        PluginCategory::Privacy => {
            if let Some(flag) = manifest.config.get("strip_utm") {
                if !flag.is_boolean() {
                    errors.push("config.strip_utm must be a boolean".to_string());
                }
            }
            if let Some(params) = manifest.config.get("extra_params") {
                if !params
                    .as_array()
                    .is_some_and(|arr| arr.iter().all(|v| v.as_str().is_some()))
                {
                    errors.push("config.extra_params must be an array of strings".to_string());
                }
            }
        }
        PluginCategory::Formatter => {
            if let Some(indent) = manifest.config.get("indent_spaces") {
                match indent.as_u64() {
                    Some(v) if (1..=8).contains(&v) => {}
                    _ => errors.push("config.indent_spaces must be an integer between 1 and 8".to_string()),
                }
            }
        }
        PluginCategory::Snippets => {
            match manifest.config.get("templates").and_then(Value::as_array) {
                Some(items) if !items.is_empty() => {
                    for (idx, item) in items.iter().enumerate() {
                        let valid_item = item.get("title").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
                            && item.get("content").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty())
                            && item.get("tag").and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
                        if !valid_item {
                            errors.push(format!(
                                "config.templates[{idx}] must include non-empty title, content, and tag strings"
                            ));
                        }
                    }
                }
                _ => errors.push("snippets plugin requires non-empty config.templates array".to_string()),
            }
        }
    }

    errors
}

fn is_valid_kebab_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() < 3 || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_semver(version: &str) -> bool {
    let mut parts = version.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Loads and validates all `*.json` plugin manifests in `dir` (skipping `schema.json`).
pub fn load_and_validate_dir(dir: &Path) -> Result<Vec<PluginReport>, ClipCryptError> {
    if !dir.exists() {
        return Err(ClipCryptError::PluginValidation(format!(
            "plugins directory not found: {}",
            dir.display()
        )));
    }

    let mut files: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path.extension().is_some_and(|ext| ext == "json")
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| name != "schema.json")
        })
        .collect();
    files.sort();

    let mut reports = Vec::with_capacity(files.len());
    for path in files {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.json")
            .to_string();

        let raw = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                reports.push(PluginReport {
                    file: file_name,
                    id: None,
                    valid: false,
                    errors: vec![format!("failed reading file: {err}")],
                    manifest: None,
                });
                continue;
            }
        };

        match serde_json::from_str::<PluginManifest>(&raw) {
            Ok(manifest) => {
                let errors = validate_manifest(&manifest);
                let valid = errors.is_empty();
                reports.push(PluginReport {
                    file: file_name,
                    id: Some(manifest.id.clone()),
                    valid,
                    errors,
                    manifest: Some(manifest),
                });
            }
            Err(err) => {
                reports.push(PluginReport {
                    file: file_name,
                    id: None,
                    valid: false,
                    errors: vec![format!("schema parse error: {err}")],
                    manifest: None,
                });
            }
        }
    }

    Ok(reports)
}

/// Merges enabled security and privacy plugins into a live [`GuardConfig`].
pub fn apply_plugins_to_guard(plugins: &[PluginManifest], guard: &mut GuardConfig) {
    for plugin in plugins.iter().filter(|p| p.enabled) {
        if let Some(ttl) = plugin.config.get("ttl_secs").and_then(Value::as_u64) {
            guard.ephemeral_ttl_secs = ttl;
        }
        if let Some(apps) = plugin.config.get("blocked_apps").and_then(Value::as_array) {
            for app in apps.iter().filter_map(Value::as_str) {
                if !guard
                    .blocked_apps
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(app))
                {
                    guard.blocked_apps.push(app.to_string());
                }
            }
        }
        if let Some(strip_utm) = plugin.config.get("strip_utm").and_then(Value::as_bool) {
            guard.strip_url_trackers = strip_utm;
        }
        if let Some(extra) = plugin.config.get("extra_params").and_then(Value::as_array) {
            for param in extra.iter().filter_map(Value::as_str) {
                if !guard
                    .extra_tracking_params
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(param))
                {
                    guard.extra_tracking_params.push(param.to_string());
                }
            }
        }
    }
}

/// Formats valid JSON text with configurable space indentation (`json-pretty-formatter` plugin).
pub fn format_json_pretty(input: &str, indent_spaces: usize) -> Result<String, ClipCryptError> {
    let value: Value = serde_json::from_str(input.trim())?;
    let indent_bytes = vec![b' '; indent_spaces.clamp(1, 8)];
    let formatter = serde_json::ser::PrettyFormatter::with_indent(&indent_bytes);
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
    value.serialize(&mut ser)?;
    String::from_utf8(out).map_err(|err| ClipCryptError::Serialization(err.to_string()))
}

/// Extracts built-in snippet templates from enabled `snippets` plugins.
pub fn collect_snippet_templates(plugins: &[PluginManifest]) -> Vec<SnippetTemplate> {
    let mut templates = Vec::new();
    for plugin in plugins
        .iter()
        .filter(|p| p.enabled && p.category == PluginCategory::Snippets)
    {
        if let Some(arr) = plugin.config.get("templates").and_then(Value::as_array) {
            for item in arr {
                if let (Some(title), Some(content), Some(tag)) = (
                    item.get("title").and_then(Value::as_str),
                    item.get("content").and_then(Value::as_str),
                    item.get("tag").and_then(Value::as_str),
                ) {
                    templates.push(SnippetTemplate {
                        title: title.to_string(),
                        content: content.to_string(),
                        tag: tag.to_string(),
                    });
                }
            }
        }
    }
    templates
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_and_applies_plugin_manifests() {
        let manifest: PluginManifest = serde_json::from_value(json!({
            "id": "custom-blocklist",
            "name": "Custom App Blocklist",
            "version": "1.0.0",
            "description": "Blocks extra local password managers.",
            "author": "xity4uu-a11y",
            "enabled": true,
            "category": "security",
            "hooks": ["on_copy"],
            "permissions": ["block_app"],
            "config": {
                "blocked_apps": ["ProtonPass", "1Password"]
            }
        }))
        .expect("parse manifest");

        assert!(validate_manifest(&manifest).is_empty());

        let mut guard = GuardConfig::default();
        apply_plugins_to_guard(&[manifest], &mut guard);
        assert!(guard.blocked_apps.iter().any(|a| a == "ProtonPass"));
    }

    #[test]
    fn rejects_invalid_manifest_id_and_semver() {
        let manifest: PluginManifest = serde_json::from_value(json!({
            "id": "Invalid_ID!",
            "name": "Bad Plugin",
            "version": "v1",
            "description": "Broken metadata.",
            "author": "dev",
            "enabled": true,
            "category": "formatter",
            "hooks": ["on_format"],
            "permissions": ["transform_clip"],
            "config": {
                "indent_spaces": 99
            }
        }))
        .expect("parse");

        let errors = validate_manifest(&manifest);
        assert!(errors.len() >= 3);
    }

    #[test]
    fn formats_json_pretty_with_custom_indent() {
        let formatted = format_json_pretty("{\"a\":1,\"b\":[true,false]}", 2).expect("format");
        assert!(formatted.contains("  \"a\": 1"));
    }
}
