use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Category of sensitive material detected by the Sensitive-Clip Auto-Shield.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveKind {
    Password,
    ApiToken,
    PaymentCard,
    PemKey,
    ConnectionString,
    JwtToken,
}

impl SensitiveKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::ApiToken => "api_token",
            Self::PaymentCard => "payment_card",
            Self::PemKey => "pem_key",
            Self::ConnectionString => "connection_string",
            Self::JwtToken => "jwt_token",
        }
    }
}

/// Action decided by the Sensitive-Clip Auto-Shield for an incoming clipboard item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum GuardVerdict {
    Allow,
    Ephemeral {
        ttl_secs: u64,
        reasons: Vec<SensitiveKind>,
        masked_preview: String,
    },
    BlockApp {
        app_name: String,
    },
}

/// Policy configuration for the Sensitive-Clip Auto-Shield and URL hygiene.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    pub blocked_apps: Vec<String>,
    pub ephemeral_ttl_secs: u64,
    pub strip_url_trackers: bool,
    pub extra_tracking_params: Vec<String>,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            blocked_apps: vec![
                "1Password".to_string(),
                "Bitwarden".to_string(),
                "KeePassXC".to_string(),
                "vault-zero".to_string(),
            ],
            ephemeral_ttl_secs: 30,
            strip_url_trackers: true,
            extra_tracking_params: Vec::new(),
        }
    }
}

/// Evaluates a clipboard payload and optional source application against `config`.
pub fn evaluate_clip(
    content: &str,
    source_app: Option<&str>,
    config: &GuardConfig,
) -> GuardVerdict {
    if let Some(app) = source_app {
        if let Some(matched) = match_blocked_app(app, &config.blocked_apps) {
            return GuardVerdict::BlockApp { app_name: matched };
        }
    }

    let reasons = detect_sensitive_kinds(content);
    if reasons.is_empty() {
        return GuardVerdict::Allow;
    }

    let masked_preview = build_masked_preview(content, &reasons, config.ephemeral_ttl_secs);
    GuardVerdict::Ephemeral {
        ttl_secs: config.ephemeral_ttl_secs,
        reasons,
        masked_preview,
    }
}

/// Checks whether `source_app` matches any blocked password manager / vault application.
pub fn match_blocked_app(source_app: &str, blocked_apps: &[String]) -> Option<String> {
    let normalized_source = normalize_app_name(source_app);
    if normalized_source.is_empty() {
        return None;
    }

    for blocked in blocked_apps {
        let normalized_blocked = normalize_app_name(blocked);
        if normalized_blocked.is_empty() {
            continue;
        }
        if normalized_source == normalized_blocked
            || normalized_source.contains(&normalized_blocked)
            || normalized_blocked.contains(&normalized_source)
        {
            return Some(blocked.clone());
        }
    }
    None
}

fn normalize_app_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    let without_ext = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".app"))
        .unwrap_or(&base);
    without_ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// Detects all sensitive categories present in `content`.
pub fn detect_sensitive_kinds(content: &str) -> Vec<SensitiveKind> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut reasons = Vec::new();

    if has_pem_private_key(trimmed) {
        reasons.push(SensitiveKind::PemKey);
    }
    if extract_luhn_card_last4(trimmed).is_some() {
        reasons.push(SensitiveKind::PaymentCard);
    }
    if has_connection_string_secret(trimmed) {
        reasons.push(SensitiveKind::ConnectionString);
    }
    if has_jwt_token(trimmed) {
        reasons.push(SensitiveKind::JwtToken);
    }
    if has_api_token(trimmed) {
        reasons.push(SensitiveKind::ApiToken);
    }
    if reasons.is_empty() && is_likely_password(trimmed) {
        reasons.push(SensitiveKind::Password);
    }

    reasons
}

fn has_pem_private_key(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    let has_begin = upper.contains("-----BEGIN ");
    let has_private_marker =
        upper.contains("PRIVATE KEY-----") || upper.contains("PGP PRIVATE KEY BLOCK-----");
    has_begin && has_private_marker
}

/// Verifies Luhn check digit for a sequence of ASCII digits.
pub fn luhn_valid(digits: &str) -> bool {
    if digits.len() < 13 || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.bytes().all(|b| b == b'0') {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;
    for byte in digits.bytes().rev() {
        let mut val = u32::from(byte - b'0');
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn has_valid_card_iin(digits: &str) -> bool {
    let len = digits.len();
    if digits.starts_with('4') && matches!(len, 13 | 16 | 19) {
        return true;
    }
    if let Some(p2) = digits.get(0..2).and_then(|s| s.parse::<u32>().ok()) {
        if (51..=55).contains(&p2) && len == 16 {
            return true;
        }
        if matches!(p2, 34 | 37) && len == 15 {
            return true;
        }
        if p2 == 65 && (16..=19).contains(&len) {
            return true;
        }
    }
    if let Some(p3) = digits.get(0..3).and_then(|s| s.parse::<u32>().ok()) {
        if (644..=649).contains(&p3) && (16..=19).contains(&len) {
            return true;
        }
    }
    if let Some(p4) = digits.get(0..4).and_then(|s| s.parse::<u32>().ok()) {
        if (2221..=2720).contains(&p4) && len == 16 {
            return true;
        }
        if p4 == 6011 && (16..=19).contains(&len) {
            return true;
        }
        if (3528..=3589).contains(&p4) && (16..=19).contains(&len) {
            return true;
        }
    }
    false
}

/// Scans text for a Luhn-valid payment card number and returns its final 4 digits.
pub fn extract_luhn_card_last4(text: &str) -> Option<String> {
    let mut current = String::new();
    let bytes = text.as_bytes();

    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            current.push(b as char);
        } else if matches!(b, b' ' | b'-') && !current.is_empty() {
            // Allow single separator between digit runs.
            let next_is_digit = bytes.get(idx + 1).is_some_and(u8::is_ascii_digit);
            if !next_is_digit {
                if has_valid_card_iin(&current) && luhn_valid(&current) {
                    return Some(current[current.len() - 4..].to_string());
                }
                current.clear();
            }
        } else {
            if has_valid_card_iin(&current) && luhn_valid(&current) {
                return Some(current[current.len() - 4..].to_string());
            }
            current.clear();
        }
    }

    if has_valid_card_iin(&current) && luhn_valid(&current) {
        return Some(current[current.len() - 4..].to_string());
    }
    None
}

fn has_connection_string_secret(text: &str) -> bool {
    const SCHEMES: &[&str] = &[
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
        "mssql://",
    ];

    for token in text.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        for scheme in SCHEMES {
            if let Some(rest) = lower.strip_prefix(scheme) {
                let authority = rest.split('/').next().unwrap_or("");
                if let Some((userinfo, host)) = authority.split_once('@') {
                    if !host.is_empty() {
                        if let Some((_user, pass)) = userinfo.split_once(':') {
                            if !pass.is_empty() {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_jwt_token(text: &str) -> bool {
    for raw in text.split_whitespace() {
        let token = raw.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };

        if header.starts_with("eyJ")
            && header.len() >= 10
            && payload.len() >= 10
            && sig.len() >= 16
            && [header, payload, sig].iter().all(|seg| {
                seg.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            if let Ok(decoded) = URL_SAFE_NO_PAD.decode(header) {
                if let Ok(s) = std::str::from_utf8(&decoded) {
                    if s.trim_start().starts_with('{') && s.contains("\"alg\"") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn has_api_token(text: &str) -> bool {
    // Prefix descriptors paired with minimum total length and character check.
    const TOKEN_PREFIXES: &[(&str, usize)] = &[
        ("ghp_", 24),
        ("gho_", 24),
        ("ghu_", 24),
        ("ghs_", 24),
        ("ghr_", 24),
        ("github_pat_", 30),
        ("glpat-", 20),
        ("sk_live_", 24),
        ("sk_test_", 24),
        ("rk_live_", 24),
        ("xoxb-", 24),
        ("xoxp-", 24),
        ("xoxa-", 24),
        ("xoxr-", 24),
        ("sk-proj-", 24),
        ("sk-ant-", 24),
        ("npm_", 24),
        ("pypi-", 24),
        ("hf_", 20),
        ("dop_v1_", 24),
        ("AIza", 32),
    ];

    // Check Bearer authorization headers.
    let mut words = text.split_whitespace().peekable();
    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case("bearer") {
            if let Some(next) = words.peek() {
                let candidate = trim_token_delimiters(next);
                if candidate.len() >= 24 && shannon_entropy(candidate) >= 3.5 {
                    return true;
                }
            }
        }

        // Handle key=value splits too.
        for piece in word.split(['=', ':']) {
            let token = trim_token_delimiters(piece);
            if token.len() < 16 {
                continue;
            }

            // AWS-style access key ID structure (20 uppercase alphanumeric chars).
            if (token.starts_with("AKIA") || token.starts_with("ASIA"))
                && token.len() == 20
                && token
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }

            // Standard SaaS / API prefix match.
            for &(prefix, min_len) in TOKEN_PREFIXES {
                if token.len() >= min_len
                    && token.starts_with(prefix)
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return true;
                }
            }
        }
    }

    false
}

fn trim_token_delimiters(raw: &str) -> &str {
    raw.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']' | '{' | '}' | '<' | '>'
        )
    })
}

fn is_likely_password(text: &str) -> bool {
    // 1. Key-value secret assignments on short lines.
    const SECRET_KEYS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "secret_key",
        "api_key",
        "apikey",
        "access_token",
        "client_secret",
        "private_key",
        "auth_token",
    ];

    for line in text.lines().take(20) {
        let trimmed = line.trim();
        if let Some((lhs, rhs)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':')) {
            let key = lhs
                .trim()
                .trim_matches(|c| matches!(c, '"' | '\''))
                .to_ascii_lowercase();
            let val = rhs
                .trim()
                .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
            if SECRET_KEYS.iter().any(|&k| key == k || key.ends_with(&format!("_{k}")))
                && val.len() >= 8
                && !val.starts_with('$')
                && !val.eq_ignore_ascii_case("changeme")
                && !val.eq_ignore_ascii_case("example")
                && !val.contains(' ')
            {
                return true;
            }
        }
    }

    // 2. Single-line standalone high-entropy password heuristic.
    if text.contains(char::is_whitespace) || text.len() < 12 || text.len() > 128 {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ssh://")
        || text.contains("://")
        || text.starts_with('/')
        || text.starts_with("./")
        || (text.len() >= 3 && text.as_bytes()[1] == b':' && matches!(text.as_bytes()[2], b'\\' | b'/'))
        || is_uuid_like(text)
    {
        return false;
    }

    let has_upper = text.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = text.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = text.chars().any(|c| c.is_ascii_digit());
    let has_symbol = text
        .chars()
        .any(|c| c.is_ascii_punctuation() && !matches!(c, '/' | '\\'));

    let class_count = usize::from(has_upper)
        + usize::from(has_lower)
        + usize::from(has_digit)
        + usize::from(has_symbol);

    // Require at least 3 character classes (with symbol or strong entropy) to avoid flagging
    // ordinary CamelCase identifiers like `UserProfileServiceV2`.
    if class_count >= 4 {
        return shannon_entropy(text) >= 3.2;
    }
    if class_count == 3 && has_symbol {
        return shannon_entropy(text) >= 3.4;
    }

    false
}

fn is_uuid_like(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let bytes = s.as_bytes();
    bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

/// Computes Shannon entropy in bits per byte.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        freq[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn build_masked_preview(content: &str, reasons: &[SensitiveKind], ttl_secs: u64) -> String {
    if reasons.contains(&SensitiveKind::PaymentCard) {
        if let Some(last4) = extract_luhn_card_last4(content) {
            return format!("[masked card ****-****-****-{last4} | {ttl_secs}s TTL]");
        }
    }
    if reasons.contains(&SensitiveKind::PemKey) {
        return format!("[masked private key block | {ttl_secs}s TTL]");
    }
    let primary = reasons
        .first()
        .map(|k| k.label())
        .unwrap_or("sensitive");
    format!(
        "[masked {primary} ({} chars) | {ttl_secs}s TTL]",
        content.trim().chars().count()
    )
}

/// Default tracking query parameters stripped by the URL hygiene filter.
const DEFAULT_TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "ref_src",
    "ref_url",
    "_hsenc",
    "_hsmi",
    "yclid",
    "oly_enc_id",
    "oly_anon_id",
    "vero_id",
    "wickedid",
    "twclid",
    "ttclid",
];

/// Strips marketing/analytics tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.)
/// from a single HTTP(S) URL. Returns `Some(cleaned_url)` only if parameters were removed.
pub fn strip_tracking_params(input: &str, extra_params: &[String]) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.contains(char::is_whitespace) {
        return None;
    }
    let lower_scheme = trimmed.to_ascii_lowercase();
    if !(lower_scheme.starts_with("http://") || lower_scheme.starts_with("https://")) {
        return None;
    }

    let (without_fragment, fragment) = match trimmed.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (trimmed, None),
    };

    let (base, query) = without_fragment.split_once('?')?;
    if query.is_empty() {
        return None;
    }

    let mut kept = Vec::new();
    let mut removed_any = false;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        let is_tracker = key.starts_with("utm_")
            || DEFAULT_TRACKING_PARAMS.contains(&key.as_str())
            || extra_params
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&key));

        if is_tracker {
            removed_any = true;
        } else {
            kept.push(pair);
        }
    }

    if !removed_any {
        return None;
    }

    let mut result = String::from(base);
    if !kept.is_empty() {
        result.push('?');
        result.push_str(&kept.join("&"));
    }
    if let Some(frag) = fragment {
        result.push('#');
        result.push_str(frag);
    }

    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_password_manager_source_apps() {
        let cfg = GuardConfig::default();
        for app in ["1Password", "1Password.exe", "Bitwarden", "KeePassXC", "vault-zero"] {
            let verdict = evaluate_clip("anything", Some(app), &cfg);
            assert!(
                matches!(verdict, GuardVerdict::BlockApp { .. }),
                "expected {app} to be blocked"
            );
        }
        assert_eq!(
            evaluate_clip("normal note", Some("VSCode"), &cfg),
            GuardVerdict::Allow
        );
    }

    #[test]
    fn detects_luhn_payment_card_and_masks_preview() {
        let cfg = GuardConfig::default();
        // Standard Visa test card number (Luhn valid).
        let card = ["4111", "1111", "1111", "1111"].join("-");
        let verdict = evaluate_clip(&card, None, &cfg);
        match verdict {
            GuardVerdict::Ephemeral {
                ttl_secs,
                reasons,
                masked_preview,
            } => {
                assert_eq!(ttl_secs, 30);
                assert!(reasons.contains(&SensitiveKind::PaymentCard));
                assert!(masked_preview.contains("1111"));
                assert!(!masked_preview.contains("4111"));
            }
            other => panic!("expected ephemeral verdict, got {other:?}"),
        }

        // Invalid Luhn digit must not trigger.
        let invalid_card = ["4111", "1111", "1111", "1112"].join("-");
        assert_eq!(evaluate_clip(&invalid_card, None, &cfg), GuardVerdict::Allow);
    }

    #[test]
    fn detects_pem_private_key_block() {
        let cfg = GuardConfig::default();
        let pem = format!(
            "{}{}{}\n{}\n{}{}{}",
            "-----BEGIN ",
            "EC ",
            "PRIVATE KEY-----",
            "synthetic-key-material-line",
            "-----END ",
            "EC ",
            "PRIVATE KEY-----"
        );
        let verdict = evaluate_clip(&pem, None, &cfg);
        assert!(matches!(
            verdict,
            GuardVerdict::Ephemeral { ref reasons, .. } if reasons.contains(&SensitiveKind::PemKey)
        ));
    }

    #[test]
    fn detects_api_token_and_high_entropy_password() {
        let cfg = GuardConfig::default();
        // Assemble synthetic token at runtime to avoid false-positive static secret scans.
        let token = format!("{}{}", "glpat-", "x9K2mP7qL4vN8rT1wZ5c");
        let token_verdict = evaluate_clip(&token, None, &cfg);
        assert!(matches!(
            token_verdict,
            GuardVerdict::Ephemeral { ref reasons, .. } if reasons.contains(&SensitiveKind::ApiToken)
        ));

        let password = format!("{}!{}@{}", "Tr9", "mK4vQ", "8xL2#pN");
        let pw_verdict = evaluate_clip(&password, None, &cfg);
        assert!(matches!(
            pw_verdict,
            GuardVerdict::Ephemeral { ref reasons, .. } if reasons.contains(&SensitiveKind::Password)
        ));

        // Regular prose and identifiers remain allowed.
        assert_eq!(
            evaluate_clip("Quarterly engineering sync notes", None, &cfg),
            GuardVerdict::Allow
        );
        assert_eq!(
            evaluate_clip("ClipboardStoreManagerV2", None, &cfg),
            GuardVerdict::Allow
        );
    }

    #[test]
    fn strips_url_tracking_params_preserving_functional_query_and_fragment() {
        let dirty = "https://example.org/docs?id=42&utm_source=newsletter&utm_medium=email&fbclid=abc123&lang=en&gclid=xyz#install";
        let cleaned = strip_tracking_params(dirty, &[]).expect("expected stripped url");
        assert_eq!(cleaned, "https://example.org/docs?id=42&lang=en#install");

        let clean = "https://example.org/docs?id=42&lang=en";
        assert_eq!(strip_tracking_params(clean, &[]), None);
    }
}
