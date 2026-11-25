import type {
  ClipEntry,
  ClipTag,
  GuardConfig,
  PluginManifest,
  PushOutcome,
  SearchHit,
  SensitiveKind,
} from "./types";

const DEFAULT_TRACKING_PARAMS = new Set([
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
]);

export const BUNDLED_PLUGINS: PluginManifest[] = [
  {
    id: "password-ttl-30s",
    name: "Sensitive Clip 30s Auto-TTL",
    version: "1.0.0",
    description:
      "Marks detected passwords, API tokens, PEM private keys, JWTs, and Luhn payment cards as ephemeral with automatic 30-second wipe.",
    author: "xity4uu-a11y",
    enabled: true,
    category: "security",
    hooks: ["on_copy", "on_store", "on_sweep"],
    permissions: ["read_clip", "set_ttl"],
    config: { ttl_secs: 30, mask_in_history: true },
  },
  {
    id: "json-pretty-formatter",
    name: "JSON Pretty Formatter",
    version: "1.0.0",
    description:
      "Formats minified JSON clipboard payloads with deterministic 2-space indentation before paste or preview.",
    author: "xity4uu-a11y",
    enabled: true,
    category: "formatter",
    hooks: ["on_format", "on_paste"],
    permissions: ["read_clip", "transform_clip"],
    config: { indent_spaces: 2, sort_keys: false },
  },
  {
    id: "url-tracker-stripper",
    name: "URL Tracking Parameter Stripper",
    version: "1.0.0",
    description:
      "Removes utm_*, fbclid, gclid, and msclkid query parameters while preserving functional arguments and fragments.",
    author: "xity4uu-a11y",
    enabled: true,
    category: "privacy",
    hooks: ["on_copy", "on_store"],
    permissions: ["read_clip", "transform_clip"],
    config: {
      strip_utm: true,
      extra_params: ["fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid"],
    },
  },
  {
    id: "code-snippet-templates",
    name: "Developer Code Snippet Templates",
    version: "1.0.0",
    description:
      "Provides starter developer snippets for quick pinning in the Spotlight clipboard picker.",
    author: "xity4uu-a11y",
    enabled: true,
    category: "snippets",
    hooks: ["on_store", "on_paste"],
    permissions: ["register_snippet"],
    config: {
      templates: [
        {
          title: "Git Interactive Rebase Last 3",
          content: "git rebase -i HEAD~3",
          tag: "code",
        },
        {
          title: "Cargo Release Check & Clippy",
          content: "cargo clippy --all-targets -- -D warnings && cargo test",
          tag: "code",
        },
        {
          title: "cURL JSON Health Probe",
          content:
            'curl -fsSL -H "Accept: application/json" http://127.0.0.1:8080/health',
          tag: "code",
        },
      ],
    },
  },
  {
    id: "sensitive-app-blocklist",
    name: "Password Manager App Blocklist",
    version: "1.0.0",
    description:
      "Ignores clipboard events originating from 1Password, Bitwarden, KeePassXC, and vault-zero.",
    author: "xity4uu-a11y",
    enabled: true,
    category: "security",
    hooks: ["on_copy"],
    permissions: ["block_app"],
    config: {
      blocked_apps: ["1Password", "Bitwarden", "KeePassXC", "vault-zero"],
    },
  },
];

export function deriveGuardConfig(plugins: PluginManifest[]): GuardConfig {
  const config: GuardConfig = {
    blockedApps: [],
    ephemeralTtlSecs: 30,
    stripUrlTrackers: false,
    extraTrackingParams: [],
  };

  for (const plugin of plugins) {
    if (!plugin.enabled) continue;
    const cfg = plugin.config;
    if (plugin.id === "password-ttl-30s" && typeof cfg.ttl_secs === "number") {
      config.ephemeralTtlSecs = cfg.ttl_secs;
    }
    if (Array.isArray(cfg.blocked_apps)) {
      for (const app of cfg.blocked_apps) {
        if (typeof app === "string" && !config.blockedApps.includes(app)) {
          config.blockedApps.push(app);
        }
      }
    }
    if (plugin.id === "url-tracker-stripper" && cfg.strip_utm === true) {
      config.stripUrlTrackers = true;
    }
    if (Array.isArray(cfg.extra_params)) {
      for (const param of cfg.extra_params) {
        if (typeof param === "string") {
          config.extraTrackingParams.push(param.toLowerCase());
        }
      }
    }
  }

  return config;
}

function normalizeAppName(raw: string): string {
  const base = raw.split(/[\\/]/).pop()?.trim().toLowerCase() ?? "";
  return base.replace(/\.(exe|app)$/, "").replace(/[^a-z0-9]/g, "");
}

export function matchBlockedApp(
  sourceApp: string | undefined,
  blockedApps: string[]
): string | null {
  if (!sourceApp) return null;
  const normSource = normalizeAppName(sourceApp);
  if (!normSource) return null;
  for (const blocked of blockedApps) {
    const normBlocked = normalizeAppName(blocked);
    if (
      normBlocked &&
      (normSource === normBlocked ||
        normSource.includes(normBlocked) ||
        normBlocked.includes(normSource))
    ) {
      return blocked;
    }
  }
  return null;
}

export function luhnValid(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits) || /^0+$/.test(digits)) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (doubleDigit) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function hasValidCardIin(digits: string): boolean {
  const len = digits.length;
  if (digits.startsWith("4") && (len === 13 || len === 16 || len === 19)) {
    return true;
  }
  const p2 = Number(digits.slice(0, 2));
  if (p2 >= 51 && p2 <= 55 && len === 16) return true;
  if ((p2 === 34 || p2 === 37) && len === 15) return true;
  if (p2 === 65 && len >= 16 && len <= 19) return true;
  const p4 = Number(digits.slice(0, 4));
  if (p4 >= 2221 && p4 <= 2720 && len === 16) return true;
  if (p4 === 6011 && len >= 16 && len <= 19) return true;
  return false;
}

export function extractLuhnCardLast4(text: string): string | null {
  const matches = text.match(/\d(?:[\d -]{11,22}\d)/g);
  if (!matches) return null;
  for (const raw of matches) {
    const digits = raw.replace(/[ -]/g, "");
    if (hasValidCardIin(digits) && luhnValid(digits)) {
      return digits.slice(-4);
    }
  }
  return null;
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function detectSensitiveKinds(content: string): SensitiveKind[] {
  const trimmed = content.trim();
  if (!trimmed) return [];
  const reasons: SensitiveKind[] = [];

  const upper = trimmed.toUpperCase();
  if (
    upper.includes("-----BEGIN ") &&
    (upper.includes("PRIVATE KEY-----") ||
      upper.includes("PGP PRIVATE KEY BLOCK-----"))
  ) {
    reasons.push("pem_key");
  }

  if (extractLuhnCardLast4(trimmed)) {
    reasons.push("payment_card");
  }

  if (
    /(postgres|postgresql|mysql|mongodb\+srv|mongodb|redis|rediss|amqp):\/\/[^:\s/]+:[^@\s]+@[^\s/]+/i.test(
      trimmed
    )
  ) {
    reasons.push("connection_string");
  }

  const jwtParts = trimmed.split(".");
  if (
    jwtParts.length === 3 &&
    jwtParts[0].startsWith("eyJ") &&
    jwtParts[0].length >= 10 &&
    jwtParts[1].length >= 10 &&
    jwtParts[2].length >= 16 &&
    jwtParts.every((seg) => /^[A-Za-z0-9_-]+$/.test(seg))
  ) {
    reasons.push("jwt_token");
  }

  const tokenPrefixes: Array<[string, number]> = [
    ["ghp_", 24],
    ["gho_", 24],
    ["github_pat_", 30],
    ["glpat-", 20],
    ["sk_live_", 24],
    ["sk_test_", 24],
    ["xoxb-", 24],
    ["xoxp-", 24],
    ["sk-proj-", 24],
    ["sk-ant-", 24],
    ["npm_", 24],
    ["hf_", 20],
    ["AIza", 32],
  ];

  const tokens = trimmed.split(/[\s=:"',;()[\]{}]+/);
  for (const tok of tokens) {
    if ((tok.startsWith("AKIA") || tok.startsWith("ASIA")) && /^[A-Z0-9]{20}$/.test(tok)) {
      reasons.push("api_token");
      break;
    }
    if (
      tokenPrefixes.some(([prefix, minLen]) => tok.startsWith(prefix) && tok.length >= minLen)
    ) {
      reasons.push("api_token");
      break;
    }
  }

  if (reasons.length === 0) {
    const kvSecret = /^(?:password|passwd|secret|api_key|client_secret|auth_token)\s*[:=]\s*([^\s'"]{8,})$/im;
    if (kvSecret.test(trimmed)) {
      reasons.push("password");
    } else if (
      !/\s/.test(trimmed) &&
      trimmed.length >= 12 &&
      trimmed.length <= 128 &&
      !trimmed.includes("://") &&
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(trimmed)
    ) {
      const classes =
        Number(/[A-Z]/.test(trimmed)) +
        Number(/[a-z]/.test(trimmed)) +
        Number(/[0-9]/.test(trimmed)) +
        Number(/[^A-Za-z0-9/\\]/.test(trimmed));
      const hasSymbol = /[^A-Za-z0-9/\\]/.test(trimmed);
      if (
        (classes >= 4 && shannonEntropy(trimmed) >= 3.2) ||
        (classes === 3 && hasSymbol && shannonEntropy(trimmed) >= 3.4)
      ) {
        reasons.push("password");
      }
    }
  }

  return reasons;
}

export function stripTrackingParams(
  input: string,
  extraParams: string[] = []
): string | null {
  const trimmed = input.trim();
  if (/\s/.test(trimmed) || !/^https?:\/\//i.test(trimmed)) {
    return null;
  }

  const hashIdx = trimmed.indexOf("#");
  const withoutFragment = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;
  const fragment = hashIdx >= 0 ? trimmed.slice(hashIdx) : "";

  const qIdx = withoutFragment.indexOf("?");
  if (qIdx < 0) return null;

  const base = withoutFragment.slice(0, qIdx);
  const query = withoutFragment.slice(qIdx + 1);
  if (!query) return null;

  const extraSet = new Set(extraParams.map((p) => p.toLowerCase()));
  const kept: string[] = [];
  let removed = false;

  for (const pair of query.split("&")) {
    if (!pair) continue;
    const eqIdx = pair.indexOf("=");
    const key = (eqIdx >= 0 ? pair.slice(0, eqIdx) : pair).toLowerCase();
    if (
      key.startsWith("utm_") ||
      DEFAULT_TRACKING_PARAMS.has(key) ||
      extraSet.has(key)
    ) {
      removed = true;
    } else {
      kept.push(pair);
    }
  }

  if (!removed) return null;
  const queryOut = kept.length > 0 ? `?${kept.join("&")}` : "";
  return `${base}${queryOut}${fragment}`;
}

export function classifyContent(content: string): ClipTag[] {
  const trimmed = content.trim();
  if (!trimmed) return ["text"];

  const tags: ClipTag[] = [];
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      JSON.parse(trimmed);
      tags.push("json");
    } catch {
      // Not valid JSON.
    }
  }

  if (!/\s/.test(trimmed) && /^https?:\/\/.{4,}/i.test(trimmed)) {
    tags.push("url");
  }

  if (/^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/.test(trimmed)) {
    tags.push("email");
  }

  if (
    tags.length === 0 &&
    (/^(#!\/|fn |pub fn |async fn |def |const |let |import |export |SELECT |git |cargo |docker |curl )/.test(
      trimmed
    ) ||
      /=>|->|::|\(\);/.test(trimmed))
  ) {
    tags.push("code");
  }

  return tags.length > 0 ? tags : ["text"];
}

export function formatJsonPretty(input: string, indent = 2): string | null {
  try {
    const parsed: unknown = JSON.parse(input.trim());
    return JSON.stringify(parsed, null, Math.max(1, Math.min(8, indent)));
  } catch {
    return null;
  }
}

export function stableHash(content: string): string {
  // Deterministic 64-bit FNV-1a pair encoded to 16 hex chars for instant browser deduplication.
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < content.length; i += 1) {
    const code = content.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= code + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const part1 = (h1 >>> 0).toString(16).padStart(8, "0");
  const part2 = (h2 >>> 0).toString(16).padStart(8, "0");
  return `${part1}${part2}`;
}

export function fuzzyScore(needleRaw: string, haystack: string): number | null {
  const needle = needleRaw.trim().toLowerCase();
  if (!needle) return 0;
  const hay = haystack.toLowerCase();

  if (hay === needle) return 1000;
  const subIdx = hay.indexOf(needle);
  if (subIdx >= 0) {
    let score = 400 - Math.min(subIdx, 200);
    if (subIdx === 0) score += 300;
    else if (/[\s_\-/.:]/.test(hay[subIdx - 1])) score += 120;
    return score;
  }

  if (needle.length > hay.length) return null;
  let score = 0;
  let nIdx = 0;
  let prev = -1;

  for (let hIdx = 0; hIdx < hay.length; hIdx += 1) {
    if (hay[hIdx] === needle[nIdx]) {
      score += 25;
      if (prev >= 0) {
        const gap = hIdx - prev - 1;
        score += gap === 0 ? 20 : -Math.min(gap * 2, 20);
      } else if (hIdx === 0) {
        score += 35;
      }
      if (hIdx > 0 && /[\s_\-/.:]/.test(hay[hIdx - 1])) {
        score += 15;
      }
      prev = hIdx;
      nIdx += 1;
      if (nIdx === needle.length) {
        return Math.max(score, 1);
      }
    }
  }
  return null;
}

export function buildMaskedPreview(
  content: string,
  reasons: SensitiveKind[],
  ttlSecs: number
): string {
  if (reasons.includes("payment_card")) {
    const last4 = extractLuhnCardLast4(content);
    if (last4) return `[masked card ****-****-****-${last4} | ${ttlSecs}s TTL]`;
  }
  if (reasons.includes("pem_key")) {
    return `[masked private key block | ${ttlSecs}s TTL]`;
  }
  const primary = reasons[0] ?? "sensitive";
  return `[masked ${primary} (${content.trim().length} chars) | ${ttlSecs}s TTL]`;
}

export function pushClipEntry(
  existingEntries: ClipEntry[],
  rawContent: string,
  options: {
    sourceApp?: string;
    pin?: boolean;
    snippetTitle?: string;
    now?: number;
  },
  guard: GuardConfig
): { entries: ClipEntry[]; outcome: PushOutcome } {
  const now = options.now ?? Date.now();
  const active = purgeExpiredEntries(existingEntries, now);

  const blocked = matchBlockedApp(options.sourceApp, guard.blockedApps);
  if (blocked) {
    return {
      entries: active,
      outcome: { status: "blocked", appName: blocked },
    };
  }

  const reasons = detectSensitiveKinds(rawContent);
  const ephemeral = reasons.length > 0;
  const ttlSecs = guard.ephemeralTtlSecs;

  let content = rawContent;
  let trackerStripped = false;
  if (!ephemeral && guard.stripUrlTrackers) {
    const cleaned = stripTrackingParams(rawContent, guard.extraTrackingParams);
    if (cleaned) {
      content = cleaned;
      trackerStripped = true;
    }
  }

  const hash = stableHash(content);
  const existingIdx = active.findIndex((e) => e.contentHash === hash);
  const preview = ephemeral
    ? buildMaskedPreview(content, reasons, ttlSecs)
    : content.replace(/\s+/g, " ").trim().slice(0, 140);

  if (existingIdx >= 0) {
    const prev = active[existingIdx];
    const updated: ClipEntry = {
      ...prev,
      updatedAt: now,
      copyCount: prev.copyCount + 1,
      sourceApp: options.sourceApp ?? prev.sourceApp,
      pinned: prev.pinned || (Boolean(options.pin) && !ephemeral),
      snippetTitle: options.snippetTitle ?? prev.snippetTitle,
      ephemeral: prev.ephemeral || ephemeral,
      expiresAt: ephemeral ? now + ttlSecs * 1000 : prev.expiresAt,
      ttlTotalSecs: ephemeral ? ttlSecs : prev.ttlTotalSecs,
      sensitiveReasons: ephemeral ? reasons : prev.sensitiveReasons,
      preview,
    };
    const next = [updated, ...active.filter((_, idx) => idx !== existingIdx)];
    return {
      entries: next,
      outcome: { status: "stored", entry: updated, deduplicated: true },
    };
  }

  const tags = classifyContent(content);
  const pinned = Boolean(options.pin) && !ephemeral;
  if ((pinned || options.snippetTitle) && !tags.includes("snippet")) {
    tags.push("snippet");
  }

  const entry: ClipEntry = {
    id: hash,
    contentHash: hash,
    content,
    preview,
    tags,
    sourceApp: options.sourceApp,
    createdAt: now,
    updatedAt: now,
    copyCount: 1,
    pinned,
    snippetTitle: options.snippetTitle,
    ephemeral,
    expiresAt: ephemeral ? now + ttlSecs * 1000 : undefined,
    ttlTotalSecs: ephemeral ? ttlSecs : undefined,
    sensitiveReasons: reasons,
    trackerStripped,
  };

  return {
    entries: [entry, ...active],
    outcome: { status: "stored", entry, deduplicated: false },
  };
}

export function purgeExpiredEntries(
  entries: ClipEntry[],
  now = Date.now()
): ClipEntry[] {
  return entries.filter((entry) => !entry.expiresAt || entry.expiresAt > now);
}

export function searchEntries(
  entries: ClipEntry[],
  query: string,
  tag: ClipTag | "all",
  pinnedOnly: boolean,
  now = Date.now()
): SearchHit[] {
  const active = purgeExpiredEntries(entries, now);
  const trimmed = query.trim();

  const filtered = active.filter((entry) => {
    if (pinnedOnly && !entry.pinned) return false;
    if (tag !== "all" && !entry.tags.includes(tag)) return false;
    return true;
  });

  if (!trimmed) {
    return filtered
      .sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.updatedAt - a.updatedAt)
      .map((entry) => ({ score: entry.pinned ? 100 : 0, entry }));
  }

  const hits: SearchHit[] = [];
  for (const entry of filtered) {
    let best: number | null = null;
    if (entry.snippetTitle) {
      const s = fuzzyScore(trimmed, entry.snippetTitle);
      if (s !== null) best = Math.max(best ?? -Infinity, s + 180);
    }
    if (!entry.ephemeral) {
      const s = fuzzyScore(trimmed, entry.content);
      if (s !== null) best = Math.max(best ?? -Infinity, s);
    } else {
      const s = fuzzyScore(trimmed, entry.preview);
      if (s !== null) best = Math.max(best ?? -Infinity, s);
      for (const r of entry.sensitiveReasons) {
        const rs = fuzzyScore(trimmed, r);
        if (rs !== null) best = Math.max(best ?? -Infinity, rs + 80);
      }
    }
    for (const t of entry.tags) {
      const ts = fuzzyScore(trimmed, t);
      if (ts !== null) best = Math.max(best ?? -Infinity, ts + 60);
    }
    if (entry.sourceApp) {
      const as = fuzzyScore(trimmed, entry.sourceApp);
      if (as !== null) best = Math.max(best ?? -Infinity, as + 40);
    }
    if (best !== null) {
      hits.push({
        score: best + (entry.pinned ? 120 : 0),
        entry,
      });
    }
  }

  return hits.sort(
    (a, b) => b.score - a.score || b.entry.updatedAt - a.entry.updatedAt
  );
}

export function createInitialClips(now = Date.now()): ClipEntry[] {
  const guard = deriveGuardConfig(BUNDLED_PLUGINS);
  let entries: ClipEntry[] = [];

  const seeds: Array<{
    content: string;
    sourceApp: string;
    pin?: boolean;
    snippetTitle?: string;
    offsetMs: number;
  }> = [
    {
      content: "cargo clippy --all-targets -- -D warnings && cargo test",
      sourceApp: "Terminal",
      pin: true,
      snippetTitle: "Cargo Release Check & Clippy",
      offsetMs: -600_000,
    },
    {
      content:
        '{"vault":"local.ccrypt","kdf":"argon2id","cipher":"aes-256-gcm","aad":true,"ttl_secs":30}',
      sourceApp: "VSCode",
      offsetMs: -240_000,
    },
    {
      content:
        "https://docs.rs/aes-gcm/latest/aes_gcm/?utm_source=digest&fbclid=demo123&gclid=xyz#usage",
      sourceApp: "Browser",
      offsetMs: -120_000,
    },
    {
      content: "security@example.org",
      sourceApp: "Mail",
      offsetMs: -60_000,
    },
    {
      content: "git rebase -i HEAD~3",
      sourceApp: "Terminal",
      pin: true,
      snippetTitle: "Git Interactive Rebase Last 3",
      offsetMs: -900_000,
    },
  ];

  for (const seed of seeds) {
    const res = pushClipEntry(
      entries,
      seed.content,
      {
        sourceApp: seed.sourceApp,
        pin: seed.pin,
        snippetTitle: seed.snippetTitle,
        now: now + seed.offsetMs,
      },
      guard
    );
    entries = res.entries;
  }

  return entries;
}
